mod preview;
mod special;
mod store;
mod zone;

pub use preview::{Preview, RrsetChange, ViewChange, ViewConfiguration, ZoneChange, ZoneVersion};
pub use store::Store;
pub use zone::{Delegation, LookupResult, MAX_BYTES, Snapshot, valid_forwarder_name};

use std::collections::BTreeMap;
use std::fmt;

/// A reverse-label trie over absolute DNS names. Empty labels represent the root.
#[derive(Clone, Debug)]
pub struct SuffixIndex<T> {
    root: Node<T>,
}

#[derive(Clone, Debug)]
struct Node<T> {
    value: Option<T>,
    children: BTreeMap<Box<[u8]>, Node<T>>,
}

impl<T> Default for Node<T> {
    fn default() -> Self {
        Self {
            value: None,
            children: BTreeMap::new(),
        }
    }
}

impl<T> Default for SuffixIndex<T> {
    fn default() -> Self {
        Self {
            root: Node::default(),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LabelError;

impl fmt::Display for LabelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DNS labels exceed wire length limits or contain an empty label")
    }
}

impl std::error::Error for LabelError {}

impl<T> SuffixIndex<T> {
    /// Insert labels in presentation order, without the terminal root label.
    pub fn insert(&mut self, labels: &[&[u8]], value: T) -> Result<Option<T>, LabelError> {
        validate(labels)?;
        let mut node = &mut self.root;
        for label in labels.iter().rev() {
            let mut work = [0; 63];
            let key = canonical(label, &mut work);
            // Clone only labels for new nodes.
            if !node.children.contains_key(key) {
                node.children.insert(key.into(), Node::default());
            }
            node = node.children.get_mut(key).ok_or(LabelError)?;
        }
        Ok(node.value.replace(value))
    }

    /// Return the deepest matching ancestor and its value, including exact and root matches.
    pub fn longest_match(&self, labels: &[&[u8]]) -> Result<Option<(usize, &T)>, LabelError> {
        validate(labels)?;
        let mut node = &self.root;
        let mut result = node.value.as_ref().map(|value| (0, value));
        for (index, label) in labels.iter().rev().enumerate() {
            let mut work = [0; 63];
            let Some(child) = node.children.get(canonical(label, &mut work)) else {
                break;
            };
            node = child;
            if let Some(value) = &node.value {
                result = Some((index + 1, value));
            }
        }
        Ok(result)
    }
}

fn validate(labels: &[&[u8]]) -> Result<(), LabelError> {
    let mut wire_length = 1;
    for label in labels {
        if label.is_empty() || label.len() > 63 {
            return Err(LabelError);
        }
        wire_length += 1 + label.len();
        if wire_length > 255 {
            return Err(LabelError);
        }
    }
    Ok(())
}

fn canonical<'a>(label: &[u8], work: &'a mut [u8; 63]) -> &'a [u8] {
    let lower = &mut work[..label.len()];
    lower.copy_from_slice(label);
    lower.make_ascii_lowercase();
    lower
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn most_specific_registered_ancestor_with_ascii_case_folding() {
        let mut index = SuffixIndex::default();
        assert_eq!(index.longest_match(&[b"example"]), Ok(None));
        index.insert(&[], "root").unwrap();
        index.insert(&[b"example"], "zone").unwrap();
        index.insert(&[b"Dept", b"example"], "delegation").unwrap();
        assert_eq!(
            index.longest_match(&[b"a", b"DEPT", b"EXAMPLE"]),
            Ok(Some((2, &"delegation")))
        );
        assert_eq!(
            index.longest_match(&[b"adept", b"EXAMPLE"]),
            Ok(Some((1, &"zone")))
        );
        assert_eq!(
            index.longest_match(&[b"badexample"]),
            Ok(Some((0, &"root")))
        );
        assert_eq!(index.insert(&[b"eXAMple"], "updated"), Ok(Some("zone")));
    }

    #[test]
    fn escaped_dots_and_dns_wire_limits_are_label_local() {
        let mut index = SuffixIndex::default();
        index.insert(&[b"sales.local", b"example"], 42).unwrap();
        assert_eq!(
            index.longest_match(&[b"sales", b"local", b"example"]),
            Ok(None)
        );
        assert_eq!(
            index.longest_match(&[b"sales.local", b"example"]),
            Ok(Some((2, &42)))
        );
        let max = &[b'x'; 63][..];
        let tail = &[b'x'; 61][..];
        assert!(index.insert(&[max, max, max, tail], 5).is_ok());
        assert_eq!(index.insert(&[max, max, max, max], 5), Err(LabelError));
        assert_eq!(index.insert(&[b""], 5), Err(LabelError));
        assert_eq!(index.longest_match(&[&[b'x'; 64]]), Err(LabelError));
    }
}
