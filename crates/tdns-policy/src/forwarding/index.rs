use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::Arc;

use super::{ForwardRule, ForwardTarget};

/// Immutable lookup index. Terms retain their original positions because the
/// imported forwarding rules use declaration order to break some ties.
pub(super) struct RuleIndex {
    nodes: Vec<Node>,
    catch_all: Vec<Term>,
    root_only: Vec<Term>,
}

#[derive(Default)]
struct Node {
    children: HashMap<Box<[u8]>, usize>,
    terms: Vec<Term>,
}

#[derive(Clone, Copy)]
struct Term {
    rule: usize,
    domain: usize,
    rank_depth: usize,
    wildcard: bool,
}

impl Term {
    fn rank(self) -> (usize, bool, usize) {
        (self.rank_depth, !self.wildcard, self.domain)
    }
}

impl RuleIndex {
    pub(super) fn new(rules: &[ForwardRule]) -> Self {
        let mut index = Self {
            nodes: vec![Node::default()],
            catch_all: Vec::new(),
            root_only: Vec::new(),
        };
        for (rule, entry) in rules.iter().enumerate() {
            for (domain, name) in entry.domains.iter().enumerate() {
                if name.as_ref() == "*" {
                    index.catch_all.push(Term {
                        rule,
                        domain,
                        rank_depth: 0,
                        wildcard: true,
                    });
                    continue;
                }
                if name.is_empty() {
                    index.root_only.push(Term {
                        rule,
                        domain,
                        rank_depth: 0,
                        wildcard: false,
                    });
                    continue;
                }
                let wildcard = name.starts_with("*.");
                let suffix = name.strip_prefix("*.").unwrap_or(name);
                let mut node = 0;
                let mut depth = 0;
                for label in suffix.rsplit('.') {
                    let label = label.as_bytes();
                    let next = match index.nodes[node].children.get(label) {
                        Some(next) => *next,
                        None => {
                            let next = index.nodes.len();
                            index.nodes.push(Node::default());
                            index.nodes[node].children.insert(label.into(), next);
                            next
                        }
                    };
                    node = next;
                    depth += 1;
                }
                index.nodes[node].terms.push(Term {
                    rule,
                    domain,
                    rank_depth: depth + usize::from(wildcard),
                    wildcard,
                });
            }
        }
        index
    }

    pub(super) fn select<'a>(
        &self,
        rules: &'a [ForwardRule],
        labels: &[&[u8]],
    ) -> Option<(&'a Arc<str>, &'a Arc<[ForwardTarget]>)> {
        let mut matches = Vec::new();
        matches.extend(self.catch_all.iter().copied());
        if labels.is_empty() {
            matches.extend(self.root_only.iter().copied());
        }
        let mut node = 0;
        for (depth, label) in labels.iter().rev().enumerate() {
            let folded = if label.iter().any(u8::is_ascii_uppercase) {
                Cow::Owned(label.to_ascii_lowercase())
            } else {
                Cow::Borrowed(*label)
            };
            let Some(next) = self.nodes[node].children.get(folded.as_ref()) else {
                break;
            };
            node = *next;
            matches.extend(
                self.nodes[node]
                    .terms
                    .iter()
                    .filter(|term| !term.wildcard || labels.len() > depth + 1)
                    .copied(),
            );
        }
        matches.sort_unstable_by_key(|term| term.rule);

        let mut best = None;
        let mut selected = None;
        for term in matches {
            if selected.is_some_and(|previous: Term| previous.rule != term.rule) {
                best = choose_rule(best, selected.unwrap(), rules);
                selected = None;
            }
            if selected.is_none_or(|previous: Term| term.rank() > previous.rank()) {
                selected = Some(term);
            }
        }
        if let Some(selected) = selected {
            best = choose_rule(best, selected, rules);
        }
        let selected = best?;
        let rule = &rules[selected.rule];
        Some((&rule.domains[selected.domain], &rule.targets))
    }
}

fn choose_rule(best: Option<Term>, candidate: Term, rules: &[ForwardRule]) -> Option<Term> {
    let candidate_name = &rules[candidate.rule].domains[candidate.domain];
    if best.is_none_or(|previous| {
        let previous_name = &rules[previous.rule].domains[previous.domain];
        candidate_name.len() > previous_name.len()
            || (candidate_name.len() == previous_name.len() && previous_name.starts_with("*."))
    }) {
        Some(candidate)
    } else {
        best
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::forwarding::{ForwardTransport, select_rule};

    #[test]
    fn indexed_selection_matches_declaration_order_scan() {
        const DOMAINS: [&str; 11] = [
            "*", "", "a", "b", "*.a", "*.b", "a.b", "b.a", "*.a.b", "A.b", "a.*.b",
        ];
        const NAMES: [&str; 12] = [
            "", "a", "b", "c", "a.b", "x.a.b", "a.x.b", "A.b", "*.b", "x.b.a", "a.a", "z.z",
        ];
        let mut seed = 0x7f31_2ab4_u64;
        for _ in 0..100 {
            let mut rules = Vec::new();
            for rule in 0..15 {
                let domains = (0..3)
                    .map(|_| {
                        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                        DOMAINS[(seed as usize) % DOMAINS.len()].to_owned()
                    })
                    .collect();
                rules.push(
                    ForwardRule::new(
                        domains,
                        vec![ForwardTarget {
                            transport: ForwardTransport::Udp,
                            endpoint: rule.to_string(),
                            validate_dnssec: false,
                        }],
                    )
                    .unwrap(),
                );
            }
            let index = RuleIndex::new(&rules);
            for name in NAMES {
                let labels: Vec<&[u8]> = if name.is_empty() {
                    Vec::new()
                } else {
                    name.split('.').map(str::as_bytes).collect()
                };
                let expected = select_rule(rules.iter().map(|rule| (rule, &rule.targets)), &labels);
                let actual = index.select(&rules, &labels);
                assert_eq!(
                    actual.map(|(domain, targets)| (domain.as_ref(), targets[0].endpoint.as_str())),
                    expected
                        .map(|(domain, targets)| (domain.as_ref(), targets[0].endpoint.as_str())),
                    "name={name}"
                );
            }
        }
    }
}
