use super::*;
use ed25519_dalek::{Signer, SigningKey};
use hickory_proto::rr::{RData, Record, rdata::TXT};
use std::{
    collections::{HashMap, VecDeque},
    sync::{Arc, Mutex},
};
use zeroize::Zeroizing;

/// Offline issuance. Each bundle entry is a signed certificate followed by
/// the corresponding raw resolver secret. Never install the signing seed.
pub fn issue(seed: &[u8; 32], serial: u32, start: u32, end: u32) -> io::Result<Zeroizing<Vec<u8>>> {
    if end.saturating_sub(start) > 86_400 {
        return Err(invalid());
    }
    let signer = SigningKey::from_bytes(seed);
    let secret = Zeroizing::new(random::<32>()?);
    let public = public_key(&secret);
    let mut out = Zeroizing::new(Vec::with_capacity(156));
    out.extend(b"DNSC\0\x02\0\0");
    out.resize(72, 0);
    out.extend(public.as_bytes());
    out.extend(&public.as_bytes()[..8]);
    for n in [serial, start, end] {
        out.extend(n.to_be_bytes())
    }
    let sig = signer.sign(&out[72..]);
    out[8..72].copy_from_slice(&sig.to_bytes());
    Certificate::read(&out, &signer.verifying_key())?;
    out.extend(&secret[..]);
    Ok(out)
}
struct Entry {
    cert: Certificate,
    raw: [u8; 124],
    secret: Zeroizing<[u8; 32]>,
}
type Peer = ([u8; 32], [u8; 32], u16);
type Seen = (Peer, [u8; 12]);
#[derive(Default)]
struct State {
    keys: HashMap<Peer, Arc<Shared>>,
    order: VecDeque<Peer>,
    seen: std::collections::HashSet<Seen>,
    recent: VecDeque<Seen>,
}
impl State {
    fn admit(&mut self, peer: Peer, shared: Arc<Shared>, nonce: [u8; 12]) -> io::Result<()> {
        let id = (peer, nonce);
        if !self.seen.insert(id) {
            return Err(invalid());
        }
        self.recent.push_back(id);
        if self.recent.len() > 8192
            && let Some(old) = self.recent.pop_front()
        {
            self.seen.remove(&old);
        }
        if self.keys.insert(peer, shared).is_none() {
            self.order.push_back(peer);
            if self.order.len() > 512
                && let Some(old) = self.order.pop_front()
            {
                self.keys.remove(&old);
            }
        }
        Ok(())
    }
}
pub struct Server {
    stamp: Stamp,
    entries: Vec<Arc<Entry>>,
    state: Arc<Mutex<State>>,
}
pub enum Request {
    Certificate(Vec<u8>),
    Query(Vec<u8>, Box<Reply>),
}
pub struct Reply {
    shared: Arc<Shared>,
    nonce: [u8; 24],
    budget: usize,
    question: Message,
}
impl Server {
    /// Preload a bounded schedule. Advertise the highest valid serial per
    /// suite and keep older keys available until their signed expiry.
    pub fn new(stamp: Stamp, bundle: &[u8]) -> io::Result<Self> {
        if !bundle.len().is_multiple_of(156) || bundle.len() > 156 * 8 {
            return Err(invalid());
        }
        let mut entries = Vec::<Arc<Entry>>::new();
        for record in bundle.as_chunks::<156>().0 {
            let raw: &[u8] = &record[..124];
            let cert = Certificate::read(raw, stamp.key())?;
            let secret = Zeroizing::new(<[u8; 32]>::try_from(&record[124..]).unwrap());
            if cert.magic[..7] == [0; 7]
                || cert.magic == *b"PQResume"
                || cert.end - cert.start > 86_400
                || *public_key(&secret).as_bytes() != cert.key
                || entries.iter().any(|e| {
                    e.cert.magic == cert.magic
                        || e.cert.key == cert.key
                        || (e.cert.suite, e.cert.serial) == (cert.suite, cert.serial)
                })
            {
                return Err(invalid());
            }
            entries.push(Arc::new(Entry {
                cert,
                secret,
                raw: raw.try_into().unwrap(),
            }));
        }
        let t = now()?;
        entries.retain(|e| e.cert.end >= t);
        if !entries.iter().any(|e| e.cert.valid(t)) {
            return Err(invalid());
        }
        Ok(Self {
            stamp,
            entries,
            state: Arc::default(),
        })
    }
    /// Keep replay history for overlapping keys across a successful rotation.
    pub fn replacement(&self, bundle: &[u8]) -> io::Result<Self> {
        let mut next = Self::new(self.stamp.clone(), bundle)?;
        next.state = self.state.clone();
        self.retain_keys(&next.entries)?;
        Ok(next)
    }
    /// Return a smaller snapshot only when an expired entry needs dropping.
    pub fn retire_expired(&self) -> io::Result<Option<Self>> {
        self.retire_at(now()?)
    }
    pub(crate) fn retire_at(&self, t: u32) -> io::Result<Option<Self>> {
        if self.entries.iter().all(|e| e.cert.end >= t) {
            return Ok(None);
        }
        let entries = self
            .entries
            .iter()
            .filter(|e| e.cert.end >= t)
            .cloned()
            .collect::<Vec<_>>();
        self.retain_keys(&entries)?;
        Ok(Some(Self {
            stamp: self.stamp.clone(),
            entries,
            state: self.state.clone(),
        }))
    }
    fn retain_keys(&self, entries: &[Arc<Entry>]) -> io::Result<()> {
        let mut state = self.state.lock().map_err(|_| invalid())?;
        let keep = |peer: &Peer| {
            entries
                .iter()
                .any(|e| e.cert.key == peer.0 && e.cert.suite == peer.2)
        };
        state.keys.retain(|peer, _| keep(peer));
        state.order.retain(keep);
        Ok(())
    }
    /// Public metadata only. Never export provider or resolver secrets.
    pub fn stamp(&self) -> String {
        self.stamp.encode()
    }
    pub fn schedule(&self) -> Vec<(u16, u32, u32, u32)> {
        self.entries
            .iter()
            .map(|e| (e.cert.suite, e.cert.serial, e.cert.start, e.cert.end))
            .collect()
    }
    pub fn latest_expiry(&self) -> u32 {
        self.entries
            .iter()
            .map(|e| e.cert.end)
            .max()
            .unwrap_or_default()
    }
    // dnscrypt-proxy 2.1.8 can encode its EDNS padding in a root record
    // with TYPE and CLASS zero. Only accept that exact trailer on a single
    // uncompressed provider TXT question. Never pass it to the dispatcher.
    fn legacy_discovery(&self, packet: &[u8]) -> io::Result<Message> {
        let mut expected = Message::new(0, MessageType::Query, OpCode::Query);
        expected.add_query(self.stamp.question());
        let question = wire(&expected)?;
        let (head, pad) = packet
            .split_at_checked(question.len())
            .ok_or_else(invalid)?;
        if head[4..12] != [0, 1, 0, 0, 0, 0, 0, 1]
            || !head[12..].eq_ignore_ascii_case(&question[12..])
            || pad.len() < 15
            || pad[..9] != [0; 9]
            || pad[9..11] != ((pad.len() - 11) as u16).to_be_bytes()
            || pad[11..13] != [0, 12]
            || pad[13..15] != ((pad.len() - 15) as u16).to_be_bytes()
            || pad[15..].iter().any(|&b| b != 0)
        {
            return Err(invalid());
        }
        let mut plain = head.to_vec();
        plain[11] = 0;
        parse(&plain, MessageType::Query)
    }
    fn discover(&self, packet: &[u8], time: u32) -> io::Result<Request> {
        let query = parse(packet, MessageType::Query).or_else(|_| self.legacy_discovery(packet))?;
        if query.queries[0] != self.stamp.question()
            || !query.answers.is_empty()
            || !query.authorities.is_empty()
        {
            return Err(invalid());
        }
        let mut m = Message::response(query.metadata.id, OpCode::Query);
        m.add_query(query.queries[0].clone());
        m.metadata.authoritative = true;
        m.metadata.recursion_available = true;
        m.metadata.recursion_desired = query.metadata.recursion_desired;
        for suite in [2, 1] {
            if let Some(e) = self
                .entries
                .iter()
                .filter(|e| e.cert.suite == suite && e.cert.valid(time))
                .max_by_key(|e| e.cert.serial)
            {
                let txt = TXT::try_new(std::iter::once(e.raw.as_slice())).map_err(|_| invalid())?;
                m.add_answer(Record::from_rdata(
                    self.stamp.question().name,
                    60.min(e.cert.end - time),
                    RData::TXT(txt),
                ));
            }
        }
        if m.answers.is_empty() {
            return Err(invalid());
        }
        Ok(Request::Certificate(wire(&m)?))
    }
    pub fn receive(&self, packet: &[u8], tcp: bool) -> io::Result<Request> {
        self.receive_at(packet, tcp, now()?)
    }
    pub(crate) fn receive_at(&self, packet: &[u8], tcp: bool, time: u32) -> io::Result<Request> {
        if !(12..=MAX).contains(&packet.len()) {
            return Err(invalid());
        }
        let Some(entry) = self
            .entries
            .iter()
            .find(|e| packet.starts_with(&e.cert.magic))
        else {
            return self.discover(packet, time);
        };
        if packet.len() < 81 || !entry.cert.valid(time) {
            return Err(invalid());
        }
        let peer = (
            entry.cert.key,
            packet[8..40].try_into().unwrap(),
            entry.cert.suite,
        );
        let mut nonce = [0; 24];
        nonce[..12].copy_from_slice(&packet[40..52]);
        let cached = self
            .state
            .lock()
            .map_err(|_| invalid())?
            .keys
            .get(&peer)
            .cloned();
        let shared = match cached {
            Some(key) => key,
            None => Arc::new(Shared::new(entry.cert.suite, peer.1, &entry.secret)?),
        };
        let plain = shared.open(&nonce, &packet[52..])?;
        let question = parse(&plain, MessageType::Query)?;
        self.state.lock().map_err(|_| invalid())?.admit(
            peer,
            shared.clone(),
            packet[40..52].try_into().unwrap(),
        )?;
        let budget = if tcp {
            MAX - 1
        } else {
            packet.len().min(MAX - 1)
        };
        Ok(Request::Query(
            plain,
            Box::new(Reply {
                shared,
                nonce,
                budget,
                question,
            }),
        ))
    }
}
impl Reply {
    pub fn encrypt(mut self, bytes: &[u8]) -> io::Result<Vec<u8>> {
        let limit = self.budget - 48;
        let truncated;
        let answer = response(&self.question, bytes)?;
        let plain = if bytes.len() >= limit {
            let mut m = answer.truncate();
            m.edns = None;
            truncated = wire(&m)?;
            &truncated[..]
        } else {
            bytes
        };
        while self.nonce[12..] == [0; 12] {
            self.nonce[12..].copy_from_slice(&random::<12>()?)
        }
        let padded = (plain.len() + 1).next_multiple_of(64).min(limit);
        let mut out = RESPONSE.to_vec();
        out.extend(self.nonce);
        out.extend(self.shared.seal(&self.nonce, plain, padded)?);
        Ok(out)
    }
}

#[test]
fn bounded_state_evicts_oldest_entries() {
    let secret = Zeroizing::new([7; 32]);
    let shared = Arc::new(Shared::new(2, *public_key(&secret).as_bytes(), &secret).unwrap());
    let mut state = State::default();
    let peer = |i: u32| {
        let mut p = [0; 32];
        p[..4].copy_from_slice(&i.to_be_bytes());
        ([0; 32], p, 2)
    };
    for i in 0..8193 {
        state.admit(peer(i), shared.clone(), [0; 12]).unwrap();
    }
    assert_eq!(state.order.len(), 512);
    assert_eq!(state.keys.len(), 512);
    assert_eq!(state.recent.len(), 8192);
    assert_eq!(state.seen.len(), 8192);
    assert!(!state.keys.contains_key(&peer(7680)));
    assert!(state.keys.contains_key(&peer(7681)));
    assert!(state.admit(peer(1), shared.clone(), [0; 12]).is_err());
    assert!(state.admit(peer(0), shared, [0; 12]).is_ok());
}
