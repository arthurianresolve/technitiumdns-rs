//! S06-PUBLISH-001. Examine complete DNS answers from one pinned generation.
use super::*;
use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::{Name, RData, RecordType, rdata::A};
use serde_json::json;
use std::cell::Cell;
use std::sync::mpsc::channel;
use std::time::Duration;
use tdns_wire::datagram::Datagram;

const APEX: &str = "lab.example.com.";
const ALIAS: &str = "alias.lab.example.com.";

#[derive(Clone, Debug, PartialEq)]
struct Version {
    generation: u64,
    serial: u32,
    target: Name,
    address: A,
}

fn versions() -> (Version, Version) {
    let a = Version {
        generation: 1,
        serial: 100,
        target: Name::from_ascii("host.lab.example.com.").unwrap(),
        address: A::new(192, 0, 2, 2),
    };
    let b = Version {
        generation: 2,
        serial: 101,
        target: Name::from_ascii("changed.lab.example.com.").unwrap(),
        address: A::new(192, 0, 2, 12),
    };
    (a, b)
}

impl Version {
    fn manifest(&self) -> Vec<u8> {
        serde_json::to_vec(&json!({"generation":self.generation,"zones":[{
            "origin":APEX, "primary":"ns.lab.example.com.", "serial":self.serial,
            "records":[
                {"name":ALIAS,"type":"CNAME","value":self.target.to_ascii(),"ttl":60},
                {"name":self.target.to_ascii(),"type":"A","value":self.address.to_string(),"ttl":60}
            ]
        }]}))
        .unwrap()
    }
}

fn observe(snapshot: &Snapshot) -> Version {
    let lookup = |owner: &str, kind| {
        let mut msg = Message::new(34, MessageType::Query, OpCode::Query);
        msg.add_query(Query::query(Name::from_ascii(owner).unwrap(), kind));
        let query = Datagram::decode(&msg.to_vec().unwrap()).unwrap();
        let reply = snapshot.answer(&query).unwrap();
        assert!(reply.is_answer_to(&query) && reply.is_authoritative());
        assert_eq!(reply.response_code(), ResponseCode::NoError);
        Message::from_vec(&reply.encode_public().unwrap())
            .unwrap()
            .answers
    };
    let soa = lookup(APEX, RecordType::SOA);
    let answers = lookup(ALIAS, RecordType::A);
    let [soa] = soa.as_slice() else {
        panic!("expected one SOA")
    };
    let [alias, address] = answers.as_slice() else {
        panic!("expected a local CNAME and A")
    };
    let (RData::SOA(data), RData::CNAME(target), RData::A(ip)) =
        (&soa.data, &alias.data, &address.data)
    else {
        panic!("unexpected publication records")
    };
    assert_eq!(soa.name, Name::from_ascii(APEX).unwrap());
    assert_eq!(alias.name, Name::from_ascii(ALIAS).unwrap());
    assert_eq!(address.name, target.0);
    assert_eq!((soa.ttl, alias.ttl, address.ttl), (300, 60, 60));
    Version {
        generation: snapshot.generation(),
        serial: data.serial,
        target: target.0.clone(),
        address: *ip,
    }
}

// DNS omits catalogue ownership. Join to the exact committed bytes of
// the pinned generation, even while a later rename awaits directory sync.
fn record(step: &str, snapshot: &Snapshot, bytes: &[u8], expected: &Version) {
    let seen = observe(snapshot);
    assert_eq!(&seen, expected);
    assert_eq!(seen.manifest(), bytes);
    let manifest: serde_json::Value = serde_json::from_slice(bytes).unwrap();
    let zone = &manifest["zones"][0];
    let row = json!({
        "case_id":"S06-PUBLISH-001", "step":step, "generation":seen.generation,
        "zones":[{
            "name":zone["origin"], "serial":seen.serial, "catalog":zone["catalogue"],
            "alias":zone["records"][0]["name"], "target":seen.target.to_ascii(),
            "address":seen.address.to_string(), "ttl":zone["records"][0]["ttl"]
        }]
    });
    println!("\nS06-PUBLISH-OBS {row}");
}

// Synchronize on the actual callback. No sleep or scheduling assumptions.
// A blocked reader cannot keep the writer waiting indefinitely.
fn with_paused_writer(
    publish: impl FnOnce(&dyn Fn()) -> io::Result<()> + Send,
    read: impl FnOnce(),
) -> io::Result<()> {
    const WAIT: Duration = Duration::from_secs(5);
    std::thread::scope(|scope| {
        let (entered, paused) = channel();
        let (resume, permit) = channel();
        let writer = scope.spawn(move || {
            publish(&|| {
                entered.send(()).unwrap();
                permit.recv_timeout(WAIT).unwrap();
            })
        });
        paused.recv_timeout(WAIT).unwrap();
        read();
        resume.send(()).unwrap();
        writer.join().unwrap()
    })
}

#[test]
fn q034_failed_validation_preserves_answers_and_commit_after_restart() {
    use io::ErrorKind::{Interrupted, InvalidData, TimedOut};
    let (a, b) = versions();
    for (step, reason) in [
        ("rejected", InvalidData),
        ("timeout", TimedOut),
        ("shutdown", Interrupted),
    ] {
        let dir = Directory::new();
        let store = Store::open(&dir.0).unwrap();
        store.publish(&a.manifest()).unwrap();
        let pinned = store.snapshot();
        let committed = || fs::read(dir.0.join(ACTIVE)).unwrap();
        if reason == InvalidData {
            record("initial", &pinned, &committed(), &a);
        }
        let check_old = || {
            assert_eq!(observe(&store.snapshot()), a);
            assert_eq!(committed(), a.manifest());
            assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 1);
        };
        let result = with_paused_writer(
            |pause| {
                let cancelled = Cell::new(false);
                store.publish_validated(
                    &b.manifest(),
                    || {
                        if cancelled.get() {
                            Err(reason.into())
                        } else {
                            Ok(())
                        }
                    },
                    |candidate| {
                        assert_eq!(observe(candidate), b);
                        pause();
                        if reason == InvalidData {
                            return Err(reason.into());
                        }
                        cancelled.set(true);
                        Ok(())
                    },
                )
            },
            check_old,
        );
        assert_eq!(result.unwrap_err().kind(), reason);
        assert!(Arc::ptr_eq(&pinned, &store.snapshot()));
        record(step, &store.snapshot(), &committed(), &a);
        drop(store);
        let recovered = Store::open(&dir.0).unwrap();
        record(
            &format!("{step}-restart"),
            &recovered.snapshot(),
            &committed(),
            &a,
        );
    }
}

// A failed submission can advance the live generation by acknowledging
// an earlier rename. Observe B during C's validation and after its rejection.
fn reject_successor_after_sync_retry(store: &Store, b: &Version) {
    let c = Version {
        generation: 3,
        serial: 102,
        target: Name::from_ascii("rejected.lab.example.com.").unwrap(),
        address: A::new(192, 0, 2, 22),
    };
    let result = store.publish_validated(
        &c.manifest(),
        || Ok(()),
        |candidate| {
            assert_eq!(observe(candidate), c);
            assert_eq!(observe(&store.snapshot()), *b);
            Err(io::ErrorKind::PermissionDenied.into())
        },
    );
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
    let live = store.snapshot();
    let committed = fs::read(store.path.join(ACTIVE)).unwrap();
    record("sync-retried", &live, &committed, b);
    store.publish(&b.manifest()).unwrap();
    assert!(Arc::ptr_eq(&live, &store.snapshot()));
}

#[test]
fn q034_only_acknowledged_rename_switches_readers() {
    enum Sync {
        Success,
        FailThenRetry,
        FailThenRestart,
    }
    let (a, b) = versions();
    for sync in [Sync::Success, Sync::FailThenRetry, Sync::FailThenRestart] {
        let dir = Directory::new();
        let store = Store::open(&dir.0).unwrap();
        store.publish(&a.manifest()).unwrap();
        let pinned = store.snapshot();
        let committed = || fs::read(dir.0.join(ACTIVE)).unwrap();
        let prior = committed();
        let result = with_paused_writer(
            |pause| {
                store.publish_with_sync(
                    &b.manifest(),
                    || Ok(()),
                    |_| Ok(()),
                    |directory| {
                        pause();
                        match sync {
                            Sync::Success => directory.sync_all(),
                            _ => Err(io::Error::new(
                                io::ErrorKind::StorageFull,
                                "injected directory sync failure",
                            )),
                        }
                    },
                )
            },
            || {
                // Rename has completed. Directory durability has not been acknowledged.
                assert_eq!(committed(), b.manifest());
                if matches!(sync, Sync::Success) {
                    record("renamed", &store.snapshot(), &prior, &a);
                } else {
                    assert_eq!(observe(&store.snapshot()), a);
                }
            },
        );
        if matches!(sync, Sync::Success) {
            result.unwrap();
            record("committed", &store.snapshot(), &committed(), &b);
        } else {
            let error = result.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::StorageFull);
            assert!(
                error
                    .to_string()
                    .contains("authority generation 2 renamed but directory sync failed"),
                "{error}"
            );
            assert_eq!(observe(&store.snapshot()), a);
            if matches!(sync, Sync::FailThenRetry) {
                record("sync-failed", &store.snapshot(), &prior, &a);
                reject_successor_after_sync_retry(&store, &b);
            }
        }
        assert_eq!(observe(&pinned), a);
        drop(store);
        // Reopening synchronizes the renamed file that survived on this filesystem.
        let recovered = Store::open(&dir.0).unwrap();
        assert_eq!(committed(), b.manifest());
        match sync {
            Sync::Success => record("committed-restart", &recovered.snapshot(), &committed(), &b),
            Sync::FailThenRestart => {
                record("sync-restart", &recovered.snapshot(), &committed(), &b)
            }
            Sync::FailThenRetry => assert_eq!(observe(&recovered.snapshot()), b),
        }
    }
}

#[test]
fn q034_mixed_snapshot_matches_neither_committed_version() {
    let (a, b) = versions();
    for mixed in [
        Version {
            address: b.address,
            ..a.clone()
        },
        Version {
            serial: a.serial,
            ..b.clone()
        },
    ] {
        let observed = observe(&Snapshot::parse(&mixed.manifest()).unwrap());
        assert_ne!(observed, a);
        assert_ne!(observed, b);
    }
}

#[test]
fn s06_publish_001_preview_is_bound_to_the_inspected_state() {
    let dir = Directory::new();
    let store = Store::open(&dir.0).unwrap();
    let (a, b) = versions();
    let first = store.preview(&a.manifest()).unwrap();
    assert_eq!(first.generations(), (0, 1));
    assert!(first.changes()[0].before.is_none());
    store.publish_preview(first, || Ok(()), |_| Ok(())).unwrap();
    let mut later = b.clone();
    later.generation = 3;
    later.serial += 1;
    let stale = store.preview(&later.manifest()).unwrap();
    let removal = store.preview(SECOND).unwrap();
    assert!(removal.changes()[0].after.is_none());
    let mut owned: serde_json::Value = serde_json::from_slice(&b.manifest()).unwrap();
    owned["zones"][0]["catalogue"] = json!("catalogue.example.");
    let conflict = store.preview(&serde_json::to_vec(&owned).unwrap()).unwrap();
    let owner = &conflict.changes()[0].after.as_ref().unwrap().catalogue;
    assert_eq!(owner.as_deref(), Some("catalogue.example."));
    let commit = |preview| store.publish_preview(preview, || Ok(()), |_| Ok(()));
    assert!(commit(conflict).is_err());
    assert_eq!(observe(&store.snapshot()), a);
    let next = store.preview(&b.manifest()).unwrap();
    assert_eq!(next.generations(), (1, 2));
    let change = &next.changes()[0];
    assert_eq!(change.origin, APEX);
    assert_eq!(change.before.as_ref().unwrap().serial, a.serial);
    assert_eq!(change.after.as_ref().unwrap().serial, b.serial);
    commit(next).unwrap();
    let error = commit(stale).unwrap_err();
    assert_eq!(error.to_string(), "stale authority preview");
    assert_eq!(observe(&store.snapshot()), b);
    drop(store);
    let recovered = Store::open(&dir.0).unwrap();
    assert_eq!(observe(&recovered.snapshot()), b);
    let same = recovered.preview(&b.manifest()).unwrap();
    assert!(same.changes().is_empty());
}
