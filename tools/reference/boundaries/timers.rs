// Exercise the actual pool's admission and cleanup, including cancellation.
#[tokio::test]
async fn boundary_q027_q043_shared_refresh() {
    for (a, b, scope) in [
        ("198.51.100.0/24", "198.51.101.0/24", 16),
        ("2001:db8:1::/56", "2001:db8:2::/56", 32),
    ] {
        for exact in [false, true] {
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let config = json!({"views":[{"clients":"127.0.0.1/32","default":{
                "address":socket.local_addr().unwrap(),"mode":"udp","validate":false,"ecs":true}}],
                "limits":{"workers":1,"queue":0,"waiters":2,"worker_ms":2500,
                    "failure_secs":1,"stale_retry_secs":15,"stale_wait_ms":500,"stale_secs":120}});
            let pool = Arc::new(
                Setup::read(config.to_string().as_bytes())
                    .unwrap()
                    .service
                    .pool,
            );
            let broad = ecs_key(a);
            let request = ecs_key(if exact { a } else { b });
            let old = scoped_answer(&broad, [192, 0, 2, 8], scope, 61);
            pool.state
                .lock()
                .unwrap()
                .publish(&broad, &Ok(old.clone()), pool.limits);
            let lookup = || {
                let key = request.clone();
                let pool = pool.clone();
                tokio::spawn(async move {
                    pool.lookup(key, Instant::now() + Duration::from_secs(2))
                        .await
                })
            };
            let first = lookup();
            let pending = held(&socket).await;
            let second = lookup();
            wait_for(&pool, 1, 2).await;
            {
                let state = pool.state.lock().unwrap();
                assert!(state.flights.contains_key(&request));
                assert_eq!(
                    state.selected_key(&request, None, pool.limits, false),
                    Some(broad.clone())
                );
                assert!(state.failures.is_empty());
            }
            first.abort();
            assert!(first.await.err().unwrap().is_cancelled());
            wait_for(&pool, 1, 1).await;
            let hit = second.await.unwrap().unwrap();
            assert_eq!(hit.stale_ttl, Some(30));
            assert!(Arc::ptr_eq(&hit.answer, &old));
            wait_for(&pool, 1, 0).await;
            release(&socket, pending).await;
            wait_for(&pool, 0, 0).await;
            let next = lookup().await.unwrap().unwrap();
            assert!(next.cached && next.stale_ttl.is_none());
            assert!(!Arc::ptr_eq(&next.answer, &old));
            let state = pool.state.lock().unwrap();
            assert!(state.failures.is_empty());
            assert!(state.cache[&request].retry.is_none());
            assert!(Arc::ptr_eq(&next.answer, &state.cache[&request].answer));
            assert_eq!(state.cache.len(), if exact { 1 } else { 2 });
            assert!(socket.try_recv_from(&mut [0; 2048]).is_err());
            println!(
                "Q027 joined=2 cancelled=1 stale=1 worker_after_wait=1 complete=1 exact={exact} source={a}"
            );
        }
    }
}

#[test]
fn boundary_q043_orders_and_expiry() {
    let limits = Limits {
        stale_secs: 120,
        ..Limits::default()
    };
    let mut cases = 0;
    for (a, b, prefix, zero) in [
        ("198.51.100.0/24", "198.51.101.0/24", 16, "0.0.0.0/0"),
        ("2001:db8:1::/56", "2001:db8:2::/56", 32, "::/0"),
    ] {
        let broad = ecs_key(a);
        let narrow = ecs_key(b);
        let bits = narrow.client_source.unwrap();
        for reverse in [false, true] {
            for age in [0, 61, 181] {
                for reported in [
                    UpstreamEcsScope::Absent,
                    UpstreamEcsScope::Reported(0),
                    UpstreamEcsScope::Reported(prefix),
                ] {
                    let mut state = State::default();
                    let mut wide = scoped_answer(&broad, [192, 0, 2, 1], prefix, 0);
                    Arc::get_mut(&mut wide).unwrap().ecs_scope = Some(reported);
                    let slim = scoped_answer(&narrow, [192, 0, 2, 2], bits, age);
                    let mut rows = [(&broad, wide), (&narrow, slim)];
                    if reverse {
                        rows.reverse();
                    }
                    for (key, value) in rows {
                        state.publish(key, &Ok(value), limits);
                    }
                    for fresh in [true, false] {
                        let expect = if age < 60 || (!fresh && age < 180) {
                            &narrow
                        } else {
                            &broad
                        };
                        assert_eq!(
                            state.selected_key(&narrow, None, limits, fresh).as_ref(),
                            Some(expect)
                        );
                        let mut other = narrow.clone();
                        other.generation += 1;
                        assert!(state.selected_key(&other, None, limits, fresh).is_none());
                        other = narrow.clone();
                        other.route += 1;
                        assert!(state.selected_key(&other, None, limits, fresh).is_none());
                        cases += 1;
                    }
                }
            }
        }
        let mut state = State::default();
        let zero = ecs_key(zero);
        state.publish(
            &zero,
            &Ok(scoped_answer(&zero, [192, 0, 2, 3], prefix, 0)),
            limits,
        );
        assert_eq!(state.selected_key(&zero, None, limits, true), Some(zero));
        assert!(state.selected_key(&broad, None, limits, true).is_none());
    }
    assert_eq!(cases, 72);
    println!("Q043 checked {cases} selections and both source-zero controls");
}
