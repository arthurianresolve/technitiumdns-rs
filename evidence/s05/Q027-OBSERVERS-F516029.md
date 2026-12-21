# Q027 stale-referral publication and recovery at `f516029`

The locked Rust 1.99.1 stock and instrumented daemon builds used source
`f5160290e0afe717f294b1d579aa26b41812e06d` and ran against isolated loopback
peers. The stock daemon executable SHA-256 was
`76779417ac242e01486aa5005b83849b0f2f2524031a45e2c22d80a6ffdd5469`. The
disposable observer overlay used `pool.rs` SHA-256
`8b35174b5ef4304b5c1c45cf48f449d018f722d810dd75f8a0b16e954138c341` and
instrumented daemon SHA-256
`46159f190eb7820b806736906db6620598b1170af596a418a3d9edc2668a7797`.

The [source-bound publication record](resolver-stale-referral-cache-f516029.json)
contains two stock and two instrumented process runs. Both instrumented
processes observed one 1,134-byte cached A entry before expiry, then the same
entry marked stale with its 10-second retry active. Publication left zero
failure entries and zero flights. Stock and instrumented replies matched: the
NS-only NOERROR refresh returned stale A `192.0.2.1` with EDE 3, a backoff read
returned the same stale answer without extra peer work, and recovery returned
`192.0.2.9` at TTL 60.

The [deadline recovery record](resolver-stale-referral-recovery-f516029.json)
checks a 10-second retry against both a 20-second stale window and a 3-second
stale window. In both orders, stock and instrumented daemons published the
fresh replacement with retry cleared and zero failures or flights; the warm
read used the replacement without another peer query. The publication and
recovery records reject mutations to cache counts, entry state, retry state,
flight accounting, wire results and process identity.

The pinned original returned and cached empty NOERROR after this NS-only
response. Rust retains the stale A and applies retry backoff. The evidence
supports the current publication and recovery behavior for unscoped native
UDP only. The compatibility deviation, other-route state, broader Q027 matrix
and independent S05 review remain open.

```sh
bash tools/reference/capture_stale_referral_cache.sh
python3 -B tools/reference/verify_evidence.py
```
