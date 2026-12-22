# Encrypted upstream EDNS padding

`S05-FORWARD-004` belongs to Q033. The opt-in `--forwarder-edns-padding`
applies to explicit DoT and DoH targets under `--forwarding-config`. It pads
fresh unsigned queries with an OPT record to a 128-byte DNS message boundary
when they fit the advertised EDNS size. The DoT frame prefix is outside that
count. It removes upstream reply padding before cache admission and client
delivery. The logical query and its ECS/DO/CD fields remain separate from
the padded bytes sent to the peer. See [RFC 7830](https://www.rfc-editor.org/rfc/rfc7830.html)
and [RFC 8467 §4.1](https://www.rfc-editor.org/rfc/rfc8467.html#section-4.1).

The paired pinned C# `tls-valid` and `http2-valid` captures in
[S05-FORWARD-002](RESOLVER-DOH.md) each observed a single 56-byte peer query
with an empty OPT advertising 1232 bytes. The cold and warm replies both
contained the A record `192.0.2.45` at TTL 60. The two DoT observations were
recaptured with `capture_resolver_views.sh --dot-forwarding`. The two
HTTP/2 observations came from the retained captures after a fresh DoH
capture timed out. The original cases use the pinned S00 assemblies and the
Advanced Forwarding app. They establish the peer query and cache behavior
with unpadded upstream replies. Original behavior for a padded upstream
reply remains unobserved.

The [daemon regression](../../crates/tdnsd/tests/forwarding_config.rs) uses
the same question names and TTL-60 A record. It checks baseline peer size
and no padding, 128-byte wire length with opt-in, and absence of upstream
padding on the client reply. Each run observes one cold peer request and
none for the warm read. The [wire regression](../../crates/tdns-wire/tests/datagram.rs)
checks ECS and DO/CD preservation, replacement of existing padding, the
advertised limit, and the no-OPT case. The configured TCP and fallback UDP
regression checks that the opt-in flag leaves both plaintext queries intact.

Independent review and an original-server capture with padded peer replies
are pending. The case measures DNS message sizes and reply behavior.

The offline verifier reported that the saved native ECS zero-cap replay is
stale for `crates/tdns-resolver/src/lib.rs`. Refresh source-bound S05 evidence
against the committed candidate before integrated review.
