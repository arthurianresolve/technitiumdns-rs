# Frozen original active-FIN observations

Four fresh pinned-original processes cover TLS 1.2 and TLS 1.3 twice each.
The controlled peer withholds HTTP END_STREAM after valid NEW DNS DATA,
witnesses DATA/PING and a 50 ms no-reply window, then shuts down TCP writes.
Each run returns SERVFAIL before the declared 2,000 ms bound. Independent
recovery and failed-key refetch return OLD; both warm reads remain silent.
Four POSTs use connections `1, 1, 2, 2`, with a full then resumed handshake.
Three positive cache entries remain and peer ownership reaches zero after exit.

The failure includes EDE 0 with the content-copy exception and EDE 13 naming
the held question. These diagnostics repeat in both protocols and processes.
They are original observations, not a decision about intended Rust diagnostics.

[Reference metadata](reference.json) pins the producer, source symbols, stock
DLLs, runner, runtime host, input settings, logs and four observation digests.
These files are frozen and committed before Rust qualification captures.
The candidate verifier loads this manifest from its immutable Git commit.
Keys, certificates and raw logs stay outside Git. Only reviewed synthetic
normalized observations are published. Independent review, native-route
counterparts, other lifecycle variants, performance, MC/DC and acceptance
remain open.
