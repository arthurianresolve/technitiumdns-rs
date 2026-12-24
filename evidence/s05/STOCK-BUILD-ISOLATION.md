# Rejected stock/observer substitution

The paired caller-deadline capture produced at `0f46ebed` completed all 32
processes, then failed its existing stock/observer identity check. No report
was qualified or published. Both executable hashes were
`84470d4f0fc69e998ba96231fd462d0215bf349ffbdfd6073a9364e7e0b9840b`.
Ten nominal stock processes also emitted the private observer-state marker.
These observations establish an observer executable substituted for stock;
they do not establish stock noninterference.

The stock compiler stream marked both the resolver and daemon artifacts fresh.
The shared target directory had previously built the observer in another
checkout. Source manifests and copied-source hashes alone did not catch that
cache reuse. The distinct-binary check rejected the campaign after capture.
All raw trials, build records, streams, copied sources and executables from
this attempt remain private and unchanged.

The [stock build recipe](../../tools/reference/native_stock_build.py) now
cleans every repository path package before building with locked offline
Rust 1.99.1. Registry dependency caches remain reusable. It rejects a fresh
compiler artifact from the repository, requires actual resolver and daemon
compilation, binds its recipe to the source commit and freezes the binary,
compiler stream and clean/build logs. The raw auditor rechecks those artifacts.

[Build controls](../../tools/reference/test_native_stock_build.py) reject
reused resolver, daemon and vendored artifacts and missing compilation while
allowing external dependency-cache reuse. The paired preparation audits the
stock build before use and rejects identical stock/observer binaries before
starting any client trials. Historical reports retain their recorded scope.

Repeat the complete paired capture with the corrected build before qualifying
its report or running dependent retry, DoQ, cache-maintenance or S06 campaigns.
The separate library run at `5ab8d138` rebuilt its resolver test artifact for
both variants; its distinct binaries, 26 processes and 2,128 snapshots passed
raw audit and current-source verification.
