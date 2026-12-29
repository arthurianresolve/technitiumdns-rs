# Q047 configuration edits across real periodic refreshes

All five schedules ran twice from frozen producer
`23cf44dbb7ccd10f9e5a229abd04176d043955c4`: parser change, parser ABA, disable,
enable ABA and identical settings. **Ten completed trials, twenty distinct
original processes, 726 settings/Core/cache readbacks and 100 HTTP requests**
match the independent model committed before capture. No trial was restarted
or replaced. [The manifest](manifest.json) preserves exact execution, source,
assembly, executable, frozen-observation and private-log identities. Only
normalized synthetic data is published; raw state contains credentials and
remains outside Git.

Each initial original process accepts OLD through its unchanged startup timer.
It then waits for the real unchanged one-hour periodic timer without a force
refresh or clock adjustment. The measured waits range from **3,599,998 to
3,600,011 ms**. All 600 waiting readbacks retain OLD/cache and exactly two
startup HTTP requests. The held periodic request carries the OLD validator.
The enabled independent canary remains present throughout.

Edits complete their CURRENT responses before the held OBSOLETE response is
released. The original still admits that obsolete file and applies its current
parser role when publishing rules. Parser/enable ABA and no-op settings retain
the outcomes predicted by the precommitted model. Restoring CURRENT and a
fresh-process manual 304 check exact cache hashes, validators and restart HTTP
boundaries. The original aggregate Core clock resets on warm restart; internal
per-feed check clocks remain unobserved. These observations do not replace the
intended Rust generation rejection with the original's late publication.

The [common-control comparison](comparison.json) replays the separately frozen
[manual controls](../periodic-edit-controls-23cf44db/README.md), then compares
136 common readbacks after omitting only 590 repeated waiting snapshots.
It explicitly retains periodic `checkpoint` versus manual `refresh` as different
triggers. Other common commands, role, allowed state, exact cache, enablement and
per-source HTTP validator sequences match. Blocked membership keeps the earlier
precommitted asynchronous-disable bound. All twenty hourly process IDs are
distinct from all twenty manual-control process IDs. The manual controls
receive no hourly credit; their original publication remains unchanged.

The retained original host was actually built at `24721e78`; its source is
unchanged, and its executable remains `6f22680d…51424789`. Runtime 10.0.16,
culture en-US and the five original assembly identities remain pinned.
The substitution control rejected a changed Core assembly before startup
with empty stdout. The collector, model and host source identities are checked
against both committed producers and current files without source relabelling.

Thirteen added tests cover real-hour credit, short/relabelled controls, elapsed
binding, waiting rules/cache/clock/HTTP, distinct triggers, unsupported disable
bounds, process reuse and frozen bytes. All **70 feed comparison tests** pass.
The periodic publication is now required by the S04 registered campaign and
the integrated evidence verifier. [Qualification](qualification.json) retains
commands, log hashes and review limits.

This closes the missing original periodic-plus-edit observation at its recorded
producer scope. Rust daemon scheduler/hot API parity, S09 group/removal/
concurrent-writer/durable transactions, current whole-slice structural coverage
and independent deviation disposition remain open. No reviewer has expanded
the historical manual-URL approval. Q047 and S04 acceptance remain open.

```sh
python3 -B tools/reference/verify_feed_periodic_edits.py --trigger periodic
python3 -B tools/reference/verify_feed_periodic_edits.py --trigger manual-control
python3 -B -m unittest discover -s tools/reference -p 'test_compare_feed*.py'
```
