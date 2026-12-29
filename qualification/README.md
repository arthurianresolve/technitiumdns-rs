# Qualification tools

This directory contains project-owned development tools for measurements that
must stay outside broad runtime and campaign input trees. These tools do not
enter the daemon dependency graph or required Rust build.

The [S03 UDP destination collector](s03_udp_destination_current_release.py)
captures or replays current-source, default-feature `tdnsd` branch observations.
Raw profiles and binaries stay under ignored `.reference` and `target` paths;
only normalized synthetic evidence is committed.
