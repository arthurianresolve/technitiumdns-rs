# Forwarding-index current-source requalification

At `7d1aba8e`, the original selector and daemon controls and the index,
linear-scan and observer candidate variants were rerun from source-bound
builds. The report records 480 selector observations, 769 physical exchanges,
10 repeated candidate runs and the original-control digests. The private raw
captures were audited before the report was pinned.

Run `python3 -B tools/reference/verify_forwarding_index.py` to verify the
current report and historical archive. The scope remains UDP forwarding
selection; it grants no performance, MC/DC or slice-acceptance credit, and is
pending independent review.
