"""Limit stale data by the selected RRSIG at a real wall-clock boundary."""

from denial_bound_cases import INPUTS, QUESTION


SOURCES = (*INPUTS, 'tools/reference/signed_stale_ttl_cases.py',
           'tools/reference/capture_signed_stale_ttl.py',
           'tools/reference/compare_resolver_sharing.py', 'tools/reference/compare_resolver_stale.py',
           'tools/reference/policy_report_wire.py')
ADDRESS = {'A': ('192.0.2.1', '192.0.2.2'), 'AAAA': ('2001:db8::1', '2001:db8::2')}
# At the first outage read, two signed seconds remain. Repeat during backoff
# with one second left. At exact expiration stale and cached data are unusable.
PHASES = (('prime', 0), ('warm', 0), ('outage', 2), ('retry', 3),
          ('expiration', 4), ('failure', 4), ('recovery', 5), ('replaced', 5))


def schedule():
    for kind in ('A', 'AAAA', 'NSEC', 'NSEC3'):
        for ttl in ((0, 1, 2, 86400) if kind in ADDRESS else (86400,)):
            yield dict(kind=kind, question=dict(QUESTION, kind=kind if kind in ADDRESS else 'A'),
                       limits=dict(stale_secs=20, stale_wait_ms=500, stale_retry_secs=10,
                                   failure_secs=1, stale_reply_ttl=ttl))
