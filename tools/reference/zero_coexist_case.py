"""Dependency-free workload identity for the native zero-cap cache replay."""

import itertools
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
INPUT = 'evidence/s05/native-zero-coexistence/inputs.json'
SOURCES = (
    'tools/reference/replay_zero_coexistence.py', 'tools/reference/zero_coexist_case.py',
    'tools/reference/replay_signed_ecs_overlap.py', 'tools/reference/check_signed_ecs_overlap.py',
    'tools/reference/independent_dnssec.py', 'tools/reference/replay_daemon_dnssec.py',
    'tools/reference/replay_resolver_service.py', 'tools/reference/check_bind_ipv6_forwarding.py',
    'tools/reference/check_bind_parent_ds.py', 'tools/reference/observe_s05_cache.py',
    'tools/reference/s05_cache_observer.rs', 'tools/reference/policy_report_wire.py', INPUT,
)
ENVIRONMENT_REQUIREMENTS = (
    'tools/reference/requirements-doh-reuse.txt',
    'tools/reference/requirements-verify.txt',
)


def load_spec():
    return json.loads((ROOT / INPUT).read_bytes())


def resolve_capture_path(path):
    """Pass absolute paths to child workers that change their working directory."""
    return Path(path).expanduser().resolve()


def profiles(spec):
    return itertools.product(*(spec[key] for key in (
        'transports', 'families', 'validation', 'publication_orders', 'first_expiry', 'repeats')))
