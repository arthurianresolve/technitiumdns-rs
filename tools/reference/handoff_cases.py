"""Source and schedule bindings for the live S05/S06 handoff."""

from itertools import product
import hashlib
from pathlib import Path
import subprocess

from compare_policy_lists import require
from runtime_source import same_runtime_source


ROOT = Path(__file__).resolve().parents[2]


def sha(data):
    return hashlib.sha256(data).hexdigest()


ROUTES = list(product(('udp', 'tcp', 'tls', 'https'), ('default', 'conditional', 'named'),
                      (None, 0, 7, 86400), (3, 20)))
COMMON = ('capture_authority_handoff', 'handoff_cases', 'compare_policy_lists',
          'native_stock_build', 'runtime_source', 'replay_resolver_service', 'replay_native_stale_referral',
          'compare_resolver_stale_referral', 'compare_resolver_stale', 'compare_resolver_sharing',
          'policy_report_wire')
DRIVERS = {
    'authority': ('capture_handoff', 'capture_referral_routes', 'replay_signed_ecs_overlap',
                  'replay_daemon_dnssec'),
    'denial': ('denial_corpus_cases', 'capture_denial_handoff', 'denial_handoff_fixture', 'denial_corpus_fixture',
               'capture_denial_corpus', 'denial_bound_cases', 'validation_lifetime_cases'),
}
DATA = {
    'authority': ('resolver-stale-referral-inputs.json', 'resolver-stale-referral-reference.json'),
    'denial': ('RFC8198-REVIEW-CORPUS.json',),
}


def sources(role, commit, *, current):
    paths = ['tools/reference/' + name + '.py' for name in COMMON + DRIVERS[role]]
    paths.extend('evidence/s05/' + name for name in DATA[role])
    # Keep the capture recipe independent of the archive reader.
    if not current:
        from committed_sources import source_digests
        return source_digests(ROOT, commit, paths)

    result = {p: sha(subprocess.check_output(['git', 'show', commit + ':' + p], cwd=ROOT)) for p in paths}
    require(all(sha((ROOT / path).read_bytes()) == digest for path, digest in result.items()),
            'handoff source or input changed')
    return result


def provenance(role, binary):
    from native_stock_build import audit
    build = audit(binary.parent)
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    require(same_runtime_source(ROOT, build['source_commit'], commit) and
            build['binary_sha256'] == sha(binary.read_bytes()), 'handoff build or binary differs')
    return dict(schema=1, role=role, source_commit=commit, build=build,
                sources=sources(role, commit, current=True))


def orders(items):
    yield 'forward', items
    yield 'reverse', items[::-1]
