"""Validate the independently observed exhausted Split precondition."""

from hashlib import sha256
import re

from compare_policy_lists import require
from compare_resolver_validation import same_record
from s03_proxy_cases import header


CASES = ('tcp/v1', 'tcp/v1-client', 'tcp/v1-destination', 'tcp/v1-extra')
TOOLS = {'msrv': '1.99.1', 'nightly': 'nightly-2026-11-09'}
SOURCES = {
    'msrv': dict(commit='58cf8f9c35b355199727627d07ae34a4e2846d67', blob='70d9c7aef2a74a586667dc327e58c0dee74aaeea',
                 sha256='cdef6b6f95e5af6051387612c754d4a1d3f18661b16865751355dcdee7792149'),
    'nightly': dict(commit='5b7b37aefcb5b2fba3c2392bc9065b9e4602d494', blob='657d894d388788d20d25f25c017be1139566e89a',
                    sha256='44339477070c76b1b4349238deb83d48df004c034a5cd7ed42562b3b3d615fda'),
}
EXCERPT = 'a37fee9c50d06a39b99a039435ba6d3612c709972cbc5ba8802f6e9b5b87ebbf'


def sources():
    return {name: dict(**source, path='library/core/src/str/iter.rs', lines=[642, 672], excerpt_sha256=EXCERPT)
            for name, source in SOURCES.items()}


def inputs(root):
    paths = ('tools/decision-coverage/s03_proxy_fields.rs', 'tools/reference/s03_proxy_fields.py',
             'tools/decision-coverage/s03_proxy_fields.py', 'tools/reference/s03_proxy_cases.py',
             'crates/tdns-transport/src/proxy.rs')
    return {p: sha256((root / p).read_bytes()).hexdigest() for p in paths}


def expected(case):
    fields = header(case).decode('ascii')[6:-2].split(' ')
    return dict(case=case, fields=fields[:5], family=[case != 'tcp/v1-client', case != 'tcp/v1-destination'],
                tail_none=case != 'tcp/v1-extra', tail_unchanged=case != 'tcp/v1-extra', second_none=True)


def validate(root, report):
    require(report['schema'] == 1 and report['inputs'] == inputs(root) and report['sources'] == sources()
            and set(report['builds']) == set(TOOLS), 'S03 exhausted-field proof inputs differ')
    for name, build in report['builds'].items():
        version = build['rustc_vv'].splitlines()
        require(version[0].startswith('rustc ' + ('1.99.1 ' if name == 'msrv' else '1.102.0-nightly '))
                and 'commit-hash: ' + SOURCES[name]['commit'] in version
                and 'host: x86_64-unknown-linux-gnu' in version
                and all(re.fullmatch('[0-9a-f]{64}', build[key]) for key in ('compiler_sha256', 'probe_sha256')),
                'S03 exhausted-field compiler identity differs')
        require(len(build['trials']) == 2 and all(same_record(trial, [expected(c) for c in CASES])
                                                for trial in build['trials']),
                'S03 exhausted-field state or control differs')
    return True
