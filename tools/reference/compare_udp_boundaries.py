"""Compare the two pinned Q021 socket runs with the shared MI-006 corpus."""

from base64 import b64decode
from collections import Counter
import hashlib
import json
from pathlib import Path
import struct
import subprocess

from compare_policy_lists import require
from policy_report_wire import after_name, record_sections
from runtime_source import capture_runtime_source, validate_runtime_source

ROOT = Path(__file__).resolve().parents[2]
REPORT = ROOT / 'evidence/s03/udp-boundaries/comparison.json'
SOURCES = (
    'fuzz/udp-budget.tsv', 'fuzz/udp_budget_cases.py', 'fuzz/seed_corpus.py',
    'fuzz/fuzz_targets/udp_response_budget.rs', 'tools/reference/capture_udp_budget.sh',
    'tools/reference/UdpBudget/Program.cs', 'tools/reference/UdpBudget/UdpBudget.csproj',
    'tools/reference/UdpBudget/packages.lock.json', 'tools/reference/compare_udp_boundaries.py',
    'tools/reference/compare_udp_budget.py', 'tools/reference/policy_report_wire.py',
    'crates/tdns-transport/tests/udp_budget.rs', 'crates/tdns-wire/src/datagram/encode.rs',
)
OPTIONAL_SOURCES = ('fuzz/udp-response-budget-regressions.tsv',)
DNSSEC_SOURCES = (
    'fuzz/udp-response-budget-dnssec.tsv',
    'vendor/hickory-proto/src/dnssec/testdata/mldsa44_bind_dnskey.wire',
    'vendor/hickory-proto/src/dnssec/testdata/mldsa44_bind_a.wire',
)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def sources(commit, *, current=True, include_regressions=None, include_dnssec=False):
    """Return pinned source digests; optionally require matching working files."""
    result = {}
    if include_regressions is None:
        path, = OPTIONAL_SOURCES
        present = subprocess.run(
            ['git', 'cat-file', '-e', f'{commit}:{path}'], cwd=ROOT,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False,
        )
        include_regressions = present.returncode == 0
    paths = (*SOURCES, *(OPTIONAL_SOURCES if include_regressions else ()),
             *(DNSSEC_SOURCES if include_dnssec else ()))
    for path in paths:
        present = subprocess.run(
            ['git', 'cat-file', '-e', f'{commit}:{path}'], cwd=ROOT,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False,
        )
        require(present.returncode == 0, f'UDP boundary source is missing: {path}')
        blob = subprocess.check_output(['git', 'show', f'{commit}:{path}'], cwd=ROOT)
        require(not current or blob == (ROOT / path).read_bytes(),
                f'UDP boundary source changed: {path}')
        result[path] = digest(blob)
    return result


def original_udp(full, offered, cap):
    """Pinned ProcessUdpRequestAsync tries removing service glue before TC.

    CloneWithoutGlueRecords passes null to CloneInternal if there is no OPT.
    In that case the original additional section survives the retry.
    """
    limit = min(cap, max(512, offered or 0))
    if len(full) <= limit:
        return full
    end = after_name(full, 12) + 4
    kind = int.from_bytes(full[end-4:end-2], 'big')
    extra = record_sections(full)[2]
    if kind in (15, 33, 64, 65) and extra and extra[-1].kind == 41:
        # The synthetic service fixture has exactly one compressed A and OPT.
        require([r.kind for r in extra] == [1, 41], 'unknown service fixture')
        start = extra[0].offset - 12
        require(full[start:start + 2] == b'\xc0\x0c', 'unexpected service glue owner')
        reduced = full[:10] + b'\0\1' + full[12:start] + full[extra[0].offset + 4:]
        if len(reduced) <= limit:
            return reduced
    flags = int.from_bytes(full[2:4], 'big') | 0x0200
    opt = b'' if offered is None else b'\0' + struct.pack('!HHIH', 41, cap, 0, 0)
    return full[:2] + struct.pack('!5H', flags, 1, 0, 0, bool(opt)) + full[12:end] + opt


def fixtures():
    seen = set()
    for index, line in enumerate((ROOT / SOURCES[0]).read_text().splitlines(), 1):
        name, encoded, expected = line.split('\t')
        prefix = b64decode(encoded, validate=True)
        flag, offer, cap = struct.unpack_from('!BHH', prefix)
        full = prefix[5:]
        require(name not in seen and flag in (0, 1) and cap >= 512 and
                int.from_bytes(full[:2], 'big') == index, 'invalid boundary identity or budget')
        seen.add(name)
        offered = offer if flag else None
        udp = full if expected == '=' else b64decode(expected, validate=True)
        original = original_udp(full, offered, cap)
        for wire in (full, udp, original):
            record_sections(wire)
            require(wire[:2] == full[:2], 'boundary reply ID differs')
        limit = min(cap, max(512, offered or 0))
        require(max(len(udp), len(original)) <= limit, 'boundary overflow')
        yield name, full, udp, original


def observations(rows):
    selected = [row for row in rows if 'boundary' in row]
    require(len(selected) == 109 and all(set(row) == {'boundary', 'udp_hex', 'tcp_hex'}
                                         for row in selected), 'incomplete UDP boundary run')
    return selected


def dnssec_observations(rows):
    selected = [row for row in rows if 'dnssec_boundary' in row]
    expected = tuple(
        f'{name}@{budget}'
        for name, path in (
            ('mldsa44-dnskey', 'vendor/hickory-proto/src/dnssec/testdata/mldsa44_bind_dnskey.wire'),
            ('mldsa44-signed-a', 'vendor/hickory-proto/src/dnssec/testdata/mldsa44_bind_a.wire'),
        )
        for budget in (1232, len((ROOT / path).read_bytes()) - 1,
                       len((ROOT / path).read_bytes()), 65535)
    )
    require(len(selected) == len(expected) and
            all(set(row) == {'dnssec_boundary', 'udp_hex', 'tcp_hex'} for row in selected) and
            tuple(row['dnssec_boundary'] for row in selected) == expected,
            'incomplete signed DNSSEC boundary run')
    return selected


def compare_dnssec(runs):
    """Require exact pinned-original and Rust replies at signed size boundaries."""
    fixtures = (
        ('mldsa44-dnskey', 'vendor/hickory-proto/src/dnssec/testdata/mldsa44_bind_dnskey.wire'),
        ('mldsa44-signed-a', 'vendor/hickory-proto/src/dnssec/testdata/mldsa44_bind_a.wire'),
    )
    summaries = []
    index = 0
    for name, path in fixtures:
        fixture = (ROOT / path).read_bytes()
        sections = record_sections(fixture)
        signatures = sum(record.kind == 46 for section in sections for record in section)
        require(signatures > 0, f'{name}: source fixture has no RRSIG')
        for budget in (1232, len(fixture) - 1, len(fixture), 65535):
            label = f'{name}@{budget}'
            expected_udp = original_udp(fixture, budget, 65535)
            observed = []
            for rows in runs:
                row = rows[index]
                require(row['dnssec_boundary'] == label,
                        f'{label}: signed fixture order differs')
                udp = bytes.fromhex(row['udp_hex'])
                tcp = bytes.fromhex(row['tcp_hex'])
                require(udp == expected_udp, f'{label}: signed UDP reply differs from oracle')
                require(tcp == fixture, f'{label}: complete signed TCP reply changed')
                require(len(udp) <= budget and bool(udp[2] & 0x02) == (len(fixture) > budget),
                        f'{label}: signed UDP size or TC differs')
                udp_sections = record_sections(udp)
                if len(fixture) > budget:
                    require(not udp_sections[0] and not udp_sections[1] and
                            len(udp_sections[2]) == 1 and udp_sections[2][0].kind == 41,
                            f'{label}: signed UDP response retained partial records')
                else:
                    require(udp_sections == sections,
                            f'{label}: complete signed UDP sections changed')
                observed.append((udp, tcp))

            require(observed[0] == observed[1] == observed[2],
                    f'{label}: pinned-original runs and Rust differ')
            udp, tcp = observed[0]
            summaries.append({
                'name': label,
                'fixture': path,
                'fixture_sha256': digest(fixture),
                'fixture_length': len(fixture),
                'rrsig_records': signatures,
                'udp_limit': budget,
                'udp_length': len(udp),
                'udp_sha256': digest(udp),
                'udp_tc': len(fixture) > budget,
                'udp_sections': [len(section) for section in record_sections(udp)],
                'tcp_length': len(tcp),
                'tcp_sha256': digest(tcp),
                'tcp_matches_fixture': True,
                'pinned_runs_and_rust_match': True,
            })
            index += 1
    return {'cases': len(summaries), 'reference_runs': 2, 'rust_runs': 1, 'results': summaries}


def expected_dnssec_summary():
    """Return the deterministic signed-wire result for offline report checks."""
    fixtures = (
        ('mldsa44-dnskey', 'vendor/hickory-proto/src/dnssec/testdata/mldsa44_bind_dnskey.wire'),
        ('mldsa44-signed-a', 'vendor/hickory-proto/src/dnssec/testdata/mldsa44_bind_a.wire'),
    )
    results = []
    for name, path in fixtures:
        fixture = (ROOT / path).read_bytes()
        sections = record_sections(fixture)
        signatures = sum(record.kind == 46 for section in sections for record in section)
        require(signatures > 0, f'{name}: source fixture has no RRSIG')
        for budget in (1232, len(fixture) - 1, len(fixture), 65535):
            udp = original_udp(fixture, budget, 65535)
            results.append({
                'name': f'{name}@{budget}',
                'fixture': path,
                'fixture_sha256': digest(fixture),
                'fixture_length': len(fixture),
                'rrsig_records': signatures,
                'udp_limit': budget,
                'udp_length': len(udp),
                'udp_sha256': digest(udp),
                'udp_tc': len(fixture) > budget,
                'udp_sections': [len(section) for section in record_sections(udp)],
                'tcp_length': len(fixture),
                'tcp_sha256': digest(fixture),
                'tcp_matches_fixture': True,
                'pinned_runs_and_rust_match': True,
            })
    return {'cases': len(results), 'reference_runs': 2, 'rust_runs': 1, 'results': results}


def compare(runs=None):
    """Validate every byte, including OPT order, authority, glue and all TTLs."""
    counts = Counter()
    differences = []
    hashes = [hashlib.sha256() for _ in range(3)]
    for index, (name, full, rust, original) in enumerate(fixtures()):
        if runs is not None:
            for rows, expected in zip(runs, (original, original, rust), strict=True):
                row = rows[index]
                require(row['boundary'] == name, f'{name}: unexpected order or duplicate')
                require(row['tcp_hex'] == full.hex(), f'{name}: incomplete TCP response')
                require(row['udp_hex'] == expected.hex(), f'{name}: unexpected UDP response')
        for hasher, wire in zip(hashes, (full, rust, original), strict=True):
            hasher.update(struct.pack('!H', len(wire)) + wire)
        if rust == original:
            counts['identical'] += 1
        else:
            reason = 'S03-UDP-GLUE-NO-OPT' if name.startswith('compressed-retry-') else 'S03-UDP-EDE'
            counts[reason] += 1
            differences.append(dict(name=name, deviation=reason, original_length=len(original),
                                    rust_length=len(rust), original_tc=bool(original[2] & 2),
                                    rust_tc=bool(rust[2] & 2)))
    require(counts == {'identical': 80, 'S03-UDP-EDE': 27, 'S03-UDP-GLUE-NO-OPT': 2},
            'unexpected UDP compatibility differences')
    return dict(cases=sum(counts.values()), exact_tcp=sum(counts.values()), udp_counts=dict(counts),
                framed_sha256=dict(zip(('tcp', 'rust_udp', 'reference_udp'),
                                       [h.hexdigest() for h in hashes], strict=True)),
                differences=differences)


def pins():
    assemblies = json.loads((ROOT / 'evidence/s04/core-wire-reference.json').read_bytes())['provenance']
    return {row['identity']: row['sha256'] for row in assemblies['assemblies']
            if row['identity'].split(',')[0] in ('DnsServerCore', 'TechnitiumLibrary.Net',
                                               'DnsServerCore.ApplicationCommon')}


def capture(record, first, second, rust):
    commit = (record / 'source').read_text().strip()
    for rows in (first, second):
        loaded = [row for row in rows if 'assembly' in row]
        require(len(loaded) == 3 and {row['assembly']: row['digest'] for row in loaded} == pins(),
                'pinned UDP assemblies differ')
    pids = [next(row['process'] for row in rows if row.get('runtime') == '10.0.16')
            for rows in (first, second)]
    results = compare([observations(rows) for rows in (first, second, rust)])
    results['signed_dnssec'] = compare_dnssec(
        [dnssec_observations(rows) for rows in (first, second, rust)])
    report = dict(schema=3, case='S03-UDP-002', source_commit=commit,
                  runtime_source=capture_runtime_source(ROOT, commit),
                  sources=sources(commit, include_regressions=True, include_dnssec=True),
                  reference_processes=pids, assemblies=pins(), rustc=(record/'rustc').read_text().strip(),
                  executable_sha256={key: digest((record/path).read_bytes()) for key, path in
                                     [('rust', 'udp-budget'), ('reference', 'bin/UdpBudget.dll')]},
                  results=results)
    verify(report)
    (record/'boundaries.json').write_text(json.dumps(report, indent=2) + '\n')


def verify(report=None, *, require_current=True):
    """Verify UDP compatibility evidence and optionally require current source.

    Historical unit tests can validate the archived report against its pinned
    source commit while runtime changes are in progress. The evidence CLI keeps
    the default current-source requirement.
    """
    if report is None:
        report = json.loads(REPORT.read_bytes())
    commit = report['source_commit']
    validate_runtime_source(report['runtime_source'], ROOT, commit, require_current=require_current)
    ids = report['reference_processes']
    schema = report.get('schema')
    include_regressions = (
        schema == 2 or
        (schema == 1 and OPTIONAL_SOURCES[0] in report.get('sources', {}))
    )
    require(schema in (1, 2, 3) and report['case'] == 'S03-UDP-002' and
            len(ids) == len(set(ids)) == 2 and all(type(pid) is int and pid > 0 for pid in ids)
            and report['rustc'].startswith('rustc 1.99.1 ') and report['assemblies'] == pins()
            and set(report['executable_sha256']) == {'rust', 'reference'}
            and all(len(bytes.fromhex(value)) == 32 for value in report['executable_sha256'].values())
            and report['sources'] == sources(
                commit,
                current=require_current,
                include_regressions=include_regressions,
                include_dnssec=(schema == 3),
            ),
            'UDP boundary provenance differs')
    unsigned = {key: value for key, value in report['results'].items() if key != 'signed_dnssec'}
    require(json.dumps(unsigned, sort_keys=True) == json.dumps(compare(), sort_keys=True),
            'UDP boundary outcomes differ')
    if schema == 3:
        require(report['results'].get('signed_dnssec') == expected_dnssec_summary(),
                'signed DNSSEC boundary outcomes differ')
    return report['results']['udp_counts']


if __name__ == '__main__':
    print(verify())
