"""Rebuild paired stock and cache-observed encrypted option tests in separate targets."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

from capture_encrypted_options import CASES, ROOT, inputs, sha
from capture_padding_regression import BUILDS, binaries
from capture_process import run_trial
from compare_policy_lists import require
import observe_admission_cache as admission
from runtime_source import capture_runtime_source

REPLY = Path('crates/tdns-resolver/src/reply.rs')
NAMES = ('dot-forward.lab.example.com.', 'doh-forward.lab.example.com.')
TESTS = (
    'edns::s05_forward_004_native_encrypted_reply_padding_is_hop_local',
    'edns::s05_pos_ede_admission_native_dot_and_doh2',
    's05_forward_004_padding_stays_on_the_encrypted_upstream_hop',
    's05_forward_004_reply_padding_is_independent_of_query_padding',
    'edns::s03_ede_options_compact_valid_preserves_surviving_bytes_and_order',
)


def replace_once(text, anchor, replacement):
    require(text.count(anchor) == 1, 'observer source anchor changed')
    return text.replace(anchor, replacement)


def overlay():
    # Allow only the two controlled owners. Each daemon has one question.
    # DO-clear clients can hit the signature-capable entry of the same name.
    probe = (ROOT / admission.PROBE).read_text()
    start, end = probe.index('    if !matches!('), probe.index('    let entries =')
    probe = probe[:start] + '''    if !matches!(name.as_str(), "dot-forward.lab.example.com." | "doh-forward.lab.example.com.") {
        return None;
    }
    let base = State::base(key);
''' + probe[end:]
    probe = replace_once(probe, '.filter(|(candidate, _)| State::base(candidate) == base)',
                         '.filter(|(candidate, _)| candidate.query == key.query)')
    probe = replace_once(probe, '"positive": cached.answer.positive(),', '''
                "positive": cached.answer.positive(),
                "edns": cached.answer.message.edns.is_some(),
                "additional": cached.answer.message.additionals.len(),
                "authorities": cached.answer.message.authorities.len(),
                "answers": cached.answer.message.answers.iter().map(|rr| {
                    serde_json::json!([rr.name.to_ascii(), rr.ttl, rr.data.to_string()])
                }).collect::<Vec<_>>(),''')
    return {
        REPLY: replace_once((ROOT / REPLY).read_text(), '    message: Message,\n    pub ttl:',
                            '    pub(super) message: Message,\n    pub ttl:'),
        admission.POOL: admission.overlay((ROOT / admission.POOL).read_text(), probe),
    }


def prepare(checkout):
    require(checkout.resolve() != ROOT and not subprocess.check_output(
        ['git', 'status', '--porcelain'], cwd=checkout), 'need a separate clean observer worktree')
    require(subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=checkout)
            == subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT), 'observer revision differs')
    for path, content in overlay().items():
        (checkout / path).write_text(content)


def cache_rows(lines, test, role):
    rows = [json.loads(line[len(admission.MARKER):]) for line in lines if line.startswith(admission.MARKER)]
    if role == 'stock' or test not in TESTS[:2]:
        require(not rows, 'unexpected admission snapshots')
        return []
    cases = ([dict(id=label, diagnostics=[]) for label in ('unpadded', 'padded')]
             if test == TESTS[0] else inputs())
    require(len(rows) == 4 * len(cases), 'missing publication or warm snapshot')
    results = []
    for index, (owner, case) in enumerate((owner, case) for owner in NAMES for case in cases):
        publish, warm = rows[2 * index:2 * index + 2]
        pid, charge = publish['pid'], publish['bytes']
        require(type(pid) is int and pid > 0 and type(charge) is int and charge > 0, 'bad observer identity or charge')
        diagnostics = [bytes(value).hex() for value in case['diagnostics']]
        for event, selected, row in [('publish', None, publish), ('warm', True, warm)]:
            entry = dict(positive=True, ttl=60, validating=False, stale_allowed=True, negative_with_soa=False,
                         fresh=True, eligible=True, need_signatures=True, signatures_requested=True,
                         edns=False, ecs=None, client_source=None, retry_set=False, charge=charge,
                         diagnostics_hex=diagnostics, selected_entry_matches=selected, additional=0, authorities=0,
                         answers=[[owner, 60, '192.0.2.45']])
            expected = dict(pid=pid, event=event, name=owner, route=0, generation=0, unchecked=False,
                            entries=[entry], failure=None, flights=0, scopes=0, global_entries=1, global_failures=0,
                            global_flights=0, order=1, bytes=charge, cached=selected)
            require(json.dumps(row, sort_keys=True) == json.dumps(expected, sort_keys=True),
                    f"retained data, accounting or selection differs for {owner} {case['id']} {event}")
        results.append(dict(pid=pid, owner=owner, case=case['id'], charge=charge,
                            diagnostics=publish['entries'][0]['diagnostics_hex'],
                            address=publish['entries'][0]['answers'][0][2], ttl=publish['entries'][0]['ttl'],
                            opt=publish['entries'][0]['edns'], selected=warm['entries'][0]['selected_entry_matches']))
    if test == TESTS[0]:
        require(all(results[i]['charge'] == results[i+1]['charge'] for i in (0, 2)), 'padding changed cache charge')
    return results


def worker(test, name, outer):
    child = os.readlink('/proc/self/ns/net')
    require(child != outer and [r['ifname'] for r in json.loads(subprocess.check_output(
        ['ip', '-j', 'link']))] == ['lo'], 'worker must be loopback isolated')
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True)
    print(json.dumps(dict(parent=outer, child=child, pid=os.getpid())), flush=True)
    os.execv(test, [test, '--exact', name, '--nocapture'])


def build(work, role):
    source = ROOT if role == 'stock' else work / 'instrumented'
    if role == 'observer':
        subprocess.run(['git', 'worktree', 'add', '--detach', source, 'HEAD'], cwd=ROOT, check=True)
        prepare(source)
    folder = work / role
    folder.mkdir(parents=True)
    env = os.environ | dict(CARGO_BUILD_JOBS='6', CARGO_NET_OFFLINE='true', CARGO_INCREMENTAL='0',
                            CARGO_PROFILE_DEV_DEBUG='0', CARGO_PROFILE_TEST_DEBUG='0',
                            CARGO_TARGET_DIR=str(folder / 'target'))
    for log, args in BUILDS.items():
        with (folder / log).open('xb') as stream:
            subprocess.run(['cargo', '+1.99.1', *args], cwd=source, env=env, stdout=stream, check=True)


def collect(work, commit, *, replay=False):
    runtime = capture_runtime_source(ROOT, commit)
    overlays = overlay()
    checkout = work / 'instrumented'
    require(subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=checkout, text=True).strip() == commit
            and set(subprocess.check_output(['git', 'diff', '--name-only', 'HEAD'], cwd=checkout,
                                            text=True).splitlines()) == set(map(str, overlays))
            and all((checkout / path).read_text() == content for path, content in overlays.items()),
            'unexpected observer sources')
    variants = {}
    seen = set()
    for role in ('stock', 'observer'):
        folder = work / role
        test, daemon = binaries(folder)
        digests = sha(test), sha(daemon)
        trials = []
        for repeat in ('a', 'b'):
            for index, name in enumerate(TESTS):
                log = folder / f'{repeat}-{index}.log'
                if not replay:
                    require(not log.exists(), 'do not overwrite trial logs')
                    pid = run_trial(['unshare', '-Urn', sys.executable, '-B', __file__, str(work),
                                     '--worker', str(test), name, os.readlink('/proc/self/ns/net')],
                                    cwd=ROOT, log=log, timeout=40)
                first, *lines = log.read_text().splitlines()
                actor = json.loads(first)
                require((replay or actor['pid'] == pid) and actor['child'] != actor['parent']
                        and lines.count(f'test {name} ... ok') == 1
                        and sum(line.startswith('test result: ok. 1 passed; 0 failed; 0 ignored;')
                                for line in lines) == 1, 'wrong worker or incomplete test')
                cache = cache_rows(lines, name, role)
                for process in [actor['pid'], *(row['pid'] for row in cache)]:
                    require(process not in seen, 'reused worker or daemon')
                    seen.add(process)
                require(digests == (sha(test), sha(daemon)), 'test or daemon changed')
                trials.append(dict(repeat=repeat, test=name, worker=actor, log_sha256=sha(log), cache=cache))
            print(role, repeat, 'verified', flush=True)
        variants[role] = dict(test_sha256=digests[0], daemon_sha256=digests[1], trials=trials,
                              build_logs={log: sha(folder / log) for log in BUILDS})
    require(variants['stock']['daemon_sha256'] != variants['observer']['daemon_sha256'],
            'observer substituted for stock')
    rustc = subprocess.check_output(['rustc', '+1.99.1', '--version'], text=True).strip()
    require(rustc.startswith('rustc 1.99.1 '), 'unexpected compiler')
    sources = [Path(__file__), ROOT / admission.PROBE, Path(admission.__file__), CASES, CASES.with_name('original.json'),
               ROOT / 'tools/reference/capture_process.py', ROOT / 'tools/reference/capture_padding_regression.py',
               ROOT / 'tools/reference/capture_encrypted_options.py', ROOT / 'Cargo.lock']
    return dict(schema=1, commit=commit, runtime=runtime, rustc=rustc, features='default',
                sources={str(path.relative_to(ROOT)): sha(path) for path in sources},
                overlay={str(p): hashlib.sha256(text.encode()).hexdigest() for p, text in overlays.items()},
                variants=variants)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('work', type=Path)
    action = parser.add_mutually_exclusive_group()
    action.add_argument('--worker', nargs=3, help=argparse.SUPPRESS)
    action.add_argument('--replay', action='store_true')
    action.add_argument('--built', action='store_true', help='use previously built isolated targets')
    args = parser.parse_args()
    work = args.work.resolve()
    if args.worker:
        worker(*args.worker)
    report = work / 'candidate.json'
    if args.replay:
        old = json.loads(report.read_bytes())
        require(collect(work, old['commit'], replay=True) == old, 'candidate replay differs')
    else:
        commit = admission.git('rev-parse', 'HEAD')
        capture_runtime_source(ROOT, commit)
        if not args.built:
            for role in ('stock', 'observer'):
                build(work, role)
        with report.open('x') as output:
            json.dump(collect(work, commit), output, indent=2)
            output.write('\n')
