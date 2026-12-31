"""Build the S15-IO-001 listener-turn comparison in a private source archive."""

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess

from first_poll_build import BUILD, DISPATCH, HERE, INGRESS, ROOT, change, patch_dispatch, sha
from idle_build import MODULE, install
from referral import require_loopback
from reuse_build import INPUTS


REVISION = 'f0aedd8d24b2ad3f6f91c3e87023130d2d064539'
ACTORS = ('stock', 'first', 'bounded', 'bounded-pool')
TURN = 'crates/tdns-transport/src/turn.rs'
DEST = 'crates/tdns-transport/src/udp_destination.rs'
CHECKS = ('ready_burst_yields', 'pending_request_and_peer_fairness',
          'request_timeout_and_shutdown', 'blocked_write_and_recovery')


def patch_turn(root):
    shutil.copyfile(HERE / 'turn.rs', root / TURN)
    change(root / INPUTS[0], 'mod first_poll;', 'mod first_poll;\nmod turn;')
    path = root / INGRESS
    change(path, '    let mut dispatched_since_retry = false;',
           '    let mut turn = crate::turn::Turn::default();\n    let mut dispatched_since_retry = false;')
    change(path, 'incoming = destination.receive(&socket, &mut buffer) =>',
           'incoming = turn.receive(destination.receive(&socket, &mut buffer)) =>')
    change(path, '''                if crate::first_poll::dispatch(&mut active, ip, operation).await {
                    dispatched_since_retry = true;
                }''', '''                let inline = active.pending.is_empty();
                if crate::first_poll::dispatch(&mut active, ip, operation).await {
                    dispatched_since_retry = true;
                }
                if inline {
                    turn.attempted().await;
                }''')


def sources():
    files = ('turn_build.py', 'turn.rs', 'turn_checks.rs', 'first_poll_build.py', 'first_poll.rs',
             'idle_build.py', 'reuse_build.py', 'reuse.rs', 'overlay.py')
    return {p: sha(HERE / p) for p in files}


def run_tests(root, source, names):
    deps = root / 'target/release/deps'
    test = root / 'target/turn-tests'
    args = ['rustc', '+1.99.1', '--edition=2024', '--test', source, '-L', f'dependency={deps}']
    for crate in ('tokio', 'tdns_transport'):
        library, = deps.glob(f'lib{crate}-*.rlib')
        args.extend(['--extern', f'{crate}={library}'])
    subprocess.run([*args, '-o', test], check=True)
    for name in names:
        # Process-wide counters start at zero for every scenario.
        result = subprocess.run([test, '--exact', name], text=True, stdout=subprocess.PIPE, timeout=15)
        if result.returncode or 'test result: ok. 1 passed;' not in result.stdout:
            raise ValueError(f'failed or missing test {name}\n{result.stdout}')
        print('passed', name, flush=True)


def check_dispatch(root):
    run_tests(root, root / 'crates/tdns-transport/tests/admission.rs',
              ['default_udp_admission_counts_and_recovers',
               'ready_udp_burst_reuses_completed_peer_and_global_slots'])
    run_tests(root, root / 'crates/tdns-transport/tests/ingress_recovery.rs',
              ['s05_admission_001_udp_handler_panic_keeps_listener_and_peer_slot'])
    run_tests(root, HERE / 'turn_checks.rs',
              ['turn::tests::s15_io_001_yield_after_eight_and_reset_when_receive_waits', *CHECKS[:-1]])
    # A loopback send rarely blocks. Inject a permanently pending write only
    # in a separate build, below the real timeout and above the socket call.
    path = root / DEST
    original = path.read_bytes()
    marker = '        let sent = if self.bound.ip().is_unspecified() {'
    try:
        change(path, marker, '''        if reply.starts_with(&[0xbe, 0xef]) {
            std::future::pending::<()>().await;
        }
''' + marker)
        subprocess.run(BUILD, cwd=root, check=True)
        run_tests(root, HERE / 'turn_checks.rs', CHECKS[-1:])
        return sha(path)
    finally:
        path.write_bytes(original)


def variants(root, output):
    require_loopback()
    record = dict(commit=REVISION, command=BUILD, lock=sha(root / 'Cargo.lock'),
                  sources=sources(), actors={})
    files = [*INPUTS, DEST]
    for actor in ACTORS:
        if actor == 'first':
            patch_dispatch(root)
            files.append(DISPATCH)
        elif actor == 'bounded':
            patch_turn(root)
            files.append(TURN)
        elif actor == 'bounded-pool':
            install(root, 'copy-pool')
            files.append(MODULE)
        if actor != 'stock':
            subprocess.run(BUILD, cwd=root, check=True)
            shutil.copyfile(root / 'target/release/tdnsd', output / actor)
            (output / actor).chmod(0o700)
        record['actors'][actor] = dict(binary=sha(output / actor),
                                        inputs={p: sha(root / p) for p in files})
        if actor == 'bounded':
            record['blocked_send_fixture'] = check_dispatch(root)
    if record['sources'] != sources():
        raise ValueError('builder inputs changed')
    (output / 'turn.json').write_text(json.dumps(record, indent=2) + '\n')


def build(root):
    require_loopback()
    root.mkdir(mode=0o700)
    with subprocess.Popen(['git', 'archive', REVISION, 'Cargo.toml', 'Cargo.lock',
                           'rust-toolchain.toml', 'vendor', 'crates'], cwd=ROOT, stdout=subprocess.PIPE) as archive:
        subprocess.run(['tar', '-x', '-C', root], stdin=archive.stdout, check=True)
        if archive.wait():
            raise RuntimeError('source archive failed')
    os.environ.update(CARGO_INCREMENTAL='0', CARGO_BUILD_JOBS='3')
    subprocess.run(BUILD, cwd=root, check=True)
    shutil.copy2(root / 'target/release/tdnsd', root / 'stock')
    variants(root, root)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('new_directory', type=Path)
    build(parser.parse_args().new_directory.resolve())
