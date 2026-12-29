"""Build first-poll experiments alongside the idle trial's two original controls."""

import argparse
import json
from pathlib import Path
import shutil
import subprocess
import tempfile

from idle_build import BUILD, HERE, INGRESS, MODULE, REVISION, ROOT, change, compile_daemon, install, sha
from reuse_build import INPUTS


ACTORS = ('stock', 'copy-pool', 'first', 'first-pool')
DISPATCH = 'crates/tdns-transport/src/first_poll.rs'


def patch_dispatch(root):
    shutil.copyfile(HERE / 'first_poll.rs', root / DISPATCH)
    change(root / 'crates/tdns-transport/src/lib.rs', 'mod ingress;', 'mod ingress;\nmod first_poll;')
    change(root / INGRESS, '''                dispatched_since_retry = true;
                active.start(ip, crate::admission::run_request(permit,async move {''',
           '''                let operation = crate::admission::run_request(permit,async move {''')
    change(root / INGRESS, '''                }));
            }
        }
    }
    active.pending.shutdown().await;
    Ok(())
}

fn canonical_peer''', '''                });
                if crate::first_poll::dispatch(&mut active, ip, operation).await {
                    dispatched_since_retry = true;
                }
            }
        }
    }
    active.pending.shutdown().await;
    Ok(())
}

fn canonical_peer''')


def check_recovery(root):
    # Link the existing panic check against the actual release libraries.
    deps = root / 'target/release/deps'
    test = root / 'crates/tdns-transport/tests/ingress_recovery.rs'
    command = ['rustc', '+1.99.1', '--edition=2024', '--test', test, '-L', f'dependency={deps}']
    for crate in ('tokio', 'tdns_transport'):
        library, = deps.glob(f'lib{crate}-*.rlib')
        command.extend(['--extern', f'{crate}={library}'])
    subprocess.run([*command, '-o', root / 'recovery'], check=True)
    subprocess.run([root / 'recovery', '--exact',
                    's05_admission_001_udp_handler_panic_keeps_listener_and_peer_slot'], check=True)


def build(source):
    previous = json.loads((source / 'idle.json').read_bytes())
    actors = {name: previous['actors'][name] for name in ACTORS[:2]}
    if previous['commit'] != REVISION or any(sha(source / k) != v['binary'] for k, v in actors.items()):
        raise ValueError('idle trial controls changed')
    with tempfile.TemporaryDirectory(dir=source) as folder:
        root = Path(folder)
        with subprocess.Popen(['git', 'archive', REVISION, 'Cargo.toml', 'Cargo.lock',
                               'rust-toolchain.toml', 'vendor', 'crates'], cwd=ROOT, stdout=subprocess.PIPE) as archive:
            subprocess.run(['tar', '-x', '-C', root], stdin=archive.stdout, check=True)
            if archive.wait():
                raise RuntimeError('source archive failed')
        # Reuse build artifacts only from the same private archive and toolchain.
        (root / 'target').symlink_to(source / 'target', target_is_directory=True)
        patch_dispatch(root)
        for name in ACTORS[2:]:
            files = [*INPUTS, DISPATCH]
            if name == 'first-pool':
                install(root, 'copy-pool')
                files.append(MODULE)
            compile_daemon(root, name)
            if name == 'first':
                check_recovery(root)
            (root / name).rename(source / name)
            actors[name] = dict(binary=sha(source / name), inputs={p: sha(root / p) for p in files})
        receipt = dict(commit=REVISION, command=BUILD, lock=sha(root / 'Cargo.lock'),
                       patcher=sha(Path(__file__)), actors=actors)
        (source / 'first.json').write_text(json.dumps(receipt, indent=2) + '\n')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('idle_directory', type=Path)
    build(parser.parse_args().idle_directory.resolve())
