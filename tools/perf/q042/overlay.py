"""Build a disposable Linux S15-IO-001 daemon without editing the product tree."""

import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]


def change(path, old, new):
    source = path.read_text()
    if source.count(old) != 1:
        raise ValueError(f'unexpected number of injection sites for {old!r} in {path.name}')
    path.write_text(source.replace(old, new))


def install(root):
    transport = root / 'crates/tdns-transport/src'
    ingress = transport / 'ingress.rs'
    engine = root / 'crates/tdns-engine/src/lib.rs'
    shutil.copyfile(HERE / 'receiver.rs', transport / 'receiver.rs')
    change(transport / 'lib.rs', 'mod ingress;', 'mod ingress;\npub mod receiver;')
    change(ingress, 'match UdpSocket::bind(tcp.local_addr()?).await {',
           'match crate::receiver::bind(tcp.local_addr()?).await {')
    change(ingress, 'let mut active = Tasks::new(local_limits, Transport::Udp);',
           '''let mut input = crate::receiver::Input::new(&socket, maximum, proxy.is_none() && clients.is_none())?;
    let mut active = crate::receiver::Dispatch::new(local_limits, input.workers);''')
    change(ingress, '''Some(done) = active.pending.join_next_with_id(), if !active.pending.is_empty() => active.finish(done)?,
            incoming = destination.receive(&socket, &mut buffer) => {''',
           '''done = active.complete(), if active.busy() => done?,
            incoming = input.receive(destination, &socket, &mut buffer) => {''')
    change(ingress, 'let payload = payload.to_vec();', 'let payload = input.copy(payload);')
    change(ingress, '''                }));
            }
        }
    }
    active.pending.shutdown().await;
    Ok(())
}

fn canonical_peer''', '''                }))?;
            }
        }
    }
    input.stop().await;
    active.stop().await;
    Ok(())
}

fn canonical_peer''')
    change(engine, '        // Never answer a response packet or process an unverified signature.',
           '''        if ingress.transport == Transport::Udp {
            tdns_transport::receiver::recycle(payload);
        }
        // Never answer a response packet or process an unverified signature.''')


def sha(path):
    with path.open('rb') as binary:
        return hashlib.file_digest(binary, 'sha256').hexdigest()


INPUTS = ('crates/tdns-transport/src/lib.rs', 'crates/tdns-transport/src/ingress.rs',
          'crates/tdns-engine/src/lib.rs')
RECEIVER = 'crates/tdns-transport/src/receiver.rs'


def receipt(source, binary):
    """Bind the disposable daemon to the patched files used to compile it."""
    return dict(binary=sha(binary), patcher=sha(Path(__file__)), lock=sha(source / 'Cargo.lock'),
                commit=subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip(),
                sources={name: sha(source / name) for name in (*INPUTS, RECEIVER)})


def verify_receipt(manifest, binary):
    """Reapply the patch to clean inputs independently of the original build directory."""
    with tempfile.TemporaryDirectory() as work:
        source = Path(work)
        for name in (*INPUTS, 'Cargo.lock'):
            target = source / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / name, target)
        install(source)
        if manifest != receipt(source, binary):
            raise ValueError('overlay identity differs')


def clean_commit():
    """Reject ignored Cargo overrides as well as edited runtime inputs."""
    if subprocess.check_output(['git', 'status', '--porcelain', '--', 'crates', 'vendor',
                                'Cargo.lock', 'Cargo.toml', 'rust-toolchain.toml', '.cargo'], cwd=ROOT):
        raise ValueError('build requires a clean runtime tree')
    if subprocess.check_output(['git', 'ls-files', '--others', '--ignored', '--exclude-standard', '--', '.cargo'],
                               cwd=ROOT):
        raise ValueError('build requires a clean Cargo configuration')
    return subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()


def build(folder):
    commit = clean_commit()
    folder = folder.resolve()
    folder.mkdir(parents=True)
    source = folder / 'source'
    source.mkdir()
    for name in ('crates', 'vendor', '.cargo', 'Cargo.toml', 'Cargo.lock', 'rust-toolchain.toml'):
        path = ROOT / name
        if path.is_dir():
            shutil.copytree(path, source / name, ignore=shutil.ignore_patterns('target', '.git'))
        elif path.exists():
            shutil.copyfile(path, source / name)
    install(source)
    command = ['cargo', '+1.99.1', 'build', '--locked', '--offline', '--release', '-p', 'tdnsd',
               '--target-dir', str(folder / 'target')]
    subprocess.run(command, cwd=source, check=True)
    binary = folder / 'target/release/tdnsd'
    manifest = receipt(source, binary)
    if commit != clean_commit() or manifest['commit'] != commit:
        raise ValueError('checkout changed during overlay build')
    verify_receipt(manifest, binary)
    (folder / 'overlay.json').write_text(json.dumps(manifest, indent=2) + '\n')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('new_directory', type=Path)
    build(parser.parse_args().new_directory)
