"""Build separate ordinary-socket S15-IO-001 controls in a private Git archive."""

import argparse
import json
from pathlib import Path
import shutil
import subprocess

from burst_build import BUILD, HERE, INPUTS, ROOT, change, compile_daemon, sha


REVISION = 'a5468c696506856209f9092b46885179f183e512'
ACTORS = ('stock', 'early', 'copy-pool', 'handoff')
MODULE = 'crates/tdns-transport/src/reuse.rs'
COPY = '''let mut storage = crate::reuse::take();
                storage.extend_from_slice(payload);
                let payload = storage;'''
HANDOFF = '''let mut next = crate::reuse::take();
                next.resize(buffer.len(), 0);
                let mut payload = std::mem::replace(&mut buffer, next);
                payload.truncate(length);'''


def advance(root, actor):
    """Each step changes only the previous experimental build in this archive."""
    transport = root / 'crates/tdns-transport/src'
    ingress = transport / 'ingress.rs'
    engine = root / 'crates/tdns-engine/src/lib.rs'
    if actor == 'early':
        marker = '        // Never answer a response packet or process an unverified signature.'
        change(engine, marker, '''        if ingress.transport == Transport::Udp {
            drop(payload);
        }
''' + marker)
    elif actor == 'copy-pool':
        shutil.copyfile(HERE / 'reuse.rs', root / MODULE)
        change(transport / 'lib.rs', 'mod ingress;', 'mod ingress;\npub mod reuse;')
        change(ingress, '    let mut dispatched_since_retry = false;', '''    let local = socket.local_addr()?;
    if !local.is_ipv4() || !local.ip().is_loopback() || proxy.is_some() || clients.is_some()
        || maximum != 4096 || limits.slots.get() != 128 || limits.slots_per_peer.get() != 16 {
        return Err(io::Error::other("reuse trial requires classic IPv4 loopback"));
    }
    let mut dispatched_since_retry = false;''')
        change(ingress, 'let payload = payload.to_vec();', COPY)
        change(engine, '            drop(payload);', '            tdns_transport::reuse::recycle(payload);')
    elif actor == 'handoff':
        change(ingress, COPY, HANDOFF)
    else:
        raise ValueError(f'unknown build step: {actor}')


def identity(root, actor):
    files = INPUTS if actor in ('stock', 'early') else (*INPUTS, MODULE)
    return dict(binary=sha(root / actor), inputs={p: sha(root / p) for p in files})


def variants(root):
    records = {'stock': identity(root, 'stock')}
    for actor in ACTORS[1:]:
        advance(root, actor)
        compile_daemon(root, actor)
        records[actor] = identity(root, actor)
    receipt = dict(commit=REVISION, command=BUILD, lock=sha(root / 'Cargo.lock'),
                   patcher=sha(Path(__file__)), actors=records)
    (root / 'reuse.json').write_text(json.dumps(receipt, indent=2) + '\n')


def build(root):
    root.mkdir()
    with subprocess.Popen(['git', 'archive', REVISION, 'Cargo.toml', 'Cargo.lock',
                           'rust-toolchain.toml', 'vendor', 'crates'], cwd=ROOT, stdout=subprocess.PIPE) as archive:
        subprocess.run(['tar', '-x', '-C', root], stdin=archive.stdout, check=True)
        if archive.wait():
            raise RuntimeError('source archive failed')
    compile_daemon(root, 'stock')
    variants(root)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('new_directory', type=Path)
    build(parser.parse_args().new_directory.resolve())
