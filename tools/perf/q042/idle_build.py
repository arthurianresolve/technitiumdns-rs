"""Build ordinary UDP controls with a smaller pool and a single-request bypass."""

import argparse
import json
from pathlib import Path
import subprocess

from reuse_build import (BUILD, COPY, HERE, MODULE, REVISION, ROOT, advance, change,
                         compile_daemon, identity, sha)


ACTORS = ('stock', 'copy-pool', 'compact', 'busy')
INGRESS = 'crates/tdns-transport/src/ingress.rs'
SMALL = '''let payload = if payload.len() <= 1232 {
                    let mut storage = crate::reuse::take();
                    storage.extend_from_slice(payload);
                    storage
                } else {
                    payload.to_vec()
                };'''


def install(root, actor):
    if actor == 'copy-pool':
        advance(root, 'early')
        advance(root, 'copy-pool')
    elif actor == 'compact':
        # A spare byte distinguishes pooled storage from an exact-length
        # 1232-byte ordinary copy. Never retain larger fallback payloads.
        change(root / MODULE, 'const SIZE: usize = 4097;', 'const SIZE: usize = 1233;')
        change(root / MODULE, 'if payload.capacity() == SIZE {',
               'if payload.len() < SIZE && payload.capacity() == SIZE {')
        change(root / INGRESS, COPY, SMALL)
    elif actor == 'busy':
        change(root / INGRESS, 'if payload.len() <= 1232 {',
               'if !active.pending.is_empty() && payload.len() <= 1232 {')
    else:
        raise ValueError(f'unknown variant: {actor}')


def variants(root):
    records = {'stock': identity(root, 'stock')}
    for actor in ACTORS[1:]:
        install(root, actor)
        compile_daemon(root, actor)
        records[actor] = identity(root, actor)
    receipt = dict(commit=REVISION, command=BUILD, lock=sha(root / 'Cargo.lock'),
                   patchers={p: sha(HERE / p) for p in ('idle_build.py', 'reuse_build.py', 'reuse.rs')},
                   actors=records)
    (root / 'idle.json').write_text(json.dumps(receipt, indent=2) + '\n')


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
