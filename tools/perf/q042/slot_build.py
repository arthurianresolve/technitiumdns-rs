"""Add one reusable request slot to the fixed, bounded UDP comparison."""

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess

from turn_build import (BUILD, DEST, DISPATCH, HERE, INGRESS, REVISION, ROOT, change, check_dispatch,
                        patch_dispatch, patch_turn, require_loopback, sha)
from turn_trial import require, verify_build


ACTORS = ('stock', 'first', 'bounded', 'slot')


def patch_slot(root):
    patch_dispatch(root)
    patch_turn(root)
    shutil.copyfile(HERE / 'slot.rs', root / DISPATCH)
    init = '    let mut turn = crate::turn::Turn::default();'
    change(root / INGRESS, init, init + '\n    let mut spare = None;')
    change(root / INGRESS, 'dispatch(&mut active, ip, operation).await',
           'dispatch(&mut active, ip, operation, &mut spare).await')


def verify_slot(build):
    previous = build['turn_build']
    verify_build(previous)
    actors = build['actors']
    require(tuple(actors) == ACTORS and len({a['binary'] for a in actors.values()}) == 4
            and build['builder'] == sha(Path(__file__))
            and all(actors[a] == previous['actors'][a] for a in ACTORS[:-1]), 'slot controls changed')
    base, slot = (actors[a]['inputs'] for a in ('bounded', 'slot'))
    require(slot[INGRESS] != base[INGRESS]
            and slot == {**base, INGRESS: slot[INGRESS], DISPATCH: sha(HERE / 'slot.rs')}
            and slot[DEST] != previous['blocked_send_fixture'], 'slot patch differs')


def candidate(root, controls):
    require_loopback()
    previous = json.loads((controls / 'turn.json').read_bytes())
    verify_build(previous)
    actors = {a: previous['actors'][a] for a in ACTORS[:-1]}
    require(sha(root / 'Cargo.lock') == previous['lock']
            and sha(root / 'stock') == actors['stock']['binary'], 'fresh stock build differs')
    for actor in ('first', 'bounded'):
        require(sha(controls / actor) == actors[actor]['binary'], 'control binary changed')
        shutil.copy2(controls / actor, root / actor)
    patch_slot(root)
    subprocess.run(BUILD, cwd=root, check=True)
    shutil.copy2(root / 'target/release/tdnsd', root / 'slot')
    files = actors['bounded']['inputs']
    actors['slot'] = dict(binary=sha(root / 'slot'), inputs={p: sha(root / p) for p in files})
    build = dict(turn_build=previous, builder=sha(Path(__file__)), actors=actors)
    verify_slot(build)
    require(check_dispatch(root) == previous['blocked_send_fixture'], 'write fixture changed')
    (root / 'slot.json').write_text(json.dumps(build, indent=2) + '\n')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('controls', type=Path)
    parser.add_argument('new_directory', type=Path)
    args = parser.parse_args()
    require_loopback()
    root = args.new_directory.resolve()
    root.mkdir(mode=0o700)
    archive = subprocess.check_output(['git', 'archive', REVISION, 'Cargo.toml', 'Cargo.lock',
                                       'rust-toolchain.toml', 'vendor', 'crates'], cwd=ROOT)
    subprocess.run(['tar', '-x', '-C', root], input=archive, check=True)
    os.environ.update(CARGO_INCREMENTAL='0', CARGO_BUILD_JOBS='3')
    subprocess.run(BUILD, cwd=root, check=True)
    shutil.copy2(root / 'target/release/tdnsd', root / 'stock')
    candidate(root, args.controls.resolve())
