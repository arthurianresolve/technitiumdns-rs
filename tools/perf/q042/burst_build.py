"""Build stock and S15-IO-001 experimental daemons from the same Git archive."""

import argparse
import json
from pathlib import Path
import shutil
import subprocess

from overlay import HERE, INPUTS, ROOT, change, clean_commit, sha


BUILD = ['cargo', '+1.99.1', 'build', '--release', '--locked', '--offline', '-p', 'tdnsd']
POLL = ROOT / 'tools/transport/udp_poll.rs'
MODULE = 'crates/tdns-transport/src/burst.rs'


def install(source):
    transport = source / 'crates/tdns-transport/src'
    ingress = transport / 'ingress.rs'
    shutil.copyfile(HERE / 'burst.rs', source / MODULE)
    (transport / 'burst').mkdir()
    shutil.copyfile(POLL, transport / 'burst/poll.rs')
    change(transport / 'lib.rs', 'mod ingress;', 'mod ingress;\npub mod burst;')
    change(ingress, '''    let mut dispatched_since_retry = false;
    tokio::pin!(shutdown);
    loop {''', '''    let mut dispatched_since_retry = false;
    let mut input = crate::burst::Input::new(&socket, proxy.is_none() && clients.is_none()
        && maximum == 4096 && limits.slots.get() == 128 && limits.slots_per_peer.get() == 16)?;
    tokio::pin!(shutdown);
    loop {
        let idle = active.pending.is_empty();''')
    change(ingress, 'incoming = destination.receive(&socket, &mut buffer) => {',
           'incoming = input.receive(destination, &socket, &mut buffer, idle) => {')
    change(ingress, 'let payload = payload.to_vec();', '''let output = input.output.clone();
                let payload = if input.owned {
                    buffer.truncate(length);
                    std::mem::take(&mut buffer)
                } else {
                    payload.to_vec()
                };''')
    change(ingress, 'destination.send(&socket, &reply, kernel_peer, listener)', '''async {
                        match output {
                            Some(tx) => crate::burst::send(tx, kernel_peer, reply, ingress.deadline).await,
                            None => destination.send(&socket, &reply, kernel_peer, listener).await,
                        }
                    }''')
    change(source / 'crates/tdns-engine/src/lib.rs',
           '        // Never answer a response packet or process an unverified signature.',
           '''        if ingress.transport == Transport::Udp {
            tdns_transport::burst::recycle(payload);
        }
        // Never answer a response packet or process an unverified signature.''')


def receipt(source, commit):
    return dict(commit=commit, command=BUILD, lock=sha(source / 'Cargo.lock'),
                patcher=sha(Path(__file__)), poll=sha(POLL),
                sources={name: sha(source / name) for name in (*INPUTS, MODULE)},
                binaries={name: sha(source / name) for name in ('stock', 'experiment')})


def compile_daemon(source, name):
    subprocess.run(BUILD, cwd=source, check=True)
    (source / 'target/release/tdnsd').rename(source / name)


def build(source):
    commit = clean_commit()
    source.mkdir()
    with subprocess.Popen(['git', 'archive', commit, 'Cargo.toml', 'Cargo.lock', 'rust-toolchain.toml',
                           'vendor', 'crates'], cwd=ROOT, stdout=subprocess.PIPE) as archive:
        subprocess.run(['tar', '-x', '-C', source], stdin=archive.stdout, check=True)
        if archive.wait():
            raise RuntimeError('source archive failed')
    compile_daemon(source, 'stock')
    install(source)
    compile_daemon(source, 'experiment')
    (source / 'burst.json').write_text(json.dumps(receipt(source, commit), indent=2) + '\n')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('new_directory', type=Path)
    build(parser.parse_args().new_directory.resolve())
