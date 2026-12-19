"""Private CI worktree only. Never change the release source tree."""
from pathlib import Path
import os
import subprocess

root = Path(__file__).parent
if (os.environ.get('GITHUB_ACTIONS') != 'true' or not Path('.git').is_file()
        or subprocess.check_output(['git', 'status', '--porcelain', '--', 'crates'])):
    raise RuntimeError('expected a clean disposable CI worktree')

store = Path('crates/tdns-authority/src/store.rs')
src = store.read_text()
point = '            let previous = {\n                let mut live = self.active.write()'
if src.count(point) != 1 or src.index('sync(&self.directory)') >= src.index(point):
    raise RuntimeError('durable publication point changed')
store.write_text(src.replace(point, '''            if snapshot.generation() == 2 {
                eprintln!("tdnsd: authority boundary synced 2");
                loop {
                    std::thread::park();
                }
            }
''' + point))
for target, supplement in [
    ('tdnsd/tests/authority/forwarder_zone.rs', 'publication.rs'),
    ('tdns-resolver/src/pool/tests.rs', 'timers.rs'),
]:
    with (Path('crates') / target).open('a') as out:
        out.write('\n' + (root / supplement).read_text())
