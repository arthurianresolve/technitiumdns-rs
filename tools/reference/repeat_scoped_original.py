"""Reproduce the frozen Q027/Q043 reports using their pinned .NET runners."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

CASES = (
    'stale', 'ecs', 'ecs-wire', 'ecs-views', 'ecs-expiry-wire',
    'ecs-special-wire', 'ecs-cap-wire', 'ecs-v6-cap-wire', 'ecs-zero-wire',
    'ecs-overlap-live', 'ecs-v6-overlap-live', 'ecs-covering-client',
    'ecs-v6-covering-client', 'ecs-covering-lower', 'ecs-v6-covering-lower',
    'ecs-v6-stale-covering', 'ecs-stale-zero-ttl',
)


def capture(path, case):
    stem = 'resolver-' + case
    records = Path('.reference') / (stem + '-runs')
    before = set(records.glob('run.*'))
    subprocess.run(['bash', str(path), '--' + case], check=True)
    folder, = set(records.glob('run.*')) - before
    report, = folder.glob('*-comparison.json')
    frozen = Path('evidence/s05') / (stem + '-reference.json')
    observed = json.loads(report.read_bytes())
    expected = json.loads(frozen.read_bytes())
    if observed != expected:
        differing = [k for k in observed.keys() | expected.keys()
                     if observed.get(k) != expected.get(k)]
        raise ValueError(f'{stem} differs in {differing}')
    print('reproduced', stem, hashlib.sha256(frozen.read_bytes()).hexdigest())


def main():
    source = Path(__file__).with_name('capture_resolver_reply.sh')
    if os.environ.get('RUNNER_ENVIRONMENT') != 'github-hosted':
        raise RuntimeError('use capture_resolver_reply.sh directly outside hosted CI')
    # Hosted Linux can restrict user namespaces. Change only the launcher in a
    # temporary sibling so the harness still resolves its root and fixture pins.
    script = source.read_text()
    old, = [line for line in script.splitlines() if 'unshare --user --map-root-user --net' in line]
    launcher = r'''    timeout "$trial_timeout" sudo -n unshare --net -- sh -ec "
        $ns_setup
        exec setpriv --reuid=$(id -u) --regid=$(id -g) --clear-groups --no-new-privs \"\$@\"
    " resolver-reply env "HOME=$HOME" "DOTNET_ROOT=$DOTNET_ROOT" "DOTNET_CLI_HOME=$DOTNET_CLI_HOME" DOTNET_CLI_TELEMETRY_OPTOUT=1 ''' + chr(92)
    failed = []
    with tempfile.NamedTemporaryFile('w', dir=source.parent) as copy:
        copy.write(script.replace(old, launcher))
        copy.flush()
        for case in CASES:
            print('capturing', case)
            try:
                capture(copy.name, case)
            except (ValueError, subprocess.CalledProcessError) as error:
                print(case, error)
                failed.append(case)
    if failed:
        raise RuntimeError(f'unreproduced reports {failed}')


if __name__ == '__main__':
    main()
