"""Reproduce the four pinned Q027 signed reference profiles on hosted CI."""
import json
import os
from pathlib import Path
import subprocess
import tempfile


def compare(case, folder):
    name = 'resolver-signed-' + case
    report, = folder.glob('*-comparison.json')
    observed = json.loads(report.read_bytes())
    expected = json.loads((Path('evidence/s05') / (name + '-reference.json')).read_bytes())
    if case == 'stale':
        # The frozen A report predates recording DO. Require it on every new reply.
        for trial in expected['trials']:
            for reply in trial['replies']:
                reply['dnssec_ok'] = True
    if case == 'stale-expiry':
        # PIDs and actual time past expiry vary. Require two independent,
        # strictly post-expiry observations before comparing the full results.
        ids = observed.pop('processes')
        margins = observed.pop('expiry_margins_seconds')
        if (len(ids) != 2 or len(set(ids)) != 2 or len(margins) != 2
                or any(type(x) is not int or x <= 0 for x in ids + margins)):
            raise ValueError('missing independent expired-signature captures')
        print('observed expiry margins', margins)
        del expected['processes'], expected['expiry_margins_seconds']
    if observed != expected:
        raise ValueError(f'{name} differs in {[k for k in expected if expected[k] != observed.get(k)]}')
    print('reproduced', name, len(observed['trials']), 'trials')


def main():
    if os.environ.get('RUNNER_ENVIRONMENT') != 'github-hosted':
        raise RuntimeError('use capture_resolver_validation.sh directly outside hosted CI')
    source = Path(__file__).with_name('capture_resolver_validation.sh')
    script = source.read_text()
    start = script.index('        trial="$trial" timeout')
    end = script.index('            binary=$1', start)
    # Network setup alone is privileged. Both the peer and .NET server run
    # without privilege, in the same private namespace as the original runner.
    launcher = """        timeout "$trial_timeout" sudo -n unshare --net -- sh -ec '
            ip link set lo up
            sysctl -qw net.ipv4.ip_unprivileged_port_start=0
            uid=$1 gid=$2
            shift 2
            exec setpriv --reuid="$uid" --regid="$gid" --clear-groups --no-new-privs "$@"
        ' setup "$(id -u)" "$(id -g)" env "trial=$trial" "HOME=$HOME" "DOTNET_ROOT=$DOTNET_ROOT" "DOTNET_CLI_HOME=$DOTNET_CLI_HOME" DOTNET_CLI_TELEMETRY_OPTOUT=1 sh -ec '
"""
    with tempfile.NamedTemporaryFile('w', dir=source.parent) as copy:
        copy.write(script[:start] + launcher + script[end:])
        copy.flush()
        subprocess.run(['bash', '-n', copy.name], check=True)
        for case in ('stale', 'stale-retry', 'stale-aaaa', 'stale-expiry'):
            base = Path('.reference') / f'resolver-signed-{case}-runs'
            before = set(base.glob('run.*'))
            subprocess.run(['bash', copy.name, '--' + case], check=True)
            folder, = set(base.glob('run.*')) - before
            compare(case, folder)


if __name__ == '__main__':
    main()
