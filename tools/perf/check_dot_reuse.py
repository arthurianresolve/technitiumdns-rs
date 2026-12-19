"""S03-EGRESS-001 / S05-FAILURE-001. Use real cache misses to measure TLS reuse."""
import json
from pathlib import Path
import subprocess
import sys


def profile(binary):
    harness = Path(__file__).with_name('profile_forwarding_tls.py')
    output = subprocess.check_output(
        [sys.executable, '-B', str(harness), '--binary', binary, '--questions', '64', '--runs', '3'],
        text=True, timeout=50)
    provenance, *runs = map(json.loads, output.splitlines())
    print(provenance, flush=True)
    if len(runs) != 3:
        raise ValueError('incomplete DoT profile')
    for row in runs:
        print({k: v for k, v in row.items() if not isinstance(v, list)}, flush=True)
        if (row['upstream_queries'] != 65 or len(row['cold_us']) != 64 or len(row['warm_us']) != 64
                or row['tls_handshakes_after_cold'] != row['tls_handshakes_after_warm']):
            raise ValueError('unexpected upstream count or warm connection')
    return [row['tls_handshakes_after_cold'] for row in runs]


if __name__ == '__main__':
    baseline, candidate = map(profile, sys.argv[1:])
    if baseline != [65] * 3 or candidate != [1] * 3:
        raise ValueError(f'expected one handshake per sequential batch: {baseline} vs {candidate}')
