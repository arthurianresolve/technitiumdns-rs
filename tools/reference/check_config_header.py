"""Replay DC preflight against the pinned server's header and body-read failures."""

import json
from pathlib import Path
import subprocess
import tempfile

from compare_policy_lists import require


ROOT = Path(__file__).resolve().parents[2]


def compare(inputs, original, candidate):
    seeds = [line.split('\t') for line in inputs.splitlines()]
    outcomes = list(map(json.loads, original.splitlines()))
    observed = [line.split('\t') for line in candidate.splitlines()]
    require(len(seeds) == 9, 'missing DC cases')
    for n, ((case, data), row, (name, verdict, consumed)) in enumerate(zip(seeds, outcomes, observed, strict=True), 1):
        wire = bytes.fromhex(data)
        require(name == row['id'] == case == f'S02-CONFIG-{n:03}', 'DC cases differ')
        if row['exception'] == 'InvalidDataException':
            reason = {'DNS Server config file format is invalid.': 'Magic',
                      'DNS Server config version not supported.': 'Version'}[row['message']]
            expected = f'Err({reason})'
            length = row['consumed']
        else:
            require(row['exception'] == 'EndOfStreamException' and row['consumed'] == len(wire),
                    'expected an incomplete DC stream')
            # Versions 1 and 7 reached the body reader. The Rust probe stops at the version.
            expected = 'Err(Truncated)' if len(wire) < 3 else f'Ok({wire[2]})'
            length = min(len(wire), 3)
        require(verdict == expected and int(consumed) == length, f'{case} DC header verdict differs')


def main():
    directory = ROOT / 'evidence/s02/config-header'
    inputs = (directory / 'inputs.tsv').read_text()
    original = (directory / 'reference.jsonl').read_text()
    with tempfile.TemporaryDirectory() as work:
        binary = Path(work) / 'config-header'
        command = ['rustc', '+1.99.1', '--edition=2024', '-Dwarnings', Path(__file__).with_name('config_header.rs'),
                   '-o', binary]
        subprocess.run([*command, '--test'], check=True)
        subprocess.run([binary], check=True)
        subprocess.run(command, check=True)
        before = (directory / 'inputs.tsv').read_bytes()
        for _ in range(2):
            compare(inputs, original, subprocess.check_output([binary], input=inputs, text=True))
        require((directory / 'inputs.tsv').read_bytes() == before, 'DC fixtures changed')
    print('Nine DC header cases matched twice. Body acceptance remains unmeasured.')


if __name__ == '__main__':
    main()
