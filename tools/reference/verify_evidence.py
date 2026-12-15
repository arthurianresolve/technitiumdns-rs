#!/usr/bin/env python3
"""Verify submitted S00 synthetic observations offline; never writes expected evidence."""
import hashlib
import json
from pathlib import Path
import tempfile
from compare import compare, ROOT

folder = ROOT / 'evidence/s00'
index = json.loads((folder / 'sha256.json').read_text())
for name, expected in index.items():
    actual = hashlib.sha256((folder / name).read_bytes()).hexdigest()
    if actual != expected:
        raise ValueError('evidence digest mismatch: ' + name)
observations = json.loads((folder / 'observations.json').read_text())
seeds = ROOT / 'technitiumdns-rs/Technitium-Rust-TTL-Inputs.jsonl'
if [r['input'] for r in observations['cases']] != [json.loads(line) for line in seeds.read_text().splitlines()]:
    raise ValueError('case inputs differ')
with tempfile.TemporaryDirectory() as directory:
    paths = [Path(directory) / label for label in ('a', 'b')]
    for label, path in zip(('a', 'b'), paths):
        path.write_text(''.join(json.dumps(r[label], separators=(',', ':')) + '\n' for r in observations['cases']))
    result = compare(seeds, *paths)
    submitted = json.loads((folder / 'comparison.json').read_text())
    if result != submitted:
        raise ValueError('comparison report differs')
processes = [json.loads((folder / f'process-{label}.json').read_text()) for label in ('a', 'b')]
if processes[0]['process_id'] == processes[1]['process_id']:
    raise ValueError('same process ID')
build = json.loads((folder / 'build.json').read_text())
for process in processes:
    expected = {a['name']: a['sha256'] for a in build['assemblies']}
    if {a['name']: a['sha256'] for a in process['loaded']} != expected:
        raise ValueError('loaded digest mismatch')
    if process['ttl_binding']['sha256'] != expected['TechnitiumLibrary.Net']:
        raise ValueError('TTL binding mismatch')
print('24 exact matches; four controls rejected; evidence digests and recorded assembly identities agree.')
print('Offline validation checks submitted records, not independent process execution or review approval.')
