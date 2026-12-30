"""S00 reference identity, TTL replay and S01–S03 foundation checks."""

import json
from pathlib import Path
import tempfile
from compare import compare, ROOT
from verify_foundation import verify_foundation
from verify_current_transport import verify_current_transport
from archived_s03_fixture import archived_root
from reviewed_evidence import verify_s00, verify_s03


def verify():
    folder = ROOT / 'evidence/s00'

    verify_s00(folder)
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

    verify_foundation(ROOT)
    print('S01 probe and S02 reference fixtures, provenance and condition vectors agree.')

    verify_s03(ROOT)
    verify_current_transport(archived_root())
    print('S03 archived summaries, Q045 counters and release slots agree with their measured source. '
          'Current inventory and profiles are checked separately. No historical pair credit transfers.')
