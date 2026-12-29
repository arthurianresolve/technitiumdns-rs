"""Reconstruct per-view ECS scope counts from the pinned S05-ECS-001 overlap trial."""

from collections import Counter, defaultdict
import gzip
import hashlib
import json
from pathlib import Path


CAPTURE = Path('evidence/s05/overlap-views/rust-0ffdc971.json.gz')
# Same reviewed archive as tools/reference/verify_overlap_views.py.
CAPTURE_SHA = 'bb0795a27f27707ac7656551e6653e5861b593f348cacd708db7aa1ca0f3b1c2'
SOURCE = '0ffdc97148893ce0499b3dc5fa8cf8a618eeeaee'


def distribution(root: Path) -> dict:
    """Count publication ordinals, since the observer sorts each snapshot."""
    data = (root / CAPTURE).read_bytes()
    if hashlib.sha256(data).hexdigest() != CAPTURE_SHA:
        raise ValueError('MI-028 overlap evidence differs from the pinned archive')
    reports = json.loads(gzip.decompress(data))
    families = {4: Counter(), 6: Counter()}
    for position in ('default', 'conditional', 'native'):
        report = reports[f'observer-{position}']
        if (report['source_commit'] != SOURCE or report['case'] != 'S05-ECS-001'
                or report['role'] != 'observer' or report['position'] != position
                or len(report['results']) != 256):
            raise ValueError('overlap observer identity or profile count differs')
        for row in report['results']:
            totals = families[row['family']]
            totals['processes'] += 1
            published = defaultdict(list)
            for snapshot, reply in zip(row['snapshots'], row['replies'], strict=True):
                if snapshot['truncated'] or snapshot['pid'] != row['process']:
                    raise ValueError('incomplete or unrelated overlap snapshot')
                # This workload has a single A/IN question. The native cache
                # strips ECS and client source from its base key.
                fields = ('name', 'route', 'generation', 'unchecked', 'need_signatures')
                namespace = tuple(snapshot[k] for k in fields)
                entries = [e for e in snapshot['entries'] if tuple(e[k] for k in fields) == namespace]
                retained = {e['network'] for e in entries}
                order = published[namespace]
                if snapshot['event'] == 'publish':
                    added = retained.difference(order)
                    if len(added) != 1 or len(retained) != len(order) + 1:
                        raise ValueError('overlap workload is no longer append-only')
                    order.append(added.pop())
                    totals[f'published_with_{len(order)}_scopes'] += 1
                elif snapshot['event'] == 'warm' and snapshot['cached'] is True:
                    selected = [e for e in entries if e['selected'] is True]
                    if (len(selected) != 1 or retained != set(order)
                            or len(entries) != len(retained) or len(order) != 2
                            or selected[0]['answer_scope'] != f"Some(Reported({reply['ecs']['scope']}))"):
                        raise ValueError('ambiguous selection or changed private view')
                    ordinal = order.index(selected[0]['network']) + 1
                    totals[f'warm_two_scopes_publication_{ordinal}'] += 1
                else:
                    raise ValueError('unexpected overlap snapshot event')
    return {
        'case': 'S05-ECS-001', 'source_commit': SOURCE,
        'archive': str(CAPTURE), 'sha256': CAPTURE_SHA,
        'counts': {f'ipv{k}': dict(v) for k, v in families.items()},
    }
