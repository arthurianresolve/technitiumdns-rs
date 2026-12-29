"""Declared workload, process order and expected replies for S15-IO-001."""

VARIANTS = ('control', 'queue', 'pool', 'workers', 'single', 'single-queue', 'shared', 'reuseport', 'batch', 'batch-queue')
PAIRS = 5
ROUNDS = 16
SCOPES = {'warm': ['warm'] * 8, 'negative': ['negative'] * 8, 'cold': ['cold'] * 8,
          'mixed': ['warm', 'negative', 'warm', 'cold'] * 2}
REGULAR = ('authority', 'policy', 'warm', 'cold', 'negative', 'mixed')
NATIVE = (*REGULAR, 'single', 'distributed', 'recovery')
COLUMNS = ['offered', 'replies', 'peer', 'elapsed_ns', 'p50_us', 'p95_us', 'p99_us', 'cpu_ticks', 'peak_kib']


def schedule():
    for index in range(PAIRS):
        for actor in (('stock', 'technitium') if index % 2 else ('technitium', 'stock')):
            yield index, actor
    for index in range(PAIRS):
        order = VARIANTS[index:] + VARIANTS[:index]
        for actor in (reversed(order) if index % 2 else order):
            yield index, actor


def expectations(name):
    """Use the declared admission caps, never infer them from the observed replies."""
    if name in ('single', 'distributed'):
        limit = 16 if name == 'single' else 128
        return [(n, min(n, limit), min(n, limit)) for n in (limit - 1, limit, limit + 1)]
    if name == 'recovery':
        return [(1, 1, 1)]
    return [(8, 8, {'cold': 8, 'mixed': 2}.get(name, 0))] * ROUNDS
