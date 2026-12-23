"""Reconcile source syntax with LLVM spans without inferring coverage or cfg."""

from collections import Counter, defaultdict
from pathlib import Path

from compare_policy_lists import require
from compare_resolver_validation import same_record
from s03_release_inventory import known_records
from s03_source_syntax import DECISIONS, SCHEMA as SOURCE_SCHEMA
from s03_boolean import compile_formula, evaluate, flat_operator
from s03_invocation_pairs import source_bound
from s03_listener_pairs import OBSERVER as LISTENER_OBSERVER, source_bound as listener_source_bound
from s03_correlation_pair import KEY as CORRELATION_KEY, source_bound as correlation_source_bound
from s03_pattern_syntax import PATTERNS, pattern_parts
from s03_ecs_options import KEY as ECS_KEY, OBSERVER as ECS_OBSERVER, source_bound as ecs_source_bound
from verify_s03_matrix import sha, slots


MAPS = ('map', 'transport-extensions', 'shared-inventory', 'release-inventory')
INPUTS = ('tools/reference/s03_source_crosswalk.py', 'tools/decision-coverage/s03_source_crosswalk.py',
          'tools/reference/s03_boolean.py',
          'tools/reference/s03_pattern_syntax.py',
          *(f'evidence/s03/current/{name}.json' for name in (*MAPS, 'source-syntax')))


def nodes(tree, path=()):
    yield path, tree
    for index, child in enumerate(tree['node'].get('children', [])):
        yield from nodes(child, (*path, index))


def span_id(path, span):
    a, b, c, d = span
    return f'{path}:{a}:{b}-{c}:{d}'


def contains(outer, inner):
    return tuple(outer[:2]) <= tuple(inner[:2]) and tuple(inner[2:]) <= tuple(outer[2:])


def file_relations(path, records, spans):
    """Keep exact nodes, unsupported patterns, opacity and unmapped leaves distinct."""
    exact, patterns = defaultdict(list), defaultdict(list)
    macros, decisions = [], []
    for row in records:
        if row['kind'] in DECISIONS:
            decisions.append(row)
            for pointer, node in nodes(row['detail']):
                exact[tuple(node['location']['span'])].append(dict(
                    fact=row['id'], node_path=list(pointer), operator=node['node']['op']))
        elif row['kind'] == 'condition_pattern':
            patterns[tuple(row['location']['span'])].append(row['id'])
        elif row['kind'] == 'macro':
            macros.append(row)

    sites, links = [], defaultdict(list)
    for span in spans:
        location = tuple(span[:4])
        identity = span_id(path, location)
        matches = exact[location]
        enclosing = [row['id'] for row in macros if contains(row['location']['span'], location)]
        pattern = patterns[location]
        if matches:
            relation = 'exact Boolean syntax node' if len(matches) == 1 else 'ambiguous exact Boolean syntax nodes'
        elif pattern:
            relation = 'exact unsupported condition pattern'
        elif enclosing:
            relation = 'inside opaque macro; condition syntax unresolved'
        else:
            relation = 'no syntax relation; source review required'
        sites.append(dict(id=identity, span=list(location), relation=relation, boolean_nodes=matches,
                          condition_patterns=pattern, opaque_macros=enclosing))
        for match in matches:
            links[match['fact'], tuple(match['node_path'])].append(identity)

    leaves = []
    for row in decisions:
        tree_nodes = dict(nodes(row['detail']))
        for pointer, node in tree_nodes.items():
            if node['node']['op'] not in ('atom', 'pattern'):
                continue
            # LLVM may locate a leaf at its enclosing ! or parentheses. Retain
            # the exact matched node; never erase negation or infer polarity.
            chain = pointer
            candidates = []
            while True:
                candidates.extend(dict(branch=identity, matched_node_path=list(chain))
                                  for identity in links[row['id'], chain])
                if not chain:
                    break
                parent = chain[:-1]
                if tree_nodes[parent]['node']['op'] not in ('not', 'group'):
                    break
                chain = parent
            leaves.append(dict(fact=row['id'], node_path=list(pointer), operator=node['node']['op'],
                               span=node['location']['span'], exact_node_relations=candidates,
                               status='syntax relation only; runtime independence not assessed' if candidates
                               else 'no exact Boolean node relation; build and source review required'))
    return sites, leaves


def derive(root, source, release, maps):
    require(source['schema'] == SOURCE_SCHEMA, 'S03 source crosswalk requires structured source syntax v2')
    records, occurrences, _ = known_records([maps[name] for name in MAPS])
    expected = Counter({(path, *span[:4]): span[4]
                        for path, spans in release['files'].items() for span in spans})
    require(records == expected, 'S03 source crosswalk LLVM partition differs')
    counts = Counter(occurrences.values())
    partitions = {}
    for name in MAPS:
        mapped, _, _ = known_records([maps[name]])
        for key in mapped:
            require(key not in partitions, 'S03 source crosswalk partitions overlap')
            partitions[key] = name

    sites, leaves = [], []
    for path, file in source['files'].items():
        rows, source_leaves = file_relations(path, file['records'], release['files'].get(path, []))
        for row in rows:
            key = path, *row['span']
            row.update(path=path, partition=partitions[key], compiled_slots=counts[key],
                       folded_records=records[key]-counts[key])
            require(row['compiled_slots'] >= 0 and row['folded_records'] >= 0,
                    'S03 source crosswalk record accounting differs')
        sites.extend(rows)
        leaves.extend(source_leaves)

    pattern_links = defaultdict(list)
    for row in sites:
        for identity in row['condition_patterns']:
            pattern_links[identity].append(row['id'])
    patterns = [dict(fact=row['id'], path=path, span=row['location']['span'], source_kind=row['kind'],
                     shape_kind=row['detail']['shape']['kind'],
                     source_nodes=sum(1 for _ in pattern_parts(row['detail']['shape'])),
                     exact_pattern_relations=pattern_links[row['id']],
                     status='syntax relation only; implicit compiled conditions unresolved' if pattern_links[row['id']]
                     else 'no exact pattern relation; build and source review required')
                for path, file in source['files'].items() for row in file['records'] if row['kind'] in PATTERNS]
    leaf_branches = {link['branch'] for leaf in leaves for link in leaf['exact_node_relations']}
    root_kinds = Counter(dict.fromkeys(source['pattern_totals']['by_kind'], 0))
    root_kinds.update(row['shape_kind'] for row in patterns)
    totals = dict(source_files=len(source['files']), llvm_spans=len(sites),
                  compiled_slots=sum(row['compiled_slots'] for row in sites),
                  folded_records=sum(row['folded_records'] for row in sites),
                  span_relations=dict(sorted(Counter(row['relation'] for row in sites).items())),
                  source_syntax_leaves=len(leaves),
                  leaves_with_exact_node_relations=sum(bool(row['exact_node_relations']) for row in leaves),
                  leaves_without_exact_node_relations=sum(not row['exact_node_relations'] for row in leaves),
                  exact_boolean_spans_without_leaf_relation=sum(bool(row['boolean_nodes']) and row['id'] not in leaf_branches
                                                               for row in sites),
                  source_pattern_roots=len(patterns), pattern_source_nodes=sum(row['source_nodes'] for row in patterns),
                  pattern_roots_with_exact_relations=sum(bool(row['exact_pattern_relations']) for row in patterns),
                  pattern_roots_without_exact_relations=sum(not row['exact_pattern_relations'] for row in patterns),
                  pattern_root_kinds=dict(sorted(root_kinds.items())))
    return dict(schema='technitiumdns-rs.s03-source-crosswalk.v2',
                source_commit=source['source_commit'], binary_sha256=source['binary_sha256'],
                inputs={path: sha(root / path) for path in INPUTS},
                review_status='pending independent source and tool review',
                scope_status='pre-cfg syntax relations; build and critical responsibility review remain open',
                measurement_status='no runtime observation, condition-pair or exclusion credit',
                release_critical_denominator=None, release_coverage_percent=None,
                totals=totals, sites=sites, source_leaves=leaves, pattern_roots=patterns)


def validate(root, source, release, maps, data):
    require(same_record(derive(root, source, release, maps), data), 'S03 source crosswalk differs')


def validate_shared_candidate_sources(source, shared, crosswalk, pairs, root=None):
    """Check candidate source shape; unsupported observers still need review."""
    root = root or Path(__file__).resolve().parents[2]
    facts = {row['id']: row for file in source['files'].values() for row in file['records']}
    branches = {row['id']: row for row in crosswalk['sites']}
    known, totals = slots(shared), Counter()

    def branch(key):
        site, occurrence = known[key]
        span = [site['line'], site['column'], occurrence['end_line'], occurrence['end_column']]
        return branches[span_id(site['path'], span)]

    for key, row in pairs['slots'].items():
        if 'pair' not in row:
            continue
        pair = row['pair']
        site, occurrence = known[key]
        require(pair['compiled_occurrence'] == occurrence['compiled_occurrence']
                and pair['branch_index'] == occurrence['branch_index'],
                'S03 candidate source compiled identity differs')
        if 'operands' in pair:
            if key == CORRELATION_KEY or 'caller_bound' in pair:
                require('caller_bound' in pair
                        and same_record(pair['caller_bound'], correlation_source_bound(root, source, crosswalk, known, key)),
                        'S03 correlation caller source bound differs')
            identity, formula = compile_formula(source, crosswalk, known, pair['operands'])
            if 'source_formula' in pair:
                require(pair['source_fact'] == identity and same_record(pair['source_formula'], formula),
                        'S03 candidate formula differs from complete source tree')
            else:
                require(flat_operator(formula) is not None, 'S03 nested candidate requires a source formula')
            for endpoint in pair['endpoints']:
                for observation in endpoint['observations']:
                    trace, outcome = evaluate(formula, observation['logical_completion'])
                    require(observation['states'] == trace and observation['decision'] is outcome,
                            'S03 candidate trace differs from source formula')
            totals['nested compound source trees' if 'source_formula' in pair else 'compound source trees'] += 1
            continue

        mapped = branch(key)
        if 'source_bound' in pair:
            require(pair.get('source_observer') == 'demonstrated single Option::Some; independent review pending'
                    and same_record(pair['source_bound'], source_bound(root, source, crosswalk, known, key)),
                    'S03 homogeneous source region differs')
        elif 'ordered_loop_bound' in pair:
            require(pair.get('source_observer') == LISTENER_OBSERVER
                    and same_record(pair['ordered_loop_bound'], listener_source_bound(root, source, crosswalk, known, key)),
                    'S03 ordered listener source region differs')
        elif 'ecs_bound' in pair:
            require(key == ECS_KEY and pair.get('source_observer') == ECS_OBSERVER
                    and same_record(pair['ecs_bound'], ecs_source_bound(root, source, crosswalk, known)),
                    'S03 ECS absence source region differs')
        else:
            require(not mapped['opaque_macros'], 'S03 singleton hides an opaque macro')
        if mapped['boolean_nodes']:
            require(len(mapped['boolean_nodes']) == 1, 'S03 singleton source node is ambiguous')
            identity = mapped['boolean_nodes'][0]['fact']
            leaves = [leaf for leaf in crosswalk['source_leaves'] if leaf['fact'] == identity]
            require(len(leaves) == 1 and any(link['branch'] == mapped['id']
                                            for link in leaves[0]['exact_node_relations']),
                    'S03 singleton hides other source conditions')
            totals['Boolean singleton source nodes'] += 1
        else:
            require(len(mapped['condition_patterns']) == 1, 'S03 singleton pattern source is unresolved')
            pattern = facts[mapped['condition_patterns'][0]]
            parents = [fact for fact in source['files'][site['path']]['records'] if fact['kind'] in DECISIONS
                       and any(node['node']['op'] == 'pattern'
                               and contains(node['location']['span'], pattern['location']['span'])
                               for _, node in nodes(fact['detail']))]
            require(all(sum(node['node']['op'] in ('atom', 'pattern') for _, node in nodes(parent['detail'])) == 1
                        for parent in parents), 'S03 singleton pattern hides other source conditions')
            require(parents or any(fact['kind'] == 'let_else'
                                   and contains(fact['location']['span'], pattern['location']['span'])
                                   for fact in source['files'][site['path']]['records']),
                    'S03 singleton condition pattern lacks an enclosing source decision')
            if any('loop_counts' in observation for endpoint in pair['endpoints'] for observation in endpoint['observations']):
                require(parents and all(parent['kind'] == 'while_condition' for parent in parents),
                        'S03 ordered loop pair does not match a while condition')
            # Exact pattern source is retained, not promoted to a qualified
            # Boolean observer or an independently accepted MC/DC pair.
            if 'ordered_loop_bound' in pair:
                label = 'source-bound ordered Option iterations; independent review pending'
            elif 'source_bound' in pair:
                label = 'demonstrated Option singleton sources; independent review pending'
            else:
                label = 'unsupported singleton patterns; observer review pending'
            totals[label] += 1
    require(sum(totals.values()) == pairs['totals']['candidate pair'], 'S03 candidate source partition differs')
    return dict(totals)
