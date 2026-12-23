"""Reconcile source syntax with LLVM spans without inferring coverage or cfg."""

from collections import Counter, defaultdict

from compare_policy_lists import require
from compare_resolver_validation import same_record
from s03_release_inventory import known_records
from s03_source_syntax import DECISIONS
from verify_s03_matrix import sha, slots


MAPS = ('map', 'transport-extensions', 'shared-inventory', 'release-inventory')
INPUTS = ('tools/reference/s03_source_crosswalk.py', 'tools/decision-coverage/s03_source_crosswalk.py',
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

    leaf_branches = {link['branch'] for leaf in leaves for link in leaf['exact_node_relations']}
    totals = dict(source_files=len(source['files']), llvm_spans=len(sites),
                  compiled_slots=sum(row['compiled_slots'] for row in sites),
                  folded_records=sum(row['folded_records'] for row in sites),
                  span_relations=dict(sorted(Counter(row['relation'] for row in sites).items())),
                  source_syntax_leaves=len(leaves),
                  leaves_with_exact_node_relations=sum(bool(row['exact_node_relations']) for row in leaves),
                  leaves_without_exact_node_relations=sum(not row['exact_node_relations'] for row in leaves),
                  exact_boolean_spans_without_leaf_relation=sum(bool(row['boolean_nodes']) and row['id'] not in leaf_branches
                                                               for row in sites))
    return dict(schema='technitiumdns-rs.s03-source-crosswalk.v1',
                source_commit=source['source_commit'], binary_sha256=source['binary_sha256'],
                inputs={path: sha(root / path) for path in INPUTS},
                review_status='pending independent source and tool review',
                scope_status='pre-cfg syntax relations; build and critical responsibility review remain open',
                measurement_status='no runtime observation, condition-pair or exclusion credit',
                release_critical_denominator=None, release_coverage_percent=None,
                totals=totals, sites=sites, source_leaves=leaves)


def validate(root, source, release, maps, data):
    require(same_record(derive(root, source, release, maps), data), 'S03 source crosswalk differs')


def flat_conditions(tree, operator):
    if tree['node']['op'] == operator:
        return [node for child in tree['node']['children'] for node in flat_conditions(child, operator)]
    if tree['node']['op'] == 'group':
        return flat_conditions(tree['node']['children'][0], operator)
    terminal = tree
    while terminal['node']['op'] in ('not', 'group'):
        terminal = terminal['node']['children'][0]
    require(terminal['node']['op'] == 'atom', 'S03 candidate compound has a non-atomic source term')
    return [tree]


def validate_shared_candidate_sources(source, shared, crosswalk, pairs):
    """Check candidate source shape; unsupported observers still need review."""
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
            mapped = [branch(operand) for operand in pair['operands']]
            require(all(len(item['boolean_nodes']) == 1 for item in mapped)
                    and len({item['boolean_nodes'][0]['fact'] for item in mapped}) == 1,
                    'S03 candidate operands do not share one source decision')
            root = facts[mapped[0]['boolean_nodes'][0]['fact']]['detail']
            while root['node']['op'] == 'group':
                root = root['node']['children'][0]
            operator = root['node']['op']
            require(operator in ('and', 'or') and [node['location']['span'] for node in flat_conditions(root, operator)]
                    == [item['span'] for item in mapped],
                    'S03 candidate operands differ from the ordered source tree')
            for endpoint in pair['endpoints']:
                for observation in endpoint['observations']:
                    completion = observation['logical_completion']
                    active, trace = True, ''
                    for value in completion:
                        trace += value if active else '-'
                        active = active and value == ('T' if operator == 'and' else 'F')
                    outcome = all(value == 'T' for value in completion) if operator == 'and' else 'T' in completion
                    require(observation['states'] == trace and observation['decision'] is outcome,
                            'S03 candidate trace differs from source operator')
            totals['compound source trees'] += 1
            continue

        mapped = branch(key)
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
            totals['unsupported singleton patterns; observer review pending'] += 1
    require(sum(totals.values()) == pairs['totals']['candidate pair'], 'S03 candidate source partition differs')
    return dict(totals)
