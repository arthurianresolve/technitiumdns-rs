"""Bind Boolean syntax to compiled predicates and retain short-circuit order."""

from collections import Counter

from compare_policy_lists import require


def scalar_ops(tree):
    result = []
    while tree['node']['op'] in ('not', 'group'):
        result.append(tree['node']['op'])
        tree = tree['node']['children'][0]
    return [*result, 'atom'] if tree['node']['op'] == 'atom' else None


def compiled_span(item):
    site, occurrence = item
    return (site['path'], site['line'], site['column'], occurrence['end_line'], occurrence['end_column'])


def compile_formula(source, crosswalk, known, operands):
    require(len(operands) >= 2 and len(operands) == len(set(operands)) and set(operands) <= known.keys(),
            'S03 formula requires distinct known compiled operands')
    symbols = {known[key][1]['compiled_occurrence'] for key in operands}
    require(len(symbols) == 1, 'S03 formula mixes compiled function copies')
    symbol, = symbols
    multiplicity = Counter(compiled_span(item) for item in known.values() if item[1]['compiled_occurrence'] == symbol)
    branches = {(row['path'], *row['span']): row for row in crosswalk['sites']}
    mapped = []
    for key in operands:
        span = compiled_span(known[key])
        require(multiplicity[span] == 1, 'S03 formula compiled source range is ambiguous')
        row = branches[span]
        require(len(row['boolean_nodes']) == 1 and not row['opaque_macros']
                and not row['condition_patterns'], 'S03 formula requires exact nonopaque Boolean nodes')
        mapped.append(row)
    identities = {row['boolean_nodes'][0]['fact'] for row in mapped}
    require(len(identities) == 1, 'S03 formula operands do not share one source decision')
    identity, = identities
    facts = {row['id']: row for file in source['files'].values() for row in file['records']}
    root = facts[identity]['detail']
    by_span = {tuple(row['span']): (key, row['boolean_nodes'][0]['node_path'])
               for key, row in zip(operands, mapped, strict=True)}

    def bind(tree, path=()):
        operator = tree['node']['op']
        if operator == 'group':
            return dict(op='group', source_node_path=list(path),
                        children=[bind(tree['node']['children'][0], (*path, 0))])
        unary = scalar_ops(tree)
        if unary is not None:
            span = tuple(tree['location']['span'])
            require(span in by_span, 'S03 formula has an unbound scalar source condition')
            key, pointer = by_span[span]
            require(pointer == list(path), 'S03 formula compiled node path differs')
            # Its counter observes the entire predicate, including unary
            # wrappers. Never infer the bare operand's type or polarity.
            return dict(op='condition', slot=key, source_node_path=list(path), syntax_ops=unary)
        require(operator in ('and', 'or', 'not'), 'S03 formula contains unsupported source syntax')
        return dict(op=operator, source_node_path=list(path), children=[
            bind(child, (*path, index)) for index, child in enumerate(tree['node']['children'])])

    formula = bind(root)
    require(condition_slots(formula) == list(operands),
            'S03 formula operands differ from complete ordered source conditions')
    return identity, formula


def condition_slots(formula):
    require(isinstance(formula, dict) and 'op' in formula and 'source_node_path' in formula
            and isinstance(formula['source_node_path'], list)
            and all(type(index) is int and index in (0, 1) for index in formula['source_node_path']),
            'S03 formula source path differs')
    operator = formula['op']
    if operator == 'condition':
        require(set(formula) == {'op', 'source_node_path', 'slot', 'syntax_ops'}
                and isinstance(formula['slot'], str) and formula['slot']
                and isinstance(formula['syntax_ops'], list) and formula['syntax_ops']
                and formula['syntax_ops'][-1] == 'atom'
                and all(op in ('not', 'group') for op in formula['syntax_ops'][:-1]),
                'S03 formula predicate fields differ')
        return [formula['slot']]
    require(operator in ('and', 'or', 'not', 'group') and set(formula) == {'op', 'source_node_path', 'children'}
            and isinstance(formula['children'], list)
            and len(formula['children']) == (2 if operator in ('and', 'or') else 1),
            'S03 formula operator or arity differs')
    return [key for child in formula['children'] for key in condition_slots(child)]


def evaluate(formula, completion):
    operands = condition_slots(formula)
    require(len(operands) == len(set(operands)) and isinstance(completion, str)
            and len(completion) == len(operands) and set(completion) <= {'T', 'F'},
            'S03 formula completion or condition occurrence differs')
    values = dict(zip(operands, completion, strict=True))
    states = dict.fromkeys(operands, '-')

    def visit(node):
        operator = node['op']
        if operator == 'condition':
            key = node['slot']
            states[key] = values[key]
            return values[key] == 'T'
        children = node['children']
        left = visit(children[0])
        if operator == 'not':
            return not left
        if operator == 'group':
            return left
        if operator == 'and':
            return visit(children[1]) if left else False
        return True if left else visit(children[1])

    outcome = visit(formula)
    return ''.join(states[key] for key in operands), outcome


def flat_operator(formula):
    def operators(node):
        if node['op'] == 'condition':
            return set()
        result = {node['op']} - {'group'}
        for child in node['children']:
            result.update(operators(child))
        return result

    found = operators(formula)
    return next(iter(found)) if len(found) == 1 and found <= {'and', 'or'} else None
