"""Validate structural pattern parts without interpreting their runtime checks."""

from collections import Counter

from compare_policy_lists import require


PATTERNS = {'condition_pattern', 'match_pattern'}
PROPERTIES = {
    'slice': {'open', 'close'}, 'tuple': {'open', 'close'}, 'group': {'open', 'close'},
    'constructor': {'open', 'close', 'path', 'self_type'},
    'struct': {'open', 'close', 'path', 'self_type'}, 'path': {'path', 'self_type'},
    'identifier': {'name', 'by_ref', 'mutable', 'at'}, 'reference': {'ampersand', 'mutable'},
    'typed': {'colon', 'type'}, 'alternatives': {'leading_bar'}, 'guarded': {'if', 'guard'},
    'range': {'start', 'operator', 'end'}, 'field': {'member', 'colon'},
    'wildcard': {'token'}, 'rest': {'token'},
    'literal': {'expression'}, 'macro': {'expression'}, 'constant_block': {'expression'}, 'unparsed': {'expression'},
}
DELIMITERS = {'slice': ('[', ']'), 'tuple': ('(', ')'), 'group': ('(', ')'),
              'constructor': ('(', ')'), 'struct': ('{', '}')}
OPTIONAL = {'self_type', 'by_ref', 'mutable', 'at', 'leading_bar', 'start', 'end'}


def fragment(source, value, parent):
    require(isinstance(value, dict) and set(value) == {'location', 'text'} and isinstance(value['text'], str),
            'S03 pattern fragment fields differ')
    start, end = source.location(value['location'])
    require(parent[0] <= start < end <= parent[1] and value['text'].encode() == source.data[start:end],
            'S03 pattern fragment source differs')
    return start, end


def gap_tokens(data):
    """Only trivia lies outside fragments, children and declared separators."""
    result, index = bytearray(), 0
    while index < len(data):
        if data[index:index+2] == b'//':
            end = data.find(b'\n', index+2)
            index = len(data) if end < 0 else end+1
        elif data[index:index+2] == b'/*':
            depth, index = 1, index+2
            while index < len(data) and depth:
                token = data[index:index+2]
                if token in (b'/*', b'*/'):
                    depth += 1 if token == b'/*' else -1
                    index += 2
                else:
                    index += 1
            require(depth == 0, 'S03 pattern gap splits a block comment')
        elif data[index] in b' \t\r\n\x0b\x0c':
            index += 1
        else:
            result.append(data[index])
            index += 1
    return bytes(result)


def check_gaps(source, bounds, regions, allowed=b'', qualified=False):
    start, stop = bounds
    require(start <= stop, 'S03 pattern delimiter order differs')
    cursor = start
    gaps = []
    for left, right in sorted(regions):
        left, right = max(left, start), min(right, stop)
        if left >= right:
            continue
        if left > cursor:
            gaps.append(gap_tokens(source.data[cursor:left]))
        cursor = max(cursor, right)
    gaps.append(gap_tokens(source.data[cursor:stop]))
    for gap in gaps:
        if qualified:
            gap = gap.replace(b'as', b'')
        require(all(byte in allowed for byte in gap), 'S03 pattern contains unrepresented source tokens')


def check_shape(source, shape, parent=None):
    require(isinstance(shape, dict) and set(shape) == {'location', 'kind', 'attributes', 'children', 'properties'}
            and isinstance(shape['kind'], str) and shape['kind'] in PROPERTIES and isinstance(shape['attributes'], list)
            and isinstance(shape['children'], list) and isinstance(shape['properties'], dict),
            'S03 pattern shape fields or kind differ')
    bounds = source.location(shape['location'])
    start, stop = bounds
    require(parent is None or parent[0] <= start < stop <= parent[1], 'S03 pattern child exceeds its parent')
    kind, properties, children = shape['kind'], shape['properties'], shape['children']
    require(properties.keys() == PROPERTIES[kind], 'S03 pattern property fields differ')
    regions, attrs, previous = [], [], start
    for value in shape['attributes']:
        interval = fragment(source, value, bounds)
        require(interval[0] >= previous and value['text'].startswith(('#[', '#![', '///', '//!', '/**', '/*!')),
                'S03 pattern attribute source or order differs')
        previous = interval[1]
        attrs.append(interval)
    regions.extend(attrs)
    parts = {}
    for name, value in properties.items():
        if value is None:
            require(name in OPTIONAL or kind == 'field' and name == 'colon', 'S03 pattern required fragment is missing')
            parts[name] = None
        else:
            parts[name] = fragment(source, value, bounds)
            regions.append(parts[name])
    child_regions, previous = [], start
    for child in children:
        interval = check_shape(source, child, bounds)
        require(interval[0] >= previous, 'S03 pattern child order or repeated occurrence differs')
        previous = interval[1]
        child_regions.append(interval)
    regions.extend(child_regions)
    one = {'group', 'reference', 'typed', 'guarded', 'field'}
    leaves = {'path', 'range', 'wildcard', 'rest', 'literal', 'macro', 'constant_block', 'unparsed'}
    require((kind not in one or len(children) == 1) and (kind not in leaves or not children)
            and (kind != 'identifier' or len(children) == int(parts['at'] is not None))
            and (kind != 'alternatives' or bool(children)), 'S03 pattern child arity differs')
    for name, expected in (('by_ref', {'ref'}), ('mutable', {'mut'}), ('at', {'@'}), ('leading_bar', {'|'}),
                           ('ampersand', {'&'}), ('colon', {':'}), ('if', {'if'}), ('operator', {'..', '..='})):
        if properties.get(name) is not None:
            require(properties[name]['text'] in expected, 'S03 pattern keyword or operator differs')
    if kind in ('wildcard', 'rest'):
        require(properties['token']['text'] == ('_' if kind == 'wildcard' else '..'), 'S03 pattern token differs')
    if kind in ('literal', 'macro', 'constant_block', 'unparsed'):
        require(parts['expression'] == bounds, 'S03 opaque pattern does not retain its complete source')
    if kind == 'struct':
        require(all(child['kind'] in ('field', 'rest') for child in children), 'S03 struct pattern field kind differs')
    if kind == 'field' and parts['colon'] is None:
        require(children[0]['kind'] == 'identifier' and parts['member'] ==
                source.location(children[0]['properties']['name']['location']), 'S03 shorthand pattern field differs')
    if kind == 'range':
        require(parts['start'] is not None or parts['end'] is not None, 'S03 pattern range has no bound')
        require(properties['operator']['text'] != '..=' or parts['end'] is not None, 'S03 closed pattern range has no end')
        require((parts['start'] is None or parts['start'][1] <= parts['operator'][0])
                and (parts['end'] is None or parts['operator'][1] <= parts['end'][0]),
                'S03 pattern range bound order differs')
    if kind in ('typed', 'guarded') or kind == 'field' and parts['colon'] is not None:
        prefix, value = ('if', 'guard') if kind == 'guarded' else ('colon', 'type' if kind == 'typed' else None)
        before, after = ((child_regions[0], parts[value]) if value is not None
                         else (parts['member'], child_regions[0]))
        require(before[1] <= parts[prefix][0] and parts[prefix][1] <= after[0],
                'S03 pattern annotation or guard order differs')
    if kind == 'reference':
        require(parts['ampersand'][1] <= child_regions[0][0]
                and (parts['mutable'] is None or parts['ampersand'][1] <= parts['mutable'][0]
                     and parts['mutable'][1] <= child_regions[0][0]), 'S03 reference pattern prefix order differs')
    if kind in DELIMITERS:
        opening, closing = DELIMITERS[kind]
        require(properties['open']['text'] == opening and properties['close']['text'] == closing,
                'S03 pattern delimiter differs')
        left, right = parts['open'], parts['close']
        require(left[1] <= right[0] and all(left[1] <= a < b <= right[0] for a, b in child_regions)
                and all(b <= left[0] for _, b in attrs), 'S03 pattern delimiter containment differs')
        for name in ('path', 'self_type'):
            if parts.get(name) is not None:
                require(parts[name][1] <= left[0], 'S03 pattern designator exceeds its prefix')
        qualified = parts.get('self_type') is not None
        check_gaps(source, (start, left[0]), regions, b'<>:' if qualified else b'', qualified)
        check_gaps(source, (left[1], right[0]), child_regions, b'' if kind == 'group' else b',')
        check_gaps(source, (right[1], stop), regions)
    else:
        qualified = parts.get('self_type') is not None
        allowed = b'|' if kind == 'alternatives' else (b'<>:' if qualified else b'')
        if kind == 'alternatives':
            check_gaps(source, (start, child_regions[0][0]), regions)
            check_gaps(source, (child_regions[-1][1], stop), regions)
        check_gaps(source, bounds, regions, allowed, qualified)
    return bounds


def pattern_parts(shape, path=()):
    yield path, shape
    for index, child in enumerate(shape['children']):
        yield from pattern_parts(child, (*path, index))


def simple_some_shape(shape):
    """Syntactic restriction only; the Option type needs separate source proof."""
    if not isinstance(shape, dict) or shape['kind'] != 'constructor' or shape['attributes']:
        return False
    properties, children = shape['properties'], shape['children']
    if properties['path']['text'] != 'Some' or properties['self_type'] is not None or len(children) != 1:
        return False
    child = children[0]
    return (child['kind'] == 'identifier' and not child['attributes'] and not child['children']
            and all(child['properties'][key] is None for key in ('by_ref', 'mutable', 'at')))


def pattern_totals(files):
    roots, counts = 0, Counter(dict.fromkeys(PROPERTIES, 0))

    for file in files.values():
        for row in file['records']:
            if row['kind'] in PATTERNS:
                roots += 1
                counts.update(node['kind'] for _, node in pattern_parts(row['detail']['shape']))
    return dict(roots=roots, nodes=sum(counts.values()), by_kind=dict(sorted(counts.items())))
