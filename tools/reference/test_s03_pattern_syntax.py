"""Keep structural parts, source completeness and unresolved status independent."""

import copy
import json
import unittest

from s03_pattern_syntax import PATTERNS, check_shape, gap_tokens, pattern_totals
from s03_source_syntax import Source, validate
from archived_s03_fixture import archived_root


ROOT = archived_root()


def nodes(shape):
    yield shape
    for child in shape['children']:
        yield from nodes(child)


class PatternStructureControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        read = lambda name: json.loads((ROOT/f'evidence/s03/current/{name}.json').read_bytes())
        cls.data, cls.base, cls.release = read('source-syntax'), read('map'), read('release-inventory')
        cls.path = 'crates/tdns-wire/src/datagram.rs'
        cls.source = Source((ROOT/cls.path).read_bytes())
        cls.target = next(row for row in cls.data['files'][cls.path]['records']
                          if row['kind'] == 'condition_pattern' and row['location']['span'][0] == 202)['detail']['shape']

    def sample(self, predicate):
        for path, file in self.data['files'].items():
            for row in file['records']:
                if row['kind'] in PATTERNS:
                    for shape in nodes(row['detail']['shape']):
                        if predicate(shape):
                            return Source((ROOT/path).read_bytes()), copy.deepcopy(shape)
        self.fail('expected a retained project pattern with this structure')

    def test_slice_length_constructor_and_identifier_are_separate_source_parts(self):
        self.assertEqual(self.data['schema'], 'technitiumdns-rs.s03-source-syntax.v2')
        self.assertEqual(check_shape(self.source, self.target), (6422, 6450))
        self.assertEqual(self.target['kind'], 'slice')
        constructor = self.target['children'][0]
        self.assertEqual(constructor['kind'], 'constructor')
        self.assertEqual(constructor['properties']['path']['text'], 'EdnsOption::Subnet')
        self.assertEqual(constructor['children'][0]['properties']['name']['text'], 'subnet')
        totals = pattern_totals(self.data['files'])
        self.assertEqual(totals, self.data['pattern_totals'])
        self.assertEqual((totals['roots'], totals['nodes']), (1777, 3965))
        self.assertEqual({name: totals['by_kind'][name] for name in ('typed', 'macro', 'constant_block', 'unparsed')},
                         {'typed': 0, 'macro': 0, 'constant_block': 0, 'unparsed': 0})
        self.assertIsNone(self.data['release_critical_denominator'])
        self.assertIsNone(self.data['release_coverage_percent'])

    def test_dropping_a_slice_element_or_constructor_field_cannot_hide_source_tokens(self):
        for target in ('slice', 'constructor'):
            shape = copy.deepcopy(self.target)
            node = shape if target == 'slice' else shape['children'][0]
            node['children'] = []
            with self.subTest(target=target), self.assertRaisesRegex(ValueError, 'unrepresented source tokens'):
                check_shape(self.source, shape)

    def test_repeated_alternatives_cannot_reuse_or_reverse_source_occurrences(self):
        for mutation in ('duplicate', 'reverse'):
            source, shape = self.sample(lambda node: node['kind'] == 'alternatives' and len(node['children']) >= 2)
            if mutation == 'duplicate':
                shape['children'][1] = copy.deepcopy(shape['children'][0])
            else:
                shape['children'].reverse()
            with self.subTest(mutation=mutation), self.assertRaisesRegex(ValueError, 'order or repeated occurrence'):
                check_shape(source, shape)

    def test_source_fragments_and_delimiters_cannot_be_substituted(self):
        for mutation in ('path', 'name', 'delimiter', 'position'):
            shape = copy.deepcopy(self.target)
            constructor = shape['children'][0]
            if mutation == 'path':
                constructor['properties']['path']['text'] = 'Option::Some'
            elif mutation == 'name':
                constructor['children'][0]['properties']['name']['text'] = 'different'
            elif mutation == 'delimiter':
                shape['properties']['open'], shape['properties']['close'] = shape['properties']['close'], shape['properties']['open']
            else:
                constructor['children'][0]['location']['span'][1] = True
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                check_shape(self.source, shape)

    def test_children_and_path_fragments_must_stay_inside_their_declared_regions(self):
        for mutation in ('child', 'path'):
            shape = copy.deepcopy(self.target)
            if mutation == 'child':
                shape['children'][0]['location'] = copy.deepcopy(shape['location'])
            else:
                constructor = shape['children'][0]
                constructor['properties']['path'] = copy.deepcopy(constructor['children'][0]['properties']['name'])
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                check_shape(self.source, shape)

    def test_missing_mutability_and_guards_do_not_become_unrepresented_gaps(self):
        for target in ('mutable', 'guard'):
            if target == 'mutable':
                source, shape = self.sample(lambda node: node['kind'] == 'identifier' and node['properties']['mutable'] is not None)
                shape['properties']['mutable'] = None
            else:
                source, shape = self.sample(lambda node: node['kind'] == 'guarded')
                shape['properties']['guard'] = None
            with self.subTest(target=target), self.assertRaises(ValueError):
                check_shape(source, shape)

    def test_range_fragments_cannot_swap_their_source_roles(self):
        source, shape = self.sample(lambda node: node['kind'] == 'range'
                                    and node['properties']['start'] is not None and node['properties']['end'] is not None)
        self.assertTrue(check_shape(source, shape))
        shape['properties']['start'], shape['properties']['end'] = shape['properties']['end'], shape['properties']['start']
        with self.assertRaisesRegex(ValueError, 'bound order'):
            check_shape(source, shape)

    def test_node_kinds_arity_and_metadata_cannot_claim_conditions_or_coverage(self):
        for mutation in ('kind', 'support', 'conditions', 'children'):
            shape = copy.deepcopy(self.target)
            if mutation == 'kind':
                shape['kind'] = 'measured decision'
            elif mutation == 'support':
                shape['support'] = 'qualified'
            elif mutation == 'conditions':
                shape['properties']['compiled_conditions'] = 2
            else:
                source, shape = self.sample(lambda node: node['kind'] == 'reference')
                shape['children'] = []
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                check_shape(source if mutation == 'children' else self.source, shape)

    def test_changed_statistics_old_schema_and_promoted_type_resolution_fail(self):
        for mutation in ('statistics', 'schema', 'status'):
            data = copy.deepcopy(self.data)
            if mutation == 'statistics':
                data['pattern_totals']['nodes'] = True
            elif mutation == 'schema':
                data['schema'] = 'technitiumdns-rs.s03-source-syntax.v1'
            else:
                data['pattern_status'] = 'all typed compiled conditions resolved'
            with self.subTest(mutation=mutation), self.assertRaisesRegex(ValueError, 'totals differ|inputs or claim differ'):
                validate(ROOT, self.base, self.release, data)


class PatternGapControls(unittest.TestCase):
    def test_nested_comments_and_line_comments_are_trivia_without_eating_real_tokens(self):
        self.assertEqual(gap_tokens(b' /* outer /* nested */ still */ , // tail\r\n'), b',')
        self.assertEqual(gap_tokens(b' /* ignored */ missing // ignored\n'), b'missing')
        with self.assertRaisesRegex(ValueError, 'splits a block comment'):
            gap_tokens(b'/* unterminated')

    @staticmethod
    def location(start, stop):
        return dict(bytes=[start, stop], span=[1, start+1, 1, stop+1])

    def fragment(self, text, start, stop):
        return dict(location=self.location(start, stop), text=text[start:stop])

    def identifier(self, text, start, stop):
        return dict(location=self.location(start, stop), kind='identifier', attributes=[], children=[],
                    properties=dict(name=self.fragment(text, start, stop), at=None, by_ref=None, mutable=None))

    def test_annotation_and_guard_fragments_cannot_overlap_their_pattern(self):
        for kind, text, prefix, value in (('typed', 'x: T', 'colon', 'type'), ('guarded', 'x if p', 'if', 'guard')):
            boundary = 1 if kind == 'typed' else 2
            width = 1 if kind == 'typed' else 2
            shape = dict(location=self.location(0, len(text)), kind=kind, attributes=[],
                         children=[self.identifier(text, 0, 1)],
                         properties={prefix: self.fragment(text, boundary, boundary+width),
                                     value: self.fragment(text, len(text)-1, len(text))})
            source = Source(text.encode())
            check_shape(source, shape)
            shape['properties'][value] = self.fragment(text, 0, len(text))
            with self.subTest(kind=kind), self.assertRaisesRegex(ValueError, 'annotation or guard order'):
                check_shape(source, shape)

    def test_leading_alternative_marker_is_retained_and_required_when_present(self):
        text = '|A|B'
        shape = dict(location=self.location(0, len(text)), kind='alternatives', attributes=[],
                     properties=dict(leading_bar=self.fragment(text, 0, 1)),
                     children=[self.identifier(text, 1, 2), self.identifier(text, 3, 4)])
        source = Source(text.encode())
        check_shape(source, shape)
        shape['properties']['leading_bar'] = None
        with self.assertRaisesRegex(ValueError, 'unrepresented source tokens'):
            check_shape(source, shape)
