"""Independent truth/trace tables and source-binding rejection controls."""

import copy
import unittest

from s03_boolean import compile_formula, condition_slots, evaluate, flat_operator


def atom(column):
    return dict(location=dict(span=[1, column, 1, column+1]), node=dict(op='atom'))


def node(operator, *children):
    start = children[0]['location']['span'][1] - (1 if operator in ('group', 'not') else 0)
    stop = children[-1]['location']['span'][3] + (1 if operator == 'group' else 0)
    return dict(location=dict(span=[1, start, 1, stop]), node=dict(op=operator, children=list(children)))


def fixture(tree, bindings):
    source = dict(files={'a.rs': dict(records=[dict(id='decision', kind='if_condition', detail=tree)])})
    known, rows = {}, []
    for index, (key, pointer) in enumerate(bindings):
        value = tree
        for step in pointer:
            value = value['node']['children'][step]
        line, column, end, stop = value['location']['span']
        known[key] = (dict(path='a.rs', line=line, column=column),
                      dict(compiled_occurrence='function', branch_index=index, end_line=end, end_column=stop))
        rows.append(dict(path='a.rs', span=[line, column, end, stop], opaque_macros=[], condition_patterns=[],
                         boolean_nodes=[dict(fact='decision', node_path=list(pointer), operator=value['node']['op'])]))
    return source, dict(sites=rows), known, [key for key, _ in bindings]


def compile_fixture(tree, bindings):
    source, crosswalk, known, operands = fixture(tree, bindings)
    return compile_formula(source, crosswalk, known, operands)[1]


class BooleanFormulaControls(unittest.TestCase):
    def test_and_of_parenthesized_or_has_the_full_truth_and_skip_table(self):
        tree = node('and', atom(2), node('group', node('or', atom(8), atom(13))))
        formula = compile_fixture(tree, (('a', (0,)), ('b', (1, 0, 0)), ('c', (1, 0, 1))))
        table = {'FFF': ('F--', False), 'FFT': ('F--', False), 'FTF': ('F--', False), 'FTT': ('F--', False),
                 'TFF': ('TFF', False), 'TFT': ('TFT', True), 'TTF': ('TT-', True), 'TTT': ('TT-', True)}
        for completion, expected in table.items():
            with self.subTest(completion=completion):
                self.assertEqual(evaluate(formula, completion), expected)
        self.assertEqual(formula['children'][1]['op'], 'group')
        self.assertIsNone(flat_operator(formula))

    def test_parenthesized_and_of_or_preserves_the_other_precedence(self):
        tree = node('or', node('group', node('and', atom(3), atom(8))), atom(15))
        formula = compile_fixture(tree, (('a', (0, 0, 0)), ('b', (0, 0, 1)), ('c', (1,))))
        table = {'FFF': ('F-F', False), 'FFT': ('F-T', True), 'FTF': ('F-F', False), 'FTT': ('F-T', True),
                 'TFF': ('TFF', False), 'TFT': ('TFT', True), 'TTF': ('TT-', True), 'TTT': ('TT-', True)}
        for completion, expected in table.items():
            with self.subTest(completion=completion):
                self.assertEqual(evaluate(formula, completion), expected)

    def test_negated_compound_is_evaluated_from_all_its_primitives(self):
        tree = node('or', node('not', node('group', node('and', atom(4), atom(9)))), atom(16))
        formula = compile_fixture(tree, (('a', (0, 0, 0, 0)), ('b', (0, 0, 0, 1)), ('c', (1,))))
        table = {'FFF': ('F--', True), 'FFT': ('F--', True), 'FTF': ('F--', True), 'FTT': ('F--', True),
                 'TFF': ('TF-', True), 'TFT': ('TF-', True), 'TTF': ('TTF', False), 'TTT': ('TTT', True)}
        for completion, expected in table.items():
            with self.subTest(completion=completion):
                self.assertEqual(evaluate(formula, completion), expected)
        self.assertEqual(formula['children'][0]['op'], 'not')

    def test_scalar_predicate_keeps_observed_polarity_and_unary_wrappers(self):
        tree = node('and', node('not', node('group', node('not', atom(5)))), atom(12))
        formula = compile_fixture(tree, (('predicate', (0,)), ('b', (1,))))
        self.assertEqual(formula['children'][0]['syntax_ops'], ['not', 'group', 'not', 'atom'])
        self.assertEqual(evaluate(formula, 'TF'), ('TF', False))
        self.assertEqual(evaluate(formula, 'FT'), ('F-', False))
        self.assertEqual(flat_operator(formula), 'and')

    def test_repeated_source_operands_retain_distinct_occurrence_bindings(self):
        tree = node('and', atom(2), node('group', node('or', atom(8), atom(13))))
        formula = compile_fixture(tree, (('a0', (0,)), ('b', (1, 0, 0)), ('a1', (1, 0, 1))))
        self.assertEqual(condition_slots(formula), ['a0', 'b', 'a1'])
        self.assertEqual(evaluate(formula, 'TFT'), ('TFT', True))
        self.assertNotEqual(formula['children'][0]['source_node_path'],
                            formula['children'][1]['children'][0]['children'][1]['source_node_path'])

    def test_missing_extra_reordered_and_reused_primitive_bindings_fail(self):
        tree = node('and', atom(2), node('or', atom(7), atom(12)))
        source, crosswalk, known, operands = fixture(tree, (('a', (0,)), ('b', (1, 0)), ('c', (1, 1))))
        for keys in (operands[:-1], list(reversed(operands)), ['a', 'b', 'a']):
            with self.subTest(keys=keys), self.assertRaises(ValueError):
                compile_formula(source, crosswalk, known, keys)
        extra = copy.deepcopy(known)
        extra['envelope'] = (dict(path='a.rs', line=1, column=2),
                             dict(compiled_occurrence='function', branch_index=3, end_line=1, end_column=13))
        data = copy.deepcopy(crosswalk)
        data['sites'].append(dict(path='a.rs', span=[1, 2, 1, 13], opaque_macros=[], condition_patterns=[],
                                  boolean_nodes=[dict(fact='decision', node_path=[], operator='and')]))
        with self.assertRaises(ValueError):
            compile_formula(source, data, extra, [*operands, 'envelope'])

    def test_compound_envelope_cannot_replace_inner_conditions(self):
        tree = node('not', node('group', node('and', atom(4), atom(9))))
        source, crosswalk, known, operands = fixture(tree, (('envelope', ()), ('a', (0, 0, 0))))
        with self.assertRaisesRegex(ValueError, 'unbound scalar'):
            compile_formula(source, crosswalk, known, operands)

    def test_scalar_negation_without_its_compiled_predicate_range_is_unresolved(self):
        tree = node('and', node('not', atom(4)), atom(9))
        source, crosswalk, known, operands = fixture(tree, (('bare', (0, 0)), ('b', (1,))))
        with self.assertRaisesRegex(ValueError, 'unbound scalar'):
            compile_formula(source, crosswalk, known, operands)

    def test_mixed_function_copies_and_duplicate_compiled_ranges_fail(self):
        tree = node('and', atom(2), atom(7))
        source, crosswalk, known, operands = fixture(tree, (('a', (0,)), ('b', (1,))))
        changed = copy.deepcopy(known)
        changed['b'][1]['compiled_occurrence'] = 'another-function'
        with self.assertRaisesRegex(ValueError, 'function copies'):
            compile_formula(source, crosswalk, changed, operands)
        changed = copy.deepcopy(known)
        changed['duplicate'] = copy.deepcopy(changed['a'])
        changed['duplicate'][1]['branch_index'] += 10
        with self.assertRaisesRegex(ValueError, 'range is ambiguous'):
            compile_formula(source, crosswalk, changed, operands)

    def test_opaque_patterns_ambiguous_nodes_and_reassigned_source_paths_fail(self):
        tree = node('and', atom(2), atom(7))
        source, crosswalk, known, operands = fixture(tree, (('a', (0,)), ('b', (1,))))
        for mutation in ('macro', 'pattern', 'ambiguous', 'path', 'decision'):
            data = copy.deepcopy(crosswalk)
            row = data['sites'][0]
            if mutation == 'macro':
                row['opaque_macros'] = ['unexpanded']
            elif mutation == 'pattern':
                row['condition_patterns'] = ['unsupported']
            elif mutation == 'ambiguous':
                row['boolean_nodes'].append(copy.deepcopy(row['boolean_nodes'][0]))
            elif mutation == 'path':
                row['boolean_nodes'][0]['node_path'] = [1]
            else:
                row['boolean_nodes'][0]['fact'] = 'another-decision'
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                compile_formula(source, data, known, operands)

    def test_invalid_completions_arity_and_shared_slot_aliases_fail(self):
        tree = node('and', atom(2), atom(7))
        formula = compile_fixture(tree, (('a', (0,)), ('b', (1,))))
        for completion in ('T', 'TTT', 'T-', [True, False]):
            with self.subTest(completion=completion), self.assertRaises(ValueError):
                evaluate(formula, completion)
        for mutation in ('arity', 'duplicate', 'path'):
            data = copy.deepcopy(formula)
            if mutation == 'arity':
                data['children'].append(copy.deepcopy(data['children'][0]))
            elif mutation == 'duplicate':
                data['children'][1]['slot'] = 'a'
            else:
                data['source_node_path'] = [True]
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                evaluate(data, 'TT')
