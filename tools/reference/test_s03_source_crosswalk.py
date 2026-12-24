"""Controls for source identity, opaque boundaries and complete LLVM accounting."""

import copy
import json
import unittest

from s03_source_crosswalk import MAPS, file_relations, validate
from s03_candidate_sources import validate_shared_candidate_sources
from archived_s03_fixture import archived_root


ROOT = archived_root()


def tree(span, op='atom', children=()):
    node = dict(op=op)
    if children:
        node['children'] = list(children)
    return dict(location=dict(span=span), node=node)


def fact(identity, kind, span, detail=None):
    return dict(id=identity, kind=kind, location=dict(span=span), detail=detail)


class SourceRelationControls(unittest.TestCase):
    def test_repeated_operands_are_linked_by_occurrence_not_text(self):
        left, right = [1, 4, 1, 5], [1, 9, 1, 10]
        row = fact('decision', 'if_condition', [1, 4, 1, 10], tree([1, 4, 1, 10], 'and',
                   (tree(left), tree(right))))
        sites, leaves = file_relations('a.rs', [row], [left+[1], right+[1]])
        self.assertEqual(len(sites), 2)
        self.assertEqual([leaf['node_path'] for leaf in leaves], [[0], [1]])
        self.assertNotEqual(leaves[0]['exact_node_relations'], leaves[1]['exact_node_relations'])

    def test_negation_keeps_both_the_leaf_and_exact_compiler_node(self):
        outer, inner = [1, 4, 1, 12], [1, 5, 1, 12]
        row = fact('decision', 'if_condition', outer, tree(outer, 'not', (tree(inner),)))
        sites, leaves = file_relations('a.rs', [row], [outer+[1]])
        self.assertEqual(sites[0]['boolean_nodes'][0]['operator'], 'not')
        self.assertEqual(leaves[0]['node_path'], [0])
        self.assertEqual(leaves[0]['exact_node_relations'][0]['matched_node_path'], [])
        self.assertNotIn('polarity', sites[0])

    def test_a_compound_negation_branch_cannot_substitute_for_its_leaves(self):
        span = [1, 4, 1, 16]
        expr = tree(span, 'not', (tree([1, 5, 1, 16], 'group', (
            tree([1, 6, 1, 15], 'and', (tree([1, 6, 1, 7]), tree([1, 12, 1, 15]))),)),))
        sites, leaves = file_relations('a.rs', [fact('decision', 'if_condition', span, expr)], [span+[1]])
        self.assertEqual(sites[0]['relation'], 'exact Boolean syntax node')
        self.assertEqual(len(leaves), 2)
        self.assertTrue(all(not leaf['exact_node_relations'] for leaf in leaves))

    def test_pattern_identity_remains_explicitly_unsupported(self):
        span = [2, 8, 2, 15]
        sites, leaves = file_relations('a.rs', [fact('pattern', 'condition_pattern', span)], [span+[1]])
        self.assertEqual(sites[0]['relation'], 'exact unsupported condition pattern')
        self.assertEqual(sites[0]['condition_patterns'], ['pattern'])
        self.assertFalse(sites[0]['boolean_nodes'])
        self.assertFalse(leaves)

    def test_macro_containment_does_not_invent_boolean_syntax(self):
        macro = fact('macro', 'macro', [1, 1, 5, 2])
        sites, leaves = file_relations('a.rs', [macro], [[2, 4, 2, 15, 1]])
        self.assertEqual(sites[0]['opaque_macros'], ['macro'])
        self.assertEqual(sites[0]['relation'], 'inside opaque macro; condition syntax unresolved')
        self.assertFalse(sites[0]['boolean_nodes'])
        self.assertFalse(leaves)

    def test_macro_opacity_survives_an_exact_outer_boolean_node(self):
        span = [1, 4, 1, 15]
        records = [fact('decision', 'if_condition', span, tree(span)), fact('macro', 'macro', span)]
        sites, _ = file_relations('a.rs', records, [span+[1]])
        self.assertEqual(sites[0]['relation'], 'exact Boolean syntax node')
        self.assertEqual(sites[0]['opaque_macros'], ['macro'])

    def test_unmatched_and_ambiguous_spans_remain_visible(self):
        span = [1, 4, 1, 5]
        rows = [fact(name, 'boolean_return', span, tree(span)) for name in ('a', 'b')]
        sites, leaves = file_relations('a.rs', rows, [span+[1], [1, 6, 1, 7, 1]])
        self.assertEqual(sites[0]['relation'], 'ambiguous exact Boolean syntax nodes')
        self.assertEqual(len(sites[0]['boolean_nodes']), 2)
        self.assertEqual(sites[1]['relation'], 'no syntax relation; source review required')
        self.assertEqual(len(leaves), 2)


class SourceCrosswalkEvidenceControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        folder = ROOT / 'evidence/s03/current'
        read = lambda name: json.loads((folder / f'{name}.json').read_bytes())
        cls.maps = {name: read(name) for name in MAPS}
        cls.source, cls.data = read('source-syntax'), read('source-crosswalk')

    def check(self, data):
        validate(ROOT, self.source, self.maps['release-inventory'], self.maps, data)

    def test_complete_reconciliation_has_no_runtime_or_approval_credit(self):
        self.check(self.data)
        totals = self.data['totals']
        self.assertEqual((totals['source_files'], totals['llvm_spans'], totals['compiled_slots'],
                          totals['folded_records']), (157, 2108, 2651, 352))
        self.assertEqual(totals['span_relations'], {'exact Boolean syntax node': 1760,
                         'exact unsupported condition pattern': 311,
                         'inside opaque macro; condition syntax unresolved': 37})
        self.assertEqual(totals['leaves_without_exact_node_relations'], 1380)
        self.assertEqual(totals['exact_boolean_spans_without_leaf_relation'], 1)
        self.assertEqual(self.data['schema'], 'technitiumdns-rs.s03-source-crosswalk.v2')
        self.assertEqual((totals['source_pattern_roots'], totals['pattern_source_nodes']), (1777, 3965))
        self.assertEqual((totals['pattern_roots_with_exact_relations'], totals['pattern_roots_without_exact_relations']),
                         (311, 1466))
        self.assertIsNone(self.data['release_critical_denominator'])
        self.assertIsNone(self.data['release_coverage_percent'])

    def test_missing_reassigned_and_miscounted_compiled_spans_fail(self):
        for mutation in ('omit', 'identity', 'partition', 'count', 'fold'):
            data = copy.deepcopy(self.data)
            row = data['sites'][0]
            if mutation == 'omit':
                data['sites'].pop()
            elif mutation == 'identity':
                row['id'] = data['sites'][1]['id']
            elif mutation == 'partition':
                row['partition'] = 'another'
            elif mutation == 'count':
                row['compiled_slots'] += 1
            else:
                row['folded_records'] += 1
            with self.subTest(mutation=mutation), self.assertRaisesRegex(ValueError, 'crosswalk differs'):
                self.check(data)

    def test_source_only_leaves_and_exact_node_paths_cannot_be_dropped_or_reassigned(self):
        for mutation in ('omit-unmapped', 'node', 'branch'):
            data = copy.deepcopy(self.data)
            if mutation == 'omit-unmapped':
                data['source_leaves'] = [row for row in data['source_leaves'] if row['exact_node_relations']]
            else:
                row = next(row for row in data['source_leaves'] if row['exact_node_relations'])
                if mutation == 'node':
                    row['node_path'].append(0)
                else:
                    row['exact_node_relations'][0]['branch'] = data['sites'][-1]['id']
            with self.subTest(mutation=mutation), self.assertRaisesRegex(ValueError, 'crosswalk differs'):
                self.check(data)

    def test_unsupported_patterns_and_macros_cannot_be_promoted(self):
        for relation in ('exact unsupported condition pattern', 'inside opaque macro; condition syntax unresolved'):
            data = copy.deepcopy(self.data)
            row = next(row for row in data['sites'] if row['relation'] == relation)
            row['relation'] = 'covered'
            with self.subTest(relation=relation), self.assertRaisesRegex(ValueError, 'crosswalk differs'):
                self.check(data)

    def test_changed_inputs_or_premature_acceptance_are_rejected(self):
        for key, value in (('review_status', 'approved'), ('scope_status', 'closed'),
                           ('measurement_status', 'full MC/DC'), ('release_critical_denominator', 0),
                           ('release_coverage_percent', 100), ('binary_sha256', '0'*64)):
            data = copy.deepcopy(self.data)
            data[key] = value
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, 'crosswalk differs'):
                self.check(data)

    def test_duplicate_compiled_occurrences_are_rejected_before_derivation(self):
        maps = copy.deepcopy(self.maps)
        maps['map']['sites'].append(copy.deepcopy(maps['map']['sites'][0]))
        with self.assertRaisesRegex(ValueError, 'compiled slot duplicated'):
            validate(ROOT, self.source, maps['release-inventory'], maps, self.data)

    def test_inverse_pattern_roots_keep_source_only_work_and_implicit_mapping_gaps(self):
        rows = self.data['pattern_roots']
        self.assertEqual(len(rows), 1777)
        target = next(row for row in rows if row['path'] == 'crates/tdns-wire/src/datagram.rs'
                      and row['span'] == [202, 13, 202, 41])
        self.assertEqual((target['shape_kind'], target['source_nodes']), ('slice', 3))
        self.assertEqual(target['source_kind'], 'condition_pattern')
        self.assertEqual(target['status'], 'syntax relation only; implicit compiled conditions unresolved')
        self.assertEqual(len(target['exact_pattern_relations']), 1)
        self.assertTrue(all(not row['exact_pattern_relations'] for row in rows if row['source_kind'] == 'match_pattern'))

    def test_missing_reassigned_promoted_and_miscounted_pattern_roots_fail(self):
        for mutation in ('source only', 'fact', 'relation', 'kind', 'nodes', 'status'):
            data = copy.deepcopy(self.data)
            row = next(row for row in data['pattern_roots'] if row['exact_pattern_relations'])
            if mutation == 'source only':
                data['pattern_roots'] = [row for row in data['pattern_roots'] if row['exact_pattern_relations']]
            elif mutation == 'fact':
                row['fact'] += '-another'
            elif mutation == 'relation':
                row['exact_pattern_relations'] = [data['sites'][-1]['id']]
            elif mutation == 'kind':
                row['shape_kind'] = 'Boolean condition'
            elif mutation == 'nodes':
                row['source_nodes'] = True
            else:
                row['status'] = 'implicit compiled conditions covered'
            with self.subTest(mutation=mutation), self.assertRaisesRegex(ValueError, 'crosswalk differs'):
                self.check(data)

    def test_old_source_and_crosswalk_schemas_cannot_hide_missing_structural_data(self):
        source = copy.deepcopy(self.source)
        source['schema'] = 'technitiumdns-rs.s03-source-syntax.v1'
        with self.assertRaisesRegex(ValueError, 'requires structured source syntax v2'):
            validate(ROOT, source, self.maps['release-inventory'], self.maps, self.data)
        data = copy.deepcopy(self.data)
        data['schema'] = 'technitiumdns-rs.s03-source-crosswalk.v1'
        with self.assertRaisesRegex(ValueError, 'crosswalk differs'):
            self.check(data)


class CandidateSourceControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        folder = ROOT / 'evidence/s03/current'
        read = lambda name: json.loads((folder / f'{name}.json').read_bytes())
        cls.source, cls.shared, cls.crosswalk, cls.pairs = (
            read(name) for name in ('source-syntax', 'shared-inventory', 'source-crosswalk', 'shared-pairs'))

    def check(self, pairs):
        return validate_shared_candidate_sources(self.source, self.shared, self.crosswalk, pairs, root=ROOT)

    def test_all_candidates_match_source_without_qualifying_patterns(self):
        self.assertEqual(self.check(self.pairs), {'compound source trees': 41,
                         'nested compound source trees': 19,
                         'Boolean singleton source nodes': 20,
                         'demonstrated Option singleton sources; independent review pending': 4,
                         'unsupported singleton patterns; observer review pending': 16,
                         'source-bound ordered Option iterations; independent review pending': 1,
                         'hardware-bounded EDE length sources; independent review pending': 1})

    def test_reordered_or_repeated_operands_cannot_share_a_decision_label(self):
        for mutation in ('reverse', 'repeat'):
            data = copy.deepcopy(self.pairs)
            pair = data['slots']['11.0']['pair']
            if mutation == 'reverse':
                pair['operands'].reverse()
            else:
                pair['operands'][1] = pair['operands'][0]
            with self.subTest(mutation=mutation), self.assertRaisesRegex(ValueError, 'source conditions|distinct known'):
                self.check(data)

    def test_operands_from_different_source_decisions_cannot_be_combined(self):
        data = copy.deepcopy(self.pairs)
        data['slots']['11.0']['pair']['operands'][1] = '15.0'
        with self.assertRaisesRegex(ValueError, 'one source decision'):
            self.check(data)

    def test_a_compound_cannot_be_relabelled_a_singleton(self):
        data = copy.deepcopy(self.pairs)
        del data['slots']['11.0']['pair']['operands']
        with self.assertRaisesRegex(ValueError, 'hides other source conditions'):
            self.check(data)

    def test_a_singleton_cannot_hide_opaque_macro_control_flow(self):
        crosswalk = copy.deepcopy(self.crosswalk)
        slot = self.pairs['slots']['47.0']
        site = next(row for row in crosswalk['sites'] if row['path'] == slot['path']
                    and row['span'][:2] == [slot['line'], slot['column']])
        site['opaque_macros'] = ['unexpanded']
        with self.assertRaisesRegex(ValueError, 'opaque macro'):
            validate_shared_candidate_sources(self.source, self.shared, crosswalk, self.pairs, root=ROOT)

    def test_homogeneous_source_bounds_cannot_be_reassigned(self):
        data = copy.deepcopy(self.pairs)
        data['slots']['333.0']['pair']['source_bound']['maximum_evaluations_per_entry'] = 2
        with self.assertRaisesRegex(ValueError, 'source region differs'):
            self.check(data)

    def test_ecs_absence_bound_cannot_be_reassigned_or_used_for_another_guard(self):
        for mutation in ('bound', 'guard'):
            data = copy.deepcopy(self.pairs)
            if mutation == 'bound':
                data['slots']['335.0']['pair']['ecs_bound']['maximum_evaluations_per_entry'] = 2
            else:
                data['slots']['47.0']['pair']['ecs_bound'] = data['slots']['335.0']['pair']['ecs_bound']
                data['slots']['47.0']['pair']['source_observer'] = data['slots']['335.0']['pair']['source_observer']
            with self.subTest(mutation=mutation), self.assertRaisesRegex(ValueError, 'ECS absence source region'):
                self.check(data)

    def test_ede_copy_bound_cannot_be_changed_or_reassigned(self):
        for mutation in ('bound', 'guard'):
            data = copy.deepcopy(self.pairs)
            if mutation == 'bound':
                data['slots']['375.0']['pair']['compiled_copies']['compact'] = data['slots']['375.0']['pair']['compiled_copies']['prefix']
            else:
                data['slots']['47.0']['pair']['ede_bound'] = data['slots']['375.0']['pair']['ede_bound']
            with self.subTest(mutation=mutation), self.assertRaisesRegex(ValueError, 'EDE'):
                self.check(data)

    def test_the_source_operator_controls_trace_and_outcome(self):
        for key in ('states', 'decision'):
            data = copy.deepcopy(self.pairs)
            observation = data['slots']['11.0']['pair']['endpoints'][0]['observations'][0]
            observation[key] = 'FT' if key == 'states' else True
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, 'source formula'):
                self.check(data)

    def test_the_compiled_copy_cannot_be_replaced_by_a_source_match(self):
        data = copy.deepcopy(self.pairs)
        data['slots']['11.0']['pair']['compiled_occurrence'] = 'another-copy'
        with self.assertRaisesRegex(ValueError, 'compiled identity'):
            self.check(data)

    def test_an_ordered_loop_proof_cannot_be_assigned_to_an_if_let(self):
        data = copy.deepcopy(self.pairs)
        data['slots']['601.0']['pair']['endpoints'][0]['observations'][0]['loop_counts'] = [1, 0, 1]
        with self.assertRaisesRegex(ValueError, 'while condition'):
            self.check(data)

    def test_nested_source_formula_and_negation_cannot_be_replaced(self):
        for mutation in ('operator', 'path', 'fact', 'negation'):
            data = copy.deepcopy(self.pairs)
            pair = data['slots']['633.0']['pair']
            if mutation == 'operator':
                pair['source_formula']['op'] = 'or'
            elif mutation == 'path':
                pair['source_formula']['source_node_path'] = [0]
            elif mutation == 'fact':
                pair['source_fact'] = 'another-decision'
            else:
                pair['source_formula']['children'][1]['syntax_ops'] = ['atom']
            with self.subTest(mutation=mutation), self.assertRaisesRegex(ValueError, 'complete source tree'):
                self.check(data)

    def test_a_nested_formula_cannot_use_the_flat_record_format(self):
        data = copy.deepcopy(self.pairs)
        del data['slots']['610.0']['pair']['source_formula']
        with self.assertRaisesRegex(ValueError, 'requires a source formula'):
            self.check(data)

    def test_nested_trace_and_outcome_follow_the_actual_source_formula(self):
        for key, value in (('states', 'F'*12), ('decision', True)):
            data = copy.deepcopy(self.pairs)
            data['slots']['610.0']['pair']['endpoints'][0]['observations'][0][key] = value
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, 'source formula'):
                self.check(data)
