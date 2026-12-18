"""Regression controls for the synthetic ECS DNS question encoder."""

import unittest

from compare_resolver_ecs_wire import question_wire


class QuestionWireTests(unittest.TestCase):
    def test_absolute_and_relative_spellings_have_one_root_label(self):
        expected = b'\x07example\x03com\x00\x00\x01\x00\x01'
        self.assertEqual(question_wire('example.com'), expected)
        self.assertEqual(question_wire('example.com.'), expected)
        self.assertEqual(question_wire('.'), b'\x00\x00\x01\x00\x01')

    def test_empty_interior_label_is_rejected(self):
        with self.assertRaisesRegex(ValueError, 'invalid ECS fixture question name'):
            question_wire('example..com')


if __name__ == '__main__':
    unittest.main()
