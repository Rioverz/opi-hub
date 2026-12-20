"""Self-tests for the frozen method count: the tree passes, and a count
above or below the frozen one is named with both numbers

Run from `opi-hub/tools`: `py -3 -m unittest hub_tests.test_frozen_count_guard -v`
"""
from __future__ import annotations

import unittest

import hub_contract

from .guards import session_architecture

FROZEN = session_architecture.FROZEN_METHOD_COUNT


class FrozenCountGuardTests(unittest.TestCase):
    def test_the_tree_passes(self) -> None:
        contract = hub_contract.load_contract()
        count = len(set(hub_contract.method_names(contract)))
        self.assertIsNone(session_architecture.frozen_count_error(count))

    def test_a_method_count_above_the_frozen_count_is_named(self) -> None:
        error = session_architecture.frozen_count_error(FROZEN + 1)
        self.assertIsNotNone(error)
        self.assertIn(str(FROZEN + 1), error)
        self.assertIn(str(FROZEN), error)

    def test_a_method_count_below_the_frozen_count_is_named(self) -> None:
        error = session_architecture.frozen_count_error(FROZEN - 1)
        self.assertIsNotNone(error)
        self.assertIn(str(FROZEN - 1), error)
        self.assertIn(str(FROZEN), error)


if __name__ == "__main__":
    unittest.main()
