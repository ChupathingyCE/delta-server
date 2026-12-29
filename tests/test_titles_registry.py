# SPDX-FileCopyrightText: 2026 Milenko x Horrible Dev
# SPDX-License-Identifier: MIT
"""The node's titles against the spec's registry ("titles"): the same
numbers with the same keys, the hidden ones hidden, and none of the node's
missing from the registry. The game has the same check for its own header
(the game's tools/test_titles_registry.py).

The registry is read from DELTA_REGISTRY (a path to registry.json), else
from a delta-spec checkout beside this one; with neither, the test is
skipped. CI checks out both delta-spec and the game's docs/delta/ and runs
it against each.

python3 -m unittest tests.test_titles_registry"""

import json
import os
import unittest
from pathlib import Path

import titles

HERE = Path(__file__).resolve().parent.parent


def registry_paths():
    """the registry.json files to check against"""
    given = os.environ.get("DELTA_REGISTRY", "")
    if given:
        return [Path(path) for path in given.split(os.pathsep) if path]
    beside = HERE.parent / "delta-spec" / "registry.json"
    return [beside] if beside.is_file() else []


def registry_rows(path):
    """{number: (key, meaning)} of a registry's titles"""
    rows = json.loads(path.read_text(encoding="utf-8"))["titles"]["rows"]
    table = {}
    for row in rows:
        assert row["value"] not in table, f"{path}: title {row['value']} twice"
        table[row["value"]] = (row["key"], row.get("meaning", ""))
    return table


class TitlesRegistry(unittest.TestCase):
    def setUp(self):
        self.paths = registry_paths()
        if not self.paths:
            self.skipTest("no registry: set DELTA_REGISTRY, or check out delta-spec beside this")

    def test_every_node_title_is_the_registry_s(self):
        for path in self.paths:
            table = registry_rows(path)
            for number, key in enumerate(titles.TITLES):
                with self.subTest(registry=str(path), title=key):
                    self.assertIn(number, table, f"title {number} ({key}) is not in the registry")
                    self.assertEqual(table[number][0], key, f"title {number} is {table[number][0]} in the registry")

    def test_the_registry_has_no_title_the_node_lacks(self):
        for path in self.paths:
            table = registry_rows(path)
            for number, (key, _meaning) in table.items():
                with self.subTest(registry=str(path), title=key):
                    self.assertLess(number, len(titles.TITLES), f"the node doesn't know title {number} ({key})")

    def test_reserved_and_hidden_titles_are_hidden(self):
        for path in self.paths:
            table = registry_rows(path)
            for number, (key, meaning) in table.items():
                text = meaning.lower()
                if "reserved" in text or "hidden" in text:
                    with self.subTest(registry=str(path), title=key):
                        self.assertIn(key, titles.HIDDEN, f"{key} is hidden or reserved in the registry")
            for key in titles.HIDDEN:
                number = titles.TITLES.index(key)
                text = table[number][1].lower()
                with self.subTest(registry=str(path), title=key):
                    self.assertTrue("reserved" in text or "hidden" in text,
                                    f"{key} is hidden on the node: the registry says it is shown")

    def test_names_only_for_shown_titles(self):
        # (a name the friend rows show: every shown title but "unknown" has one)
        for key in titles.TITLES:
            if key == "unknown" or key in titles.HIDDEN:
                continue
            with self.subTest(title=key):
                self.assertIn(key, titles.NAMES)


if __name__ == "__main__":
    unittest.main()
