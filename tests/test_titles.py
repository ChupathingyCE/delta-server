# SPDX-FileCopyrightText: 2026 Milenko x Horrible Dev
# SPDX-License-Identifier: MIT
"""Titles (titles.py): python3 -m unittest tests.test_titles"""

import unittest

import titles


class Titles(unittest.TestCase):
    def test_numbers(self):
        # (numbers never reused: the registry's order)
        self.assertEqual(titles.TITLES, ("unknown", "halo1", "halo2", "halo3", "stubbs", "shadowrun",
                                         "halo3odst", "reserved7"))

    def test_clean(self):
        self.assertEqual(titles.clean(None), "halo1")
        self.assertEqual(titles.clean("HALO2"), "halo2")
        self.assertEqual(titles.clean(3), "halo3")
        self.assertEqual(titles.clean("unknown"), "halo1")
        self.assertEqual(titles.clean(True), "halo1")
        self.assertEqual(titles.clean("halo9", ""), "")
        # (a hidden title is read as none)
        self.assertEqual(titles.clean("halo3odst"), "halo1")
        self.assertEqual(titles.clean(7, ""), "")

    def test_listing(self):
        self.assertEqual(titles.of_listing("halo2"), "halo2")
        self.assertEqual(titles.of_listing("", engine=8), "shadowrun")
        self.assertEqual(titles.of_listing("", capabilities="80000000"), "shadowrun")
        self.assertEqual(titles.of_listing(""), "halo1")

    def test_activity(self):
        self.assertEqual(titles.clean_activity("Matchmaking"), "matchmaking")
        self.assertEqual(titles.clean_activity("custom"), "custom")
        self.assertEqual(titles.clean_activity("dancing"), "")

    def test_wanted_set(self):
        self.assertEqual(titles.wanted_set(None), {"halo1"})
        self.assertEqual(titles.wanted_set(""), {"halo1"})
        self.assertIsNone(titles.wanted_set("all"))
        self.assertIsNone(titles.wanted_set("halo1, ALL"))
        self.assertEqual(titles.wanted_set("halo1,halo2,halo3"), {"halo1", "halo2", "halo3"})
        self.assertEqual(titles.wanted_set("halo9"), set())
        self.assertEqual(titles.wanted_set("halo3odst,reserved7"), set())


if __name__ == "__main__":
    unittest.main()
