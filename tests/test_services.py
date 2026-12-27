# SPDX-FileCopyrightText: 2026 Milenko x Horrible Dev
# SPDX-License-Identifier: MIT
"""The Delta services' table (services.py): python3 -m unittest tests.test_services"""

import unittest

import services


class Services(unittest.TestCase):
    def test_the_table(self):
        rows = services.directory()
        self.assertEqual(len(rows), 14)
        self.assertEqual(len({row["key"] for row in rows}), 14)
        for row in rows:
            self.assertIn(row["status"], (services.LIVE, services.PARTIAL, services.PLANNED))
            if row["status"] == services.PLANNED:
                self.assertTrue(row["not_yet"], row["key"])
                self.assertTrue(row["paths"], row["key"])

    def test_not_yet(self):
        self.assertEqual(services.not_yet("/v1/ratings")["service"], "ratings")
        self.assertEqual(services.not_yet("/v1/ratings/halo2/x")["reason"], "not_yet")
        self.assertIsNone(services.not_yet("/v1/ratingsx"))
        self.assertIsNone(services.not_yet("/v1/presence"))
        self.assertIsNone(services.not_yet("/v1/games"))
        # (every planned service has a path that says so)
        reserved = {key for _, key, _ in services.NOT_YET}
        for row in services.directory():
            if row["status"] == services.PLANNED:
                self.assertIn(row["key"], reserved)


if __name__ == "__main__":
    unittest.main()
