# SPDX-FileCopyrightText: 2026 Milenko x Horrible Dev
# SPDX-License-Identifier: MIT
"""Grants through the node (grants.enabled): off by default, the grant and
grants commands, and what a profile's next certificate would carry:
python3 -m unittest tests.test_node_grants"""

import argparse
import contextlib
import io
import tempfile
import unittest
from pathlib import Path

import config
import delta_node
import grants

PLAYER = "ab" * 16


def node_with(folder, enabled):
    settings = config.load("", environ={})
    settings["node"].update(domain="node.test", data=str(Path(folder) / "data"),
                            database=str(Path(folder) / "node.db"))
    settings["grants"]["enabled"] = enabled
    return delta_node.Node(settings, log=lambda text: None)


def run(node, *words):
    parser = argparse.Namespace(command=words[0], handle=words[1], kind=words[2] if len(words) > 2 else "",
                                value=words[3] if len(words) > 3 else "", title=0, days=0, reason="Game night winner")
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = delta_node.grant_command(node, parser)
    return code, out.getvalue()


class NodeGrants(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)

    def test_off_by_default(self):
        self.assertFalse(config.load("", environ={})["grants"]["enabled"])
        node = node_with(self.folder.name, False)
        self.addCleanup(node.close)
        self.assertIsNone(node.grants)
        self.assertEqual(node.grant_hooks(), {})
        self.assertEqual(run(node, "grants", "walter"), (1, "grants are off (grants.enabled)\n"))

    def test_on_a_role_and_its_plate(self):
        node = node_with(self.folder.name, True)
        self.addCleanup(node.close)
        self.assertEqual(node.accounts.create(PLAYER, "walter", ""), "")
        self.assertEqual(run(node, "grant", "nobody", "role", "pro")[0], 1)
        code, out = run(node, "grant", "walter", "role", "pro")
        self.assertEqual(code, 0, out)
        self.assertTrue(out.startswith("granted"))
        self.assertTrue(run(node, "grant", "@walter", "role", "pro")[1].startswith("already held"))
        self.assertEqual(run(node, "grant", "walter", "role", "boss"), (1, "No such role.\n"))
        hooks = node.grant_hooks()
        self.assertEqual(hooks["grants_of"](PLAYER), [(0, 0, grants.ROLES["pro"][0], 0)])
        self.assertEqual(hooks["plates_of"](PLAYER), [(grants.PRO_PLATE[0], grants.PRO_PLATE[1], 0)])
        self.assertIn("role pro", run(node, "grants", "walter")[1])
        self.assertEqual(node.grants.file_share_slots(PLAYER), grants.PRO_FILE_SHARE_SLOTS)

    def test_needs_a_data_folder(self):
        settings = config.load("", environ={})
        settings["node"].update(domain="node.test", database=":memory:")
        settings["grants"]["enabled"] = True
        with self.assertRaises(config.ConfigError):
            delta_node.Node(settings, log=lambda text: None)
        with self.assertRaises(config.ConfigError):
            config.check_grants({"grants": {"enabled": "maybe"}})


if __name__ == "__main__":
    unittest.main()
