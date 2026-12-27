# SPDX-FileCopyrightText: 2026 Milenko x Horrible Dev
# SPDX-License-Identifier: MIT
"""Federation between nodes (federation_nodes.py) and the two-node test
network (tools/two_nodes.py), on loopback only: python3 -m unittest
tests.test_federation_nodes. Nothing here talks to a live server or uses a
real key."""

import secrets
import sqlite3
import threading
import unittest

import ed25519
import federation_nodes as federation
import identity
from tools import two_nodes as testnet

NOW = 1798300000
HOME = "chupathingy.org"
OTHER = "example.net"


def keys():
    seed = secrets.token_bytes(32)
    return seed, ed25519.public_key(seed)


def node_cert(root_seed, domain, node_public=None, issuer_public=None, start=NOW - 60, days=30):
    node_public = node_public or keys()[1]
    issuer_public = issuer_public or keys()[1]
    body = federation.node_body(domain, federation.FLAG_ISSUER, start, start + days * 86400, node_public, issuer_public)
    return federation.sign_node(root_seed, body)


class Names(unittest.TestCase):
    def test_parse(self):
        self.assertEqual(federation.parse_name("bob:example.net", HOME), ("bob", OTHER))
        self.assertEqual(federation.parse_name("@Alice", HOME), ("alice", HOME))
        self.assertEqual(federation.parse_name(" milenko:chupathingy.org ", HOME), ("milenko", HOME))
        for bad in ("", "ab", "bob:", ":example.net", "bob:localhost", "bob:horrible", "bob:a.b:c.d",
                    "bob:-x.dev", "bob:x.123", "b o b", "bob:" + "a" * 60 + ".dev", None, 5):
            self.assertIsNone(federation.parse_name(bad, HOME), repr(bad))

    def test_whole_strings(self):
        for tail in ("\n", "\r\n", " ", "\t"):
            self.assertFalse(federation.domain_ok(OTHER + tail))
            self.assertIsNone(federation.split_id("B1:" + OTHER + tail, HOME))

    def test_shown_bare_at_home_qualified_elsewhere(self):
        self.assertEqual(federation.show_name("alice", HOME, HOME), "alice")
        self.assertEqual(federation.show_name("bob", OTHER, HOME), "bob:example.net")
        self.assertLessEqual(len("a" * 20 + ":" + "b" * 59 + ".dev"), federation.NAME_MOST)

    def test_a_local_handle_never_has_a_colon(self):
        # (so a remote player's qualified name never lands on a local one)
        self.assertIsNone(identity.HANDLE.match("bob:example.net"))

    def test_ids(self):
        self.assertEqual(federation.qualify("B123", OTHER), "B123:example.net")
        self.assertEqual(federation.split_id("B123:example.net", HOME), ("B123", OTHER))
        self.assertEqual(federation.split_id("B123", HOME), ("B123", HOME))
        self.assertIsNone(federation.split_id("B 1:example.net", HOME))
        with self.assertRaises(ValueError):
            federation.qualify("x", "nodot")


class NodeCertificates(unittest.TestCase):
    def setUp(self):
        self.root_seed, self.root = keys()

    def test_round_trip(self):
        node_seed, node_public = keys()
        cert = node_cert(self.root_seed, OTHER, node_public)
        fields = federation.parse_node(cert)
        self.assertEqual(fields["domain"], OTHER)
        self.assertEqual(fields["node_key"], node_public)
        self.assertEqual(federation.check_node(fields, [self.root], NOW), "")
        self.assertEqual(federation.check_node(fields, [self.root], NOW, domain=OTHER), "")

    def test_refusals(self):
        fields = federation.parse_node(node_cert(self.root_seed, OTHER))
        self.assertEqual(federation.check_node(fields, [keys()[1]], NOW), "not signed by a root key")
        self.assertEqual(federation.check_node(fields, [self.root], NOW, domain=HOME), "for another domain")
        self.assertEqual(federation.check_node(fields, [self.root], NOW + 40 * 86400), "expired")
        self.assertEqual(federation.check_node(fields, [self.root], NOW - 86400), "not valid yet")
        long = federation.parse_node(node_cert(self.root_seed, OTHER, days=200))
        self.assertEqual(federation.check_node(long, [self.root], NOW), "valid too long")
        same = keys()[1]
        one = federation.parse_node(node_cert(self.root_seed, OTHER, same, same))
        self.assertEqual(federation.check_node(one, [self.root], NOW), "the node key and the issuer key are one key")

    def test_a_changed_domain_breaks_the_signature(self):
        cert = bytearray(node_cert(self.root_seed, "aaaa.dev"))
        cert[federation.NODE_HEADER:federation.NODE_HEADER + 4] = b"bbbb"
        self.assertEqual(federation.check_node(federation.parse_node(bytes(cert)), [self.root], NOW),
                         "not signed by a root key")

    def test_the_mark(self):
        body = federation.node_body(OTHER, 0, NOW - 60, NOW + 86400, keys()[1], keys()[1], glyph=3, color=b"\x10\x80\xff")
        fields = federation.parse_node(federation.sign_node(self.root_seed, body))
        self.assertEqual((fields["glyph"], fields["color"]), (3, b"\x10\x80\xff"))
        self.assertEqual(federation.MARK_GLYPHS[fields["glyph"]], "square")
        with self.assertRaises(ValueError):
            federation.node_body(OTHER, 0, NOW - 60, NOW + 86400, keys()[1], keys()[1], glyph=len(federation.MARK_GLYPHS))

    def test_the_delta_mark_is_home_alone(self):
        for domain, why in ((OTHER, "the Delta mark on another network"), ("play.chupathingy.org", ""),
                            ("chupathingy.org.evil.dev", "the Delta mark on another network")):
            body = federation.node_body(domain, 0, NOW - 60, NOW + 86400, keys()[1], keys()[1], glyph=federation.HOME_GLYPH)
            fields = federation.parse_node(federation.sign_node(self.root_seed, body))
            self.assertEqual(federation.check_node(fields, [self.root], NOW), why, domain)

    def test_parse_refuses_what_isnt_one(self):
        cert = node_cert(self.root_seed, OTHER)
        for bad in (b"", cert[:-1], cert + b"x", b"CISS" + cert[4:], cert[:4] + b"\x02" + cert[5:]):
            self.assertIsNone(federation.parse_node(bad))

    def test_roots_are_never_pooled(self):
        # (one network's root keys never vouch for another network's node)
        own_seed, own = keys()
        directory = federation.Directory({HOME: [self.root], OTHER: [own]}, clock=lambda: NOW)
        with self.assertRaisesRegex(ValueError, "not signed by a root key"):
            directory.add(node_cert(self.root_seed, OTHER))
        self.assertEqual(directory.add(node_cert(own_seed, OTHER)), OTHER)
        with self.assertRaisesRegex(ValueError, "doesn't list"):
            directory.add(node_cert(own_seed, "third.example"))

    def test_defederated(self):
        directory = federation.Directory({OTHER: [self.root]}, clock=lambda: NOW)
        directory.add(node_cert(self.root_seed, OTHER))
        directory.block(OTHER)
        self.assertIsNone(directory.node(OTHER))
        with self.assertRaises(ValueError):
            directory.add(node_cert(self.root_seed, OTHER))


class SignedRequests(unittest.TestCase):
    def setUp(self):
        root_seed, root = keys()
        self.node_seed, node_public = keys()
        self.directory = federation.Directory({OTHER: [root]}, clock=lambda: NOW)
        self.directory.add(node_cert(root_seed, OTHER, node_public))
        self.nonces = federation.Nonces(clock=lambda: NOW)

    def signed(self, body=b'{"a": 1}', path="/v2/federation/inbox", audience=HOME, when=NOW):
        return federation.sign_request(self.node_seed, OTHER, "POST", audience, path, body, now=when)

    def verify(self, headers, body=b'{"a": 1}', path="/v2/federation/inbox", now=NOW):
        return federation.verify_request(headers, "POST", HOME, path, body, self.directory, self.nonces, now=now)

    def test_good(self):
        self.assertEqual(self.verify(self.signed()), OTHER)

    def test_replayed(self):
        headers = self.signed()
        self.verify(headers)
        with self.assertRaisesRegex(federation.Unsigned, "seen before"):
            self.verify(headers)

    def test_tampered(self):
        with self.assertRaisesRegex(federation.Unsigned, "doesn't check"):
            self.verify(self.signed(), body=b'{"a": 2}')
        with self.assertRaisesRegex(federation.Unsigned, "doesn't check"):
            self.verify(self.signed(), path="/v2/federation/presence")

    def test_for_another_node(self):
        with self.assertRaisesRegex(federation.Unsigned, "doesn't check"):
            self.verify(self.signed(audience="third.example"))

    def test_old_or_early(self):
        with self.assertRaisesRegex(federation.Unsigned, "too far"):
            self.verify(self.signed(when=NOW - federation.WINDOW - 1))
        with self.assertRaisesRegex(federation.Unsigned, "too far"):
            self.verify(self.signed(when=NOW + federation.WINDOW + 1))

    def test_claims_another_domain(self):
        headers = self.signed()
        headers["Delta-Node"] = "third.example"
        with self.assertRaisesRegex(federation.Unsigned, "doesn't know"):
            self.verify(headers)

    def test_not_signed(self):
        for headers in ({}, {"Delta-Node": OTHER}, dict(self.signed(), **{"Delta-Signature": "zz"})):
            with self.assertRaises(federation.Unsigned):
                self.verify(headers)


class Remote(unittest.TestCase):
    def setUp(self):
        self.database = sqlite3.connect(":memory:")
        self.remote = federation.RemoteAccounts(self.database, threading.RLock(), clock=lambda: NOW)

    def test_a_local_id_of_our_own(self):
        theirs = "ab" * 16
        mine = self.remote.local_for(OTHER, theirs, "bob")
        self.assertNotEqual(mine, theirs)
        self.assertEqual(self.remote.local_for(OTHER, theirs, "bobby"), mine)
        self.assertEqual(self.remote.origin(mine), {"domain": OTHER, "remote_id": theirs, "handle": "bobby"})
        self.assertEqual(self.remote.find(OTHER, "bobby"), mine)
        self.assertIsNone(self.remote.origin("cd" * 16))

    def test_the_same_id_on_two_nodes_is_two_players(self):
        theirs = "ab" * 16
        self.assertNotEqual(self.remote.local_for(OTHER, theirs, "bob"), self.remote.local_for("third.example", theirs, "bob"))

    def test_never_a_local_players_id(self):
        asked = []
        made = self.remote.local_for(OTHER, "ab" * 16, "bob", taken=lambda local_id: asked.append(local_id) or len(asked) < 3)
        self.assertEqual(made, asked[2])
        self.assertNotIn(made, asked[:2])

    def test_refuses_what_isnt_a_player(self):
        for domain, remote_id, handle in ((OTHER, "x", "bob"), ("nodot", "ab" * 16, "bob"), (OTHER, "ab" * 16, "b:c")):
            with self.assertRaises(ValueError):
                self.remote.local_for(domain, remote_id, handle)


class TwoNodes(unittest.TestCase):
    """the whole proof: two nodes on loopback, test roots only"""

    def test_the_proof(self):
        lines = []
        failures = testnet.local(say=lines.append)
        self.assertEqual(failures, [], "\n".join(lines))
        self.assertGreaterEqual(len(lines), 16)

    def test_refuses_roots_that_arent_a_test_networks(self):
        import json
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "networks.json"
            path.write_text(json.dumps({"networks": {OTHER: ["00" * 32]}}))
            with self.assertRaises(SystemExit):
                testnet.read_networks(path)
            with self.assertRaises(SystemExit):
                testnet.make_node({"domain": OTHER, "keys": [{"seed": "00" * 32}]}, Path(folder) / "node")

    def test_refuses_a_real_nodes_data_folder(self):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as folder:
            (Path(folder) / "node.db").write_bytes(b"")
            with self.assertRaises(SystemExit):
                testnet.make_node(testnet.test_roots(OTHER), Path(folder))


if __name__ == "__main__":
    unittest.main()
