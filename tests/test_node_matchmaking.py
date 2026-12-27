# SPDX-FileCopyrightText: 2026 Milenko x Horrible Dev
# SPDX-License-Identifier: MIT
"""Matchmaking through the node (matchmaking.enabled): the game's
/v1/match, a pool server's poll at /v1/match/server, and a match from
search to ticket: python3 -m unittest tests.test_node_matchmaking"""

import http.client
import json
import secrets
import tempfile
import threading
import unittest
from pathlib import Path

import accounts
import config
import delta_node
import matchmaking

GAME_AGENT = "ChupathingyCE/0.9.3 (linux; x86_64)"
SERVER_ID = "s" + "1" * 16
TOKEN = "t" * 40

PLAYLISTS = {"playlists": [
    {"id": "duel", "name": "Duel", "teams": 0, "min_players": 2, "max_players": 2, "largest_party": 1,
     "entries": [{"map": "chillout", "game_type": "slayer"}]},
    {"id": "h2_duel", "name": "Duel", "title": "halo2", "teams": 0, "min_players": 2, "max_players": 2,
     "largest_party": 1, "needs": "mcc", "entries": [{"map": "lockout", "game_type": "slayer"}]},
]}


class NodeMatchmaking(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.folder = tempfile.TemporaryDirectory()
        folder = Path(cls.folder.name)
        (folder / "playlists.json").write_text(json.dumps(PLAYLISTS))
        (folder / "pool.txt").write_text(f"# the pool\n{SERVER_ID} {TOKEN}\n")
        settings = config.load("", environ={})
        settings["node"].update(domain="node.test", data=str(folder / "data"), database=":memory:")
        settings["matchmaking"].update(enabled=True, playlists_file=str(folder / "playlists.json"),
                                       pool_file=str(folder / "pool.txt"),
                                       ticket_key_file=str(folder / "ticket.key"))
        cls.node = delta_node.Node(settings, log=lambda text: None)
        cls.httpd = delta_node.make_server(cls.node, "127.0.0.1", 0)
        cls.port = cls.httpd.server_address[1]
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()
        cls.node.close()
        cls.folder.cleanup()

    def call(self, method, path, body=None, headers=None):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        sent = {"User-Agent": GAME_AGENT, **(headers or {})}
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            sent["Content-Type"] = "application/json"
        connection.request(method, path, body=data, headers=sent)
        answer = connection.getresponse()
        raw = answer.read().decode()
        connection.close()
        return answer.status, json.loads(raw) if raw.startswith("{") else raw

    def poll(self, match, token=TOKEN):
        return self.call("POST", "/v1/match/server", {"server_id": SERVER_ID, "match": match},
                         {"Authorization": f"Bearer {token}"})

    def test_playlists_by_title(self):
        status, answer = self.call("GET", "/v1/match")
        self.assertEqual(status, 200)
        self.assertEqual([p["id"] for p in answer["playlists"]], ["duel"])
        self.assertEqual(len(answer["ticket_key"]), 64)
        status, answer = self.call("GET", "/v1/match?title=halo2")
        self.assertEqual([(p["id"], p["needs"]) for p in answer["playlists"]], [("h2_duel", ["mcc"])])
        # (?has=: a copy without the set isn't shown what it can't play)
        status, answer = self.call("GET", "/v1/match?title=halo2&has=xbox")
        self.assertEqual(answer["playlists"], [])
        self.assertTrue(self.call("GET", "/v1/node")[1]["services"]["matchmaking"])

    def test_pool_server_token(self):
        self.assertEqual(self.poll({"state": "idle", "playlists": ["duel"]}, token="x" * 40)[0], 401)
        status, answer = self.call("POST", "/v1/match/server", {"server_id": SERVER_ID, "match": {"state": "idle"}})
        self.assertEqual(status, 401)
        status, answer = self.poll({"state": "idle", "playlists": ["duel"]})
        self.assertEqual(status, 200)
        self.assertNotIn("match", answer)

    def test_not_the_game(self):
        status, _ = self.call("POST", "/v1/match", {"key": secrets.token_hex(32)}, {"User-Agent": "curl/8"})
        self.assertEqual(status, 403)

    def test_a_match(self):
        keys = [secrets.token_hex(32) for _ in range(2)]
        for key in keys:
            status, answer = self.call("POST", "/v1/match", {"key": key, "action": "search", "playlist": "duel"})
            self.assertEqual((status, answer["state"]), (200, "searching"))
        self.assertEqual(self.poll({"state": "idle", "playlists": ["duel"]})[0], 200)
        self.node.matchmaking.tick()
        status, answer = self.poll({"state": "idle", "playlists": ["duel"]})
        offered = answer["match"]
        self.assertEqual((offered["playlist"], offered["map"], len(offered["players"])), ("duel", "chillout", 2))
        self.assertEqual({p["account"] for p in offered["players"]},
                         {accounts.player_id_of(key) for key in keys})
        self.assertTrue(all(p["kind"] == "guest" for p in offered["players"]))
        invite = secrets.token_hex(32)
        self.poll({"state": "waiting", "playlists": ["duel"], "id": offered["id"], "invite": invite})
        status, answer = self.call("POST", "/v1/match", {"key": keys[0]})
        self.assertEqual(answer["state"], "found")
        self.assertEqual(answer["found"]["join"], "halo://join/" + invite)
        ticket = matchmaking.read_ticket(bytes.fromhex(answer["found"]["ticket"]),
                                         bytes.fromhex(offered["ticket_key"]))
        self.assertEqual((ticket["match"], ticket["server_id"], ticket["account"]),
                         (offered["id"], SERVER_ID, accounts.player_id_of(keys[0])))
        # (the result taken, and acknowledged)
        result = {"id": offered["id"], "completed": True, "seconds": 300, "players": [
            {"account": accounts.player_id_of(key), "score": 5 - n, "kills": 5 - n, "deaths": n, "quit": False}
            for n, key in enumerate(keys)]}
        status, answer = self.poll({"state": "done", "playlists": ["duel"], "id": offered["id"], "result": result})
        self.assertEqual(answer.get("match_done"), offered["id"])
        self.assertEqual(self.node.matchmaking.rows(offered["id"])["game"]["state"], "completed")


class Off(unittest.TestCase):
    def test_off_by_default(self):
        settings = config.load("", environ={})
        settings["node"].update(database=":memory:", data=tempfile.mkdtemp())
        node = delta_node.Node(settings, log=lambda text: None)
        try:
            self.assertIsNone(node.matchmaking)
            self.assertFalse(node.info()["services"]["matchmaking"])
        finally:
            node.close()

    def test_bad_pool_file(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        (Path(folder.name) / "pool.txt").write_text("not-a-server short\n")
        settings = config.load("", environ={})
        settings["node"].update(database=":memory:", data=folder.name)
        settings["matchmaking"].update(enabled=True, pool_file=str(Path(folder.name) / "pool.txt"),
                                       ticket_key_file=str(Path(folder.name) / "ticket.key"))
        with self.assertRaisesRegex(config.ConfigError, "pool_file line 1"):
            delta_node.Node(settings, log=lambda text: None)


if __name__ == "__main__":
    unittest.main()
