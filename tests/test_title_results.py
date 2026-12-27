# SPDX-FileCopyrightText: 2026 Milenko x Horrible Dev
# SPDX-License-Identifier: MIT
"""Title results (title_results.py): the checks, the store, and the node's
POST /v1/title_results from a trusted server or the host that lists the
game, with title_results.enabled: python3 -m unittest tests.test_title_results"""

import gzip
import http.client
import json
import os
import sqlite3
import tempfile
import threading
import time
import unittest
from pathlib import Path

import config
import delta_node
import title_results

GAME_AGENT = "ChupathingyCE/0.9.3 (linux; x86_64)"
SERVER_ID = "s" + "2" * 16
TOKEN = "r" * 40

INVITE = "cd" * 32


def document(game_id="h2game-00000001", ended=None, **more):
    """a Halo 2 host's document (the spec's title-results.md)"""
    ended = int(time.time()) - 30 if ended is None else ended
    body = {
        "version": 1, "title": "halo2",
        "server": {"name": "Halo 2 [D]", "build": "0.9.3a", "platform": "linux-x64-server"},
        "game": {"id": game_id, "invite": INVITE, "map": "lockout", "engine": 2, "gametype": "Slayer", "teams": 0,
                 "started": ended - 300, "ended": ended, "end_reason": "score", "bots": False,
                 "variant": {"score_to_win": 25, "time_limit": 0, "lives": 0, "radar": "normal"}},
        "teams": [],
        "players": [
            {"name": "Walter", "team": -1, "bot": False, "place": 0, "score": 25, "kills": 25, "deaths": 3, "assists": 2,
             "betrayals": 0, "suicides": 1, "statistics": {"head_shots": 7, "shots_fired": 300, "shots_hit": 120},
             "medals": {"multiple_kill_2": 3}, "weapons": [{"weapon": "battle_rifle", "kills": 20, "head_shots": 7}],
             "versus": {"killed": [0, 25], "killed_by": [0, 3]}, "a_field_no_page_reads": {"deep": [1, 2, 3]}},
            {"name": "Guven", "team": -1, "bot": False, "place": 1, "score": 3, "kills": 3, "deaths": 25},
        ],
        "a_new_member": "kept",
    }
    body.update(more)
    return body


class Checks(unittest.TestCase):
    def test_basics(self):
        checked = title_results.check(document(), time.time())
        self.assertEqual((checked["title"], checked["version"], checked["game"]["map"]), ("halo2", 1, "lockout"))
        self.assertEqual(checked["game"]["duration"], 300)
        self.assertEqual([p["name"] for p in checked["players"]], ["Walter", "Guven"])
        self.assertEqual(checked["players"][0]["kills"], 25)

    def test_refused(self):
        now = time.time()
        cases = [
            ("bad version", dict(version=99)),
            ("bad title", dict(title="halo1")),
            ("bad players", dict(players=[])),
        ]
        for message, change in cases:
            with self.assertRaises(title_results.Refused) as caught:
                title_results.check(document(**change), now)
            self.assertEqual(caught.exception.message, message)
        body = document()
        body["game"]["id"] = "x"
        self.assertRaises(title_results.Refused, title_results.check, body, now)
        body = document(ended=int(now) - 30 * 86400)
        self.assertRaises(title_results.Refused, title_results.check, body, now)
        body = document()
        body["game"]["coop"] = True
        with self.assertRaises(title_results.Refused) as caught:
            title_results.check(body, now)
        self.assertEqual(caught.exception.status, 422)
        body = document()
        body["players"][0]["name"] = ""
        self.assertRaises(title_results.Refused, title_results.check, body, now)
        body = document()
        body["players"][0]["kills"] = "many"
        self.assertRaises(title_results.Refused, title_results.check, body, now)

    def test_caps(self):
        now = time.time()
        deep = {}
        for _ in range(20):
            deep = {"a": deep}
        for change in ({"deep": deep}, {"long": "x" * 5000}, {"wide": {f"k{n}": n for n in range(2000)}},
                       {"many": list(range(200000))}, {"big": 2 ** 60}):
            with self.assertRaises(title_results.Refused):
                title_results.check(document(**change), now)

    def test_bots_marked(self):
        body = document()
        body["players"][1]["bot"] = True
        self.assertTrue(title_results.check(body, time.time())["game"]["bots"])
        body = document()
        body["game"]["bots"] = True
        self.assertTrue(title_results.check(body, time.time())["game"]["bots"])
        self.assertFalse(title_results.check(document(), time.time())["game"]["bots"])


class Store(unittest.TestCase):
    def setUp(self):
        self.database = sqlite3.connect(":memory:", check_same_thread=False)
        self.store = title_results.TitleResults(self.database)

    def test_kept_whole(self):
        body = document()
        result, duplicate = self.store.keep(body, title_results.check(body, time.time()), 1, "trusted", 7)
        self.assertFalse(duplicate)
        kept = self.store.get(result)
        self.assertEqual(kept["document"], body)
        self.assertEqual(kept["document"]["a_new_member"], "kept")
        self.assertEqual(kept["document"]["players"][0]["a_field_no_page_reads"], {"deep": [1, 2, 3]})
        self.assertEqual((kept["title"], kept["map"], kept["report"], kept["bots"]), ("halo2", "lockout", 7, False))
        rows = self.database.execute("SELECT slot, name, kills, deaths, assists, document FROM title_result_players "
                                     "WHERE result = ? ORDER BY slot", (result,)).fetchall()
        self.assertEqual([r[:5] for r in rows], [(0, "Walter", 25, 3, 2), (1, "Guven", 3, 25, 0)])
        self.assertEqual(json.loads(rows[0][5])["statistics"]["head_shots"], 7)

    def test_resend_and_change(self):
        body = document()
        first, _ = self.store.keep(body, title_results.check(body, time.time()), 1, "trusted")
        again, duplicate = self.store.keep(body, title_results.check(body, time.time()), 1, "trusted")
        self.assertEqual((again, duplicate), (first, True))
        changed = document()
        changed["players"][0]["kills"] = 24
        with self.assertRaises(title_results.Refused) as caught:
            self.store.keep(changed, title_results.check(changed, time.time()), 1, "trusted")
        self.assertEqual(caught.exception.status, 409)
        # (another server's game of the same ID is its own)
        other, duplicate = self.store.keep(changed, title_results.check(changed, time.time()), 2, "trusted")
        self.assertNotEqual(other, first)

    def test_added_to_an_older_database(self):
        folder = tempfile.TemporaryDirectory()
        path = os.path.join(folder.name, "node.db")
        database = sqlite3.connect(path)
        database.execute("CREATE TABLE reports (id INTEGER PRIMARY KEY, report TEXT)")
        database.execute("INSERT INTO reports (report) VALUES ('{}')")
        database.commit()
        title_results.TitleResults(database)
        title_results.TitleResults(database)
        self.assertEqual(database.execute("SELECT COUNT(*) FROM reports").fetchone()[0], 1)
        database.close()
        folder.cleanup()

    def test_rate(self):
        now = [1000.0]
        store = title_results.TitleResults(self.database, clock=lambda: now[0])
        self.assertEqual(store.allow("a"), 0)
        self.assertGreater(store.allow("a"), 0)
        self.assertEqual(store.allow("b"), 0)
        now[0] += title_results.INTERVAL
        self.assertEqual(store.allow("a"), 0)


class Interface(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.folder = tempfile.TemporaryDirectory()
        folder = Path(cls.folder.name)
        (folder / "servers.txt").write_text(f"# trusted servers\n{SERVER_ID} {TOKEN}\n")
        settings = config.load("", environ={})
        settings["node"].update(domain="node.test", data=str(folder / "data"), database=":memory:")
        settings["title_results"].update(enabled=True, servers_file=str(folder / "servers.txt"))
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

    def setUp(self):
        self.node.results.sent.clear()

    def post(self, body, token=None, encoding=None, content_type="application/json", path="/v1/title_results",
             port=None):
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        headers = {"User-Agent": GAME_AGENT, "Content-Type": content_type}
        if token:
            headers["Authorization"] = "Bearer " + token
        if encoding:
            headers["Content-Encoding"] = encoding
        connection = http.client.HTTPConnection("127.0.0.1", port or self.port, timeout=10)
        connection.request("POST", path, body=data, headers=headers)
        answer = connection.getresponse()
        raw = answer.read()
        connection.close()
        return answer.status, json.loads(raw) if raw.startswith(b"{") else raw

    def test_trusted(self):
        body = document(game_id="trusted-h2-0001")
        status, answer = self.post(gzip.compress(json.dumps(body).encode()), TOKEN, "gzip")
        self.assertEqual(status, 200, answer)
        self.assertFalse(answer["duplicate"])
        kept = self.node.results.get(answer["result"])
        self.assertEqual((kept["document"], kept["tier"]), (body, "trusted"))
        self.node.results.sent.clear()
        status, again = self.post(body, TOKEN)
        self.assertEqual((status, again["result"], again["duplicate"]), (200, answer["result"], True))

    def test_the_host_that_lists_it(self):
        self.assertEqual(self.post(document(game_id="h2-not-listed-01"))[0], 403)
        self.node.results.sent.clear()
        with self.node.games.lock:
            self.node.games.games[INVITE] = {"invite": INVITE, "name": "Halo 2 game", "address": "127.0.0.1",
                                             "time": self.node.games.clock()}
        try:
            status, answer = self.post(document(game_id="h2-listed-0001"))
            self.assertEqual(status, 200, answer)
            self.assertEqual(self.node.results.get(answer["result"])["tier"], "host")
        finally:
            with self.node.games.lock:
                self.node.games.games.pop(INVITE, None)

    def test_refusals(self):
        self.assertEqual(self.post(document(), "x" * 40)[0], 401)
        self.assertEqual(self.post(b"{}", TOKEN, content_type="text/plain")[0], 415)
        self.assertEqual(self.post(b"not json", TOKEN)[0], 400)
        self.node.results.sent.clear()
        self.assertEqual(self.post(b"{}", TOKEN, encoding="br")[0], 415)
        self.node.results.sent.clear()
        self.assertEqual(self.post(b"not gzip", TOKEN, encoding="gzip")[0], 400)
        self.node.results.sent.clear()
        self.assertEqual(self.post(document(title="halo1"), TOKEN)[0], 400)
        self.node.results.sent.clear()
        cap, title_results.MAXIMUM_BODY = title_results.MAXIMUM_BODY, 100
        try:
            self.assertEqual(self.post(b"x" * 200, TOKEN)[0], 413)
        finally:
            title_results.MAXIMUM_BODY = cap

    def test_rate_limited(self):
        self.assertEqual(self.post(document(game_id="rate-h2-00001"), TOKEN)[0], 200)
        status, _ = self.post(document(game_id="rate-h2-00002"), TOKEN)
        self.assertEqual(status, 429)

    def test_bot_game_kept_and_marked(self):
        body = document(game_id="bots-h2-000001")
        body["players"].append({"name": "Bot 1", "team": -1, "bot": True, "kills": 4, "deaths": 9})
        status, answer = self.post(body, TOKEN)
        self.assertEqual(status, 200, answer)
        kept = self.node.results.get(answer["result"])
        self.assertTrue(kept["bots"])
        self.assertEqual(kept["players"], 3)


class Off(unittest.TestCase):
    def test_off_by_default(self):
        settings = config.load("", environ={})
        self.assertFalse(settings["title_results"]["enabled"])
        settings["node"].update(domain="node.test", database=":memory:")
        node = delta_node.Node(settings, log=lambda text: None)
        self.addCleanup(node.close)
        self.assertIsNone(node.results)
        httpd = delta_node.make_server(node, "127.0.0.1", 0)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        self.addCleanup(httpd.server_close)
        self.addCleanup(httpd.shutdown)
        status, _ = Interface.post(self, document(), TOKEN, port=httpd.server_address[1])
        self.assertEqual(status, 404)

    def test_a_bad_servers_file(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "servers.txt"
            path.write_text("s123 short\n")
            settings = config.load("", environ={})
            settings["node"].update(domain="node.test", database=":memory:")
            settings["title_results"].update(enabled=True, servers_file=str(path))
            with self.assertRaises(config.ConfigError):
                delta_node.Node(settings, log=lambda text: None)


if __name__ == "__main__":
    unittest.main()
