# SPDX-FileCopyrightText: 2026 Milenko x Horrible Dev
# SPDX-License-Identifier: MIT
"""The node running on 127.0.0.1 with an in-memory database: the list, the
console list, device identity, presence, friends, invites, parties and
clans, through HTTP as a game would use them:
python3 -m unittest tests.test_node"""

import http.client
import json
import os
import secrets
import socket
import tempfile
import time
import threading
import unittest
from pathlib import Path
from urllib.parse import urlencode

import accounts
import config
import delta_node
import ed25519
import identity
from test_identity import ISSUER, ROOT, fresh_issuer

GAME_AGENT = "ChupathingyCE/0.9.2 (linux; x86_64)"
AUDIENCE = "node.test"


class Copy:
    """a copy of the game: its player key and a device key"""

    def __init__(self):
        self.player_key = secrets.token_hex(32)
        self.copy = accounts.player_id_of(self.player_key)
        self.seed = secrets.token_bytes(32)
        self.public = ed25519.public_key(self.seed)
        self.id = identity.device_id(self.public)


def invite() -> str:
    return secrets.token_hex(32)


class Node(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.folder = tempfile.TemporaryDirectory()
        folder = Path(cls.folder.name)
        cert = folder / "issuer.cert"
        cert.write_text("# test\n" + fresh_issuer().hex() + "\n")
        key = folder / "issuer.key"
        key.write_text(ISSUER.hex())
        os.chmod(key, 0o600)
        (folder / "anchors.txt").write_text("anchor\tping.node.test\t443\tEU\nnot a line\n")
        settings = config.load("", environ={})
        settings["node"].update(domain=AUDIENCE, data=str(folder / "data"), database=":memory:")
        settings["identity"].update(issuer_cert_file=str(cert), issuer_key_file=str(key),
                                    roots=[ed25519.public_key(ROOT).hex()])
        settings["list"].update(console_hosts=["consoles.node.test"], anchors_file=str(folder / "anchors.txt"))
        cls.node = delta_node.Node(settings, log=lambda text: None)
        cls.httpd = delta_node.make_server(cls.node, "127.0.0.1", 0)
        cls.port = cls.httpd.server_address[1]
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()
        cls.copies = {}
        for handle in ("church", "tucker", "caboose", "donut", "sarge"):
            cls.copies[handle] = Copy()
            assert cls.node.accounts.create(cls.copies[handle].copy, handle) == ""

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()
        cls.node.close()
        cls.folder.cleanup()

    def setUp(self):
        self.node.games.requests.clear()
        self.node.accounts.counts.clear()
        self.node.identity.counts.clear()

    def call(self, method, path, body=None, agent=GAME_AGENT, form=None, token=None, host=None):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        data = None
        headers = {"User-Agent": agent, "Host": host or f"127.0.0.1:{self.port}"}
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        if form is not None:
            data = urlencode(form).encode()
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        if token:
            headers["Authorization"] = f"Delta {token}"
        connection.request(method, path, body=data, headers=headers)
        answer = connection.getresponse()
        raw = answer.read().decode()
        connection.close()
        return answer.status, (json.loads(raw) if raw.startswith("{") else raw)

    def announce(self, invite_hex, **fields):
        form = dict(invite=invite_hex, name="Blood Gulch CTF", map="levels\\test\\bloodgulch\\bloodgulch", engine=1,
                    players=3, maximum_players=16, open=1, version=44, score_limit=3, teams=1, roster="0:church|1:tucker")
        form.update(fields)
        return self.call("POST", "/v1/announce", form=form)

    def social(self, handle, path="/v1/social/state", **body):
        return self.call("POST", path, dict(body, key=self.copies[handle].player_key))

    def test_health_and_node(self):
        self.assertEqual(self.call("GET", "/v1/health"), (200, "ok\n"))
        status, answer = self.call("GET", "/v1/node")
        self.assertEqual(status, 200)
        self.assertEqual(answer["domain"], AUDIENCE)
        self.assertFalse(answer["federation"])
        self.assertTrue(answer["services"]["identity"])

    def test_list(self):
        game = invite()
        self.assertEqual(self.announce(game), (200, "ok 75\n"))
        status, answer = self.call("GET", "/v1/games")
        self.assertEqual(status, 200)
        listed = [g for g in answer["games"] if g["invite"] == game]
        self.assertEqual(len(listed), 1)
        self.assertNotIn("address", listed[0])
        self.assertNotIn("127.0.0.1", json.dumps(answer))
        status, text = self.call("GET", "/v1/games.txt")
        self.assertIn(game + "\tBlood Gulch CTF\t", text)
        status, text = self.call("GET", "/v1/console/games")
        self.assertTrue(text.startswith("warthog-list 1 "), text)
        self.assertIn(game, text)
        self.assertTrue(text.endswith("end\n"))
        # (the console host serves the console list only)
        self.assertEqual(self.call("GET", "/", host="consoles.node.test")[0], 200)
        self.assertEqual(self.call("GET", "/v1/games", host="consoles.node.test")[0], 404)
        self.assertEqual(self.call("POST", "/v1/withdraw", form={"invite": game}), (200, "ok\n"))
        status, answer = self.call("GET", "/v1/games")
        self.assertFalse([g for g in answer["games"] if g["invite"] == game])

    def test_list_refusals(self):
        self.assertEqual(self.announce("zz")[0], 400)
        self.assertEqual(self.announce(invite(), map="")[0], 400)
        self.assertEqual(self.announce(invite(), players="x")[0], 400)

    def test_anchors(self):
        self.assertEqual(self.call("GET", "/v1/anchors.txt"), (200, "anchor\tping.node.test\t443\tEU\n"))

    def test_legacy_table_off(self):
        self.assertEqual(self.call("GET", "/v1/delta/legacy")[0], 404)

    def test_friends_invite_and_join(self):
        status, answer = self.call("POST", "/v1/game/friends",
                                   {"key": self.copies["church"].player_key, "action": "request", "handle": "tucker"})
        self.assertEqual(status, 200, answer)
        self.assertEqual(answer["result"], "sent")
        status, answer = self.call("POST", "/v1/game/friends",
                                   {"key": self.copies["tucker"].player_key, "action": "accept", "handle": "church"})
        self.assertEqual(status, 200, answer)
        self.assertEqual([f["handle"] for f in answer["friends"]], ["church"])
        # (church hosts and says so: tucker sees it, joins, and is invited)
        game = invite()
        self.assertEqual(self.announce(game)[0], 200)
        self.assertEqual(self.call("POST", "/v1/presence", {"key": self.copies["church"].player_key, "invite": game}),
                         (200, "ok\n"))
        status, answer = self.social("tucker")
        church = answer["friends"][0]
        self.assertTrue(church["online"] and church["playing"] and church["joinable"])
        self.assertEqual(church["game"]["name"], "Blood Gulch CTF")
        self.assertNotIn("invite", church["game"])
        status, answer = self.social("tucker", "/v1/social/join", friend="church")
        self.assertEqual((status, answer["join"]), (200, "halo://join/" + game))
        status, answer = self.social("church", "/v1/social/invite", to="tucker")
        self.assertEqual(status, 200, answer)
        status, answer = self.social("tucker")
        self.assertEqual(answer["invites"][0]["from"], "church")
        # (the same state again: the cursor says nothing changed)
        status, again = self.social("tucker", since=answer["cursor"])
        self.assertTrue(again["same"])
        # (no friend: no join, and a stranger learns nothing: not
        # "friends only", which would say church is playing)
        status, answer = self.social("caboose", "/v1/social/join", friend="church")
        self.assertEqual((status, answer["reason"]), (409, "not_available"))
        # (an unknown handle stays unknown)
        self.assertEqual(self.social("caboose", "/v1/social/join", friend="nobody")[0], 404)

    def test_page_presence(self):
        # (who sees the game on a profile's page: kept and handed back)
        key = self.copies["tucker"].player_key
        self.assertEqual(self.social("tucker")[1]["you"]["page_presence"], "friends")
        self.assertEqual(self.call("POST", "/v1/game/friends", {"key": key, "action": "privacy",
                                                                 "page_presence": "everyone"})[0], 200)
        self.assertEqual(self.social("tucker")[1]["you"]["page_presence"], "everyone")
        self.assertEqual(self.call("POST", "/v1/game/friends", {"key": key, "action": "privacy",
                                                                 "page_presence": "nobody"})[0], 400)
        self.call("POST", "/v1/game/friends", {"key": key, "action": "privacy", "page_presence": "friends"})

    def test_strangers_learn_nothing(self):
        # (to someone who isn't their friend and has no invite from them,
        # playing and offline read the same)
        game = invite()
        self.assertEqual(self.announce(game)[0], 200)
        self.assertEqual(self.call("POST", "/v1/presence", {"key": self.copies["church"].player_key, "invite": game}),
                         (200, "ok\n"))
        playing = self.social("donut", "/v1/social/join", friend="church")
        self.assertEqual((playing[0], playing[1]["reason"]), (409, "not_available"))
        self.node.accounts.presence.clear()
        offline = self.social("donut", "/v1/social/join", friend="church")
        self.assertEqual((offline[0], offline[1]), playing)

    def test_titles(self):
        # (one title's games in the text list: Halo 1's when none is asked;
        # the Shadowrun prototype told apart by its engine)
        halo, shadowrun, ark = invite(), invite(), invite()
        kept = dict(self.node.games.games)  # (the other tests' games: at most four an address)
        self.node.games.games.clear()
        self.assertEqual(self.announce(halo)[0], 200)
        self.assertEqual(self.announce(shadowrun, name="Shadowthingy", engine=8)[0], 200)
        self.assertEqual(self.announce(ark, name="Lockout", engine=2, title="halo2")[0], 200)
        try:
            listed = lambda query="": [line.split("\t")[0] for line in
                                       self.call("GET", "/v1/games.txt" + query)[1].splitlines()]
            self.assertIn(halo, listed())
            self.assertNotIn(shadowrun, listed())
            self.assertNotIn(ark, listed())
            self.assertEqual(listed("?title=shadowrun"), [shadowrun])
            self.assertEqual(listed("?title=halo2"), [ark])
            line = self.call("GET", "/v1/games.txt?fields=29&title=halo2")[1].splitlines()[0].split("\t")
            self.assertEqual((len(line), line[28]), (29, "halo2"))
            self.assertIn(halo, listed("?title=halo1"))
            self.assertEqual(sorted(listed("?title=halo2,shadowrun")), sorted([ark, shadowrun]))
            self.assertEqual(sorted(listed("?title=all")), sorted([halo, shadowrun, ark]))
            self.assertEqual(listed("?title=halo3odst"), [])
            self.assertNotIn(ark, [line.split("\t")[0] for line in self.call("GET", "/v1/console/games")[1].splitlines()])
        finally:
            self.node.games.games.clear()
            self.node.games.games.update(kept)
        # (presence: a title and an activity, no invite; friends see it,
        # strangers and appear offline nothing)
        church, tucker = self.copies["church"], self.copies["tucker"]
        if not self.node.friends.are_friends(church.copy, tucker.copy):
            self.node.friends.request(church.copy, "tucker")
            self.node.friends.answer(tucker.copy, "church", True)
        self.assertEqual(self.call("POST", "/v1/presence", {"key": church.player_key})[0], 400)
        self.assertEqual(self.call("POST", "/v1/presence", {"key": church.player_key, "title": "halo2",
                                                            "activity": "campaign"}), (200, "ok\n"))
        row = [f for f in self.social("tucker")[1]["friends"] if f["handle"] == "church"][0]
        self.assertEqual((row["online"], row["playing"], row["title"], row["title_name"], row["activity"]),
                         (True, False, "halo2", "Halo 2", "campaign"))
        self.node.friends.set_privacy(church.copy, appear_offline=True)
        try:
            row = [f for f in self.social("tucker")[1]["friends"] if f["handle"] == "church"][0]
            self.assertFalse(row["online"])
            self.assertNotIn("title", row)
        finally:
            self.node.friends.set_privacy(church.copy, appear_offline=False)
            self.node.accounts.presence.clear()

    def test_services(self):
        # (every service listed, in the game's order; a planned one's paths
        # answer 501 with its key and a plain line, any other path 404)
        status, answer = self.call("GET", "/v1/services")
        self.assertEqual(status, 200)
        self.assertEqual(answer["version"], 1)
        keys = [row["key"] for row in answer["services"]]
        self.assertEqual(keys, ["titles", "identity", "sessions", "content", "presence", "social", "config_files",
                                "playlists", "stats", "ratings", "bans", "inbox", "file_share", "achievements"])
        self.assertEqual([row["number"] for row in answer["services"]], list(range(1, 15)))
        # (game files are served by game_files.py: 404 no_files without a source)
        status, answer = self.call("GET", "/v1/files/halo2/en/manifest.json")
        self.assertEqual((status, answer["reason"]), (404, "no_files"))
        for path, key in (("/v1/content/sets", "content"), ("/v1/playlists", "playlists"), ("/v1/stats", "stats"),
                          ("/v1/ratings", "ratings"), ("/v1/bans", "bans"), ("/v1/inbox", "inbox"),
                          ("/v1/fileshare", "file_share"), ("/v1/achievements", "achievements")):
            for method in ("GET", "POST"):
                status, answer = self.call(method, path, {} if method == "POST" else None)
                self.assertEqual((status, answer["reason"], answer["service"]), (501, "not_yet", key), path)
                self.assertTrue(answer["error"].endswith("."), path)
        self.assertEqual(self.call("GET", "/v1/filesystem")[0], 404)
        self.assertEqual(self.call("GET", "/v1/ratingsx")[0], 404)
        # (the live services' own paths are theirs, not 501)
        self.assertEqual(self.call("GET", "/v1/presence")[0], 200)

    def test_invite_titles(self):
        # (an invite to another title's game says which; a Halo 1 one is as before)
        church, tucker = self.copies["church"], self.copies["tucker"]
        if not self.node.friends.are_friends(church.copy, tucker.copy):
            self.node.friends.request(church.copy, "tucker")
            self.node.friends.answer(tucker.copy, "church", True)
        ark, halo = invite(), invite()
        self.assertEqual(self.announce(ark, name="Lockout", engine=2, title="halo2")[0], 200)
        self.assertEqual(self.announce(halo)[0], 200)
        try:
            status, answer = self.social("church", "/v1/social/invite", to="tucker", invite=ark, title="halo2")
            self.assertEqual(status, 200, answer)
            row = [i for i in self.social("tucker")[1]["invites"] if i["from"] == "church"][0]
            self.assertEqual((row["title"], row["title_name"]), ("halo2", "Halo 2"))
            # (no title sent: the listing's own)
            status, answer = self.social("church", "/v1/social/invite", to="tucker", invite=ark)
            self.assertEqual(status, 200, answer)
            row = [i for i in self.social("tucker")[1]["invites"] if i["from"] == "church"][0]
            self.assertEqual(row["title"], "halo2")
            status, answer = self.social("church", "/v1/social/invite", to="tucker", invite=halo)
            self.assertEqual(status, 200, answer)
            row = [i for i in self.social("tucker")[1]["invites"] if i["from"] == "church"][0]
            self.assertNotIn("title", row)
            self.assertNotIn("title_name", row)
        finally:
            self.call("POST", "/v1/withdraw", form={"invite": ark})
            self.call("POST", "/v1/withdraw", form={"invite": halo})

    def test_party(self):
        status, answer = self.social("caboose", "/v1/party", action="create")
        self.assertEqual(status, 200, answer)
        code = answer["party"]["code"]
        # (a party takes its leader's friends by default)
        self.node.friends.request(self.copies["donut"].copy, "caboose")
        self.node.friends.answer(self.copies["caboose"].copy, "donut", True)
        status, answer = self.social("donut", "/v1/party", action="join", code=code)
        self.assertEqual(status, 200, answer)
        self.assertEqual(sorted(m["handle"] for m in answer["party"]["members"]), ["caboose", "donut"])
        # (a copy with no profile joins by code too, once the party takes
        # anyone, and is marked unverified)
        self.assertEqual(self.social("caboose", "/v1/party", action="rule", join="anyone")[0], 200)
        stranger = Copy()
        status, answer = self.call("POST", "/v1/party", {"key": stranger.player_key, "action": "join", "code": code,
                                                         "name": "Sister"})
        self.assertEqual(status, 200, answer)
        self.assertIn(False, [m["verified"] for m in answer["party"]["members"]])

    def test_unlinked_and_not_the_game(self):
        self.assertEqual(self.call("POST", "/v1/social/state", {"key": Copy().player_key})[0], 404)
        self.assertEqual(self.call("POST", "/v1/social/state", {"key": self.copies["church"].player_key},
                                   agent="curl/8")[0], 403)
        self.assertEqual(self.call("POST", "/v1/social/state", {"key": "zz"})[0], 400)

    def test_clan_roster(self):
        clan = self.node.clans.create(self.copies["donut"].copy, "Gold Team", "GOLD")
        self.assertTrue(clan)
        status, answer = self.call("POST", "/v1/game/clan", {"key": self.copies["donut"].player_key,
                                                             "action": "roster"})
        self.assertEqual(status, 200, answer)
        self.assertEqual(answer["clan"]["tag"], "GOLD")

    def nonce(self) -> str:
        status, answer = self.call("GET", "/v1/identity/nonce")
        self.assertEqual(status, 200, answer)
        return answer["nonce"]

    def test_device_identity(self):
        device = self.copies["sarge"]
        nonce = self.nonce()
        signature = ed25519.sign(device.seed, identity.enroll_message(
            AUDIENCE, bytes.fromhex(nonce), bytes.fromhex(device.copy), device.public)).hex()
        status, answer = self.call("POST", "/v1/identity/legacy/enroll", {
            "key": device.player_key, "device_key": device.public.hex(), "nonce": nonce, "signature": signature,
            "platform": "pc_linux", "build": "0.9.2-test", "name": "Test PC"})
        self.assertEqual(status, 200, answer)
        issuer = identity.parse_issuer(bytes.fromhex(answer["issuer"]))
        self.assertEqual(identity.check_issuer(issuer, [ed25519.public_key(ROOT)], int(time.time())), "")
        fields = identity.parse_device(bytes.fromhex(answer["certificate"]))
        self.assertEqual(identity.check_device(fields, issuer, int(time.time())), "")
        self.assertEqual((fields["account"].hex(), fields["handle"]), (device.copy, "sarge"))
        nonce = self.nonce()
        status, answer = self.call("POST", "/v1/identity/token", {
            "device_id": device.id.hex(), "nonce": nonce,
            "signature": ed25519.sign(device.seed, identity.token_message(AUDIENCE, bytes.fromhex(nonce),
                                                                          device.id)).hex()})
        self.assertEqual(status, 200, answer)
        token = answer["token"]
        # (the token in place of the key)
        status, answer = self.call("POST", "/v1/social/state", {}, token=token)
        self.assertEqual(status, 200, answer)
        self.assertEqual(answer["you"]["handle"], "sarge")
        status, answer = self.call("POST", "/v1/identity/devices", {}, token=token)
        self.assertEqual(status, 200, answer)
        self.assertEqual(answer["devices"][0]["id"], device.id.hex())
        status, answer = self.call("GET", "/v1/identity/revoked")
        self.assertEqual(status, 200, answer)
        # (a signature for another node's name is refused)
        nonce = self.nonce()
        other = ed25519.sign(device.seed, identity.token_message("other.test", bytes.fromhex(nonce), device.id)).hex()
        self.assertNotEqual(self.call("POST", "/v1/identity/token", {"device_id": device.id.hex(), "nonce": nonce,
                                                                     "signature": other})[0], 200)


class Settings(unittest.TestCase):
    def test_defaults_and_environment(self):
        settings = config.load("", environ={"DELTA_NODE__DOMAIN": "example.org",
                                            "DELTA_DOORBELL_PASSWORD": "from-the-environment"})
        self.assertEqual(settings["node"]["domain"], "example.org")
        self.assertEqual(settings["node"]["address"], "127.0.0.1")
        self.assertEqual(settings["doorbell"]["password"], "from-the-environment")

    def test_example_file_loads(self):
        if config.tomllib is None:
            self.skipTest("Python 3.11 or newer reads TOML")
        example = Path(__file__).resolve().parent.parent / "config.example.toml"
        settings = config.load(str(example), environ={})
        self.assertEqual(settings["node"]["address"], "127.0.0.1")

    def test_refused(self):
        with self.assertRaises(config.ConfigError):
            config.load("", environ={"DELTA_NODE__DOMAIN": "Not A Host!"})


class Proxy(unittest.TestCase):
    """whose address a request is, behind a reverse proxy on this machine"""

    def serve(self, **node_settings):
        settings = config.load("", environ={})
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        settings["node"].update(domain=AUDIENCE, data=folder.name, database=":memory:", **node_settings)
        config.check(settings)
        self.said = []
        node = delta_node.Node(settings, log=self.said.append)
        httpd = delta_node.make_server(node, "127.0.0.1", 0)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        self.addCleanup(node.close)
        self.addCleanup(httpd.server_close)
        self.addCleanup(httpd.shutdown)
        self.port = httpd.server_address[1]
        return node

    def announce(self, forwarded=None) -> int:
        form = dict(invite=invite(), name="Halo", map="bloodgulch", engine=1, players=1, maximum_players=16)
        headers = {"User-Agent": GAME_AGENT, "Content-Type": "application/x-www-form-urlencoded"}
        if forwarded is not None:
            headers["X-Forwarded-For"] = forwarded
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        connection.request("POST", "/v1/announce", body=urlencode(form).encode(), headers=headers)
        status = connection.getresponse().status
        connection.close()
        return status

    def test_default_on_loopback_counts_each_client(self):
        node = self.serve()
        self.assertTrue(node.behind_proxy)
        # (four games an address: each client has its own four)
        self.assertEqual([self.announce("198.51.100.1") for _ in range(5)], [200, 200, 200, 200, 403])
        self.assertEqual([self.announce("198.51.100.2") for _ in range(5)], [200, 200, 200, 200, 403])
        # (the last address is the one the proxy saw; what a client wrote before it is not used)
        self.assertEqual(self.announce("203.0.113.9, 198.51.100.1"), 403)
        self.assertEqual({game["address"] for game in node.games.games.values()}, {"198.51.100.1", "198.51.100.2"})
        # (not an address: the connection's own)
        self.assertEqual(self.announce("not an address"), 200)
        self.assertIn("127.0.0.1", {game["address"] for game in node.games.games.values()})
        self.assertEqual(self.said, [])

    def test_off_says_so_once(self):
        node = self.serve(behind_proxy=False)
        self.assertFalse(node.behind_proxy)
        self.assertEqual([self.announce("198.51.100.1") for _ in range(4)], [200] * 4)
        self.assertEqual(self.announce("198.51.100.2"), 403)
        self.assertEqual({game["address"] for game in node.games.games.values()}, {"127.0.0.1"})
        self.assertEqual(len(self.said), 1)
        self.assertIn("node.behind_proxy", self.said[0])

    def test_setting(self):
        def of(**node_settings):
            settings = config.load("", environ={})
            settings["node"].update(node_settings)
            config.check(settings)
            return config.behind_proxy(settings)
        self.assertTrue(of())
        self.assertTrue(of(address="::1"))
        self.assertTrue(of(address="localhost"))
        self.assertFalse(of(address="0.0.0.0"))
        self.assertFalse(of(address="192.0.2.7"))
        self.assertTrue(of(address="0.0.0.0", behind_proxy=True))
        self.assertFalse(of(behind_proxy=False))
        self.assertFalse(of(behind_proxy="false"))
        self.assertTrue(of(address="0.0.0.0", behind_proxy="true"))
        with self.assertRaises(config.ConfigError):
            of(behind_proxy="sometimes")


def closed(connection) -> bool:
    """whether the other side closed the connection unanswered"""
    try:
        return connection.recv(100) == b""
    except ConnectionResetError:
        return True


class Connections(unittest.TestCase):
    def test_idle_connections_close_and_slots_are_bounded(self):
        settings = config.load("", environ={})
        folder = tempfile.TemporaryDirectory()
        settings["node"].update(domain=AUDIENCE, data=folder.name, database=":memory:")
        node = delta_node.Node(settings, log=lambda text: None)
        saved = delta_node.Handler.timeout
        delta_node.Handler.timeout = 1
        httpd = delta_node.make_server(node, "127.0.0.1", 0, connections=2)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        port = httpd.server_address[1]
        try:
            # (two connections that send nothing hold both slots)
            idle = [socket.create_connection(("127.0.0.1", port)) for _ in range(2)]
            time.sleep(0.2)
            third = socket.create_connection(("127.0.0.1", port))
            third.settimeout(5)
            third.sendall(b"GET /v1/health HTTP/1.0\r\n\r\n")
            self.assertTrue(closed(third))
            third.close()
            # (the idle ones close after the timeout, and a request is answered again)
            for connection in idle:
                connection.settimeout(5)
                self.assertTrue(closed(connection))
                connection.close()
            time.sleep(0.2)
            later = socket.create_connection(("127.0.0.1", port))
            later.settimeout(5)
            later.sendall(b"GET /v1/health HTTP/1.0\r\n\r\n")
            self.assertTrue(later.recv(100).startswith(b"HTTP/1.0 200"))
            later.close()
        finally:
            delta_node.Handler.timeout = saved
            httpd.shutdown()
            httpd.server_close()
            node.close()
            folder.cleanup()


class Limits(unittest.TestCase):
    """a request's deadline, and how many connections one address may hold"""

    def serve(self, deadline=None, **server):
        settings = config.load("", environ={})
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        settings["node"].update(domain=AUDIENCE, data=folder.name, database=":memory:", behind_proxy=True)
        node = delta_node.Node(settings, log=lambda text: None)
        httpd = delta_node.make_server(node, "127.0.0.1", 0, **server)
        if deadline is not None:
            httpd.RequestHandlerClass.deadline = deadline
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        self.addCleanup(node.close)
        self.addCleanup(httpd.server_close)
        self.addCleanup(httpd.shutdown)
        self.port = httpd.server_address[1]
        return httpd

    def connect(self):
        connection = socket.create_connection(("127.0.0.1", self.port))
        connection.settimeout(5)
        self.addCleanup(connection.close)
        return connection

    def health(self, forwarded=None) -> bytes:
        connection = self.connect()
        header = f"X-Forwarded-For: {forwarded}\r\n" if forwarded else ""
        connection.sendall(f"GET /v1/health HTTP/1.0\r\n{header}\r\n".encode())
        answer = connection.recv(100)
        connection.close()
        return answer

    def test_a_slow_request_is_closed_at_its_deadline(self):
        self.serve(deadline=1.5)
        # (a byte every 0.3 s never idles for the 20 s timeout)
        connection = self.connect()
        connection.sendall(b"GET /v1/health HTTP/1.0\r\n")
        started = time.monotonic()
        gone = False
        while time.monotonic() - started < 6:
            try:
                connection.sendall(b"X")
            except OSError:
                gone = True
                break
            time.sleep(0.3)
        self.assertTrue(gone)
        self.assertLess(time.monotonic() - started, 4)
        # (and a body that never comes, the same)
        connection = self.connect()
        connection.sendall(b"POST /v1/presence HTTP/1.0\r\nContent-Length: 20\r\n\r\n{")
        started = time.monotonic()
        connection.recv(100)
        self.assertLess(time.monotonic() - started, 4)
        self.assertTrue(self.health().startswith(b"HTTP/1.0 200"))

    def test_one_address_holds_only_its_share(self):
        httpd = self.serve(per_address=2)
        httpd.counts_loopback = True
        held = [self.connect() for _ in range(2)]
        time.sleep(0.2)
        third = self.connect()
        third.sendall(b"GET /v1/health HTTP/1.0\r\n\r\n")
        self.assertTrue(closed(third))
        for connection in held:
            connection.close()
        time.sleep(0.3)
        self.assertTrue(self.health().startswith(b"HTTP/1.0 200"))
        self.assertEqual(httpd.open, {})

    def test_a_proxy_s_clients_are_counted_each(self):
        httpd = self.serve(per_address=2)
        # (two requests of one client, their bodies not sent yet)
        held = []
        for _ in range(2):
            connection = self.connect()
            connection.sendall(b"POST /v1/presence HTTP/1.0\r\nX-Forwarded-For: 198.51.100.1\r\n"
                               b"Content-Length: 20\r\n\r\n")
            held.append(connection)
        time.sleep(0.3)
        self.assertTrue(self.health("198.51.100.1").startswith(b"HTTP/1.0 429"))
        self.assertTrue(self.health("198.51.100.2").startswith(b"HTTP/1.0 200"))
        self.assertTrue(self.health().startswith(b"HTTP/1.0 200"))
        for connection in held:
            connection.close()
        time.sleep(0.3)
        self.assertTrue(self.health("198.51.100.1").startswith(b"HTTP/1.0 200"))
        time.sleep(0.3)
        self.assertEqual(httpd.open, {})



if __name__ == "__main__":
    unittest.main()
