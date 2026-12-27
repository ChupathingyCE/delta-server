#!/usr/bin/env python3
"""Two Delta nodes that federate, for testing (the spec's federation.md,
"Between nodes"). A node here is small: profiles, friends (friends.py),
bans (a table of its own), presence, the remote players
(federation_nodes.py's RemoteAccounts), and the node-to-node routes under
/v2/federation. It never opens a real node's database and never loads a
real key: its roots are test roots this tool made, marked as such, and it
refuses anything else.

    python3 tools/two_nodes.py local
        two nodes on loopback (example.org and example.net, mapped to
        127.0.0.1 ports: no DNS), the proof run between them, then gone

    python3 tools/two_nodes.py roots --domain D --out ROOTS.json
        a test network's own root keys (each network has its own)
    python3 tools/two_nodes.py networks --roots ROOTS.json --roots ROOTS.json --out NETWORKS.json
        the test list of networks: each domain and its public root keys
    python3 tools/two_nodes.py node-cert --roots ROOTS.json --data DIR
    python3 tools/two_nodes.py add-player --data DIR --handle H [--staff]
    python3 tools/two_nodes.py serve --data DIR --networks NETWORKS.json --listen 127.0.0.1:PORT
                                   [--map DOMAIN=URL ...]
    python3 tools/two_nodes.py prove --node DOMAIN=URL,TOKENS.json --node DOMAIN=URL,TOKENS.json

The proof (prove, and local): a friend request from one node's player to
the other's, accepted; presence that a friend sees and a stranger doesn't;
a ban on one node that the other node doesn't carry; a forged, replayed or
misaddressed node request refused.

The player routes (/test/...) stand in for a signed-in copy: a token per
player, made by add-player. They're the harness's, never a real node's.

SPDX-FileCopyrightText: 2026 The Chupathingy contributors
SPDX-FileCopyrightText: 2026 Milenko x Horrible Dev
SPDX-License-Identifier: MIT
"""

import argparse
import hashlib
import json
import secrets
import sqlite3
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "node"))

import ed25519  # noqa: E402
import federation_nodes as federation  # noqa: E402
import friends  # noqa: E402

BODY_MOST = 16 * 1024
NODE_DAYS = 30
WELL_KNOWN = "/.well-known/open-network/node.json"
# (a data folder that holds any of these is a real node's, never a test node's)
NODE_FILES = ("node.db", "address.key", "identity-issuer.key", "match_ticket.key")


class Refused(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status, self.message = status, message


# ---------- keys and files


def test_roots(domain: str) -> dict:
    """a test network's two fresh root keys (a primary and a recovery),
    marked as a test network's"""
    if not federation.domain_ok(domain):
        raise SystemExit("not a domain")
    seeds = [secrets.token_bytes(32) for _ in range(2)]
    return {"test_network": True, "domain": domain, "made": int(time.time()),
            "keys": [{"seed": seed.hex(), "public": ed25519.public_key(seed).hex()} for seed in seeds]}


def network_list(roots_files) -> dict:
    """the test list of networks from test roots: no seeds in it"""
    networks = {}
    for roots in roots_files:
        if roots.get("test_network") is not True:
            raise SystemExit("not a test network's roots: refused")
        networks[roots["domain"]] = [key["public"] for key in roots["keys"]]
    return {"test_network": True, "networks": networks}


def read_networks(path) -> dict:
    """{domain: [root keys]} of a test list of networks; refused unless it
    says it is a test network's"""
    data = json.loads(Path(path).read_text())
    if data.get("test_network") is not True:
        raise SystemExit("not a test network's list: refused")
    return {domain: [bytes.fromhex(key) for key in keys] for domain, keys in data["networks"].items()}


def check_data(folder: Path):
    for name in NODE_FILES:
        if (folder / name).exists():
            raise SystemExit(f"{folder} looks like a real node's data folder ({name}): refused")


def make_node(roots: dict, folder: Path, now: int = None) -> bytes:
    """a node's keys and its certificate from its network's test root, in
    folder"""
    if roots.get("test_network") is not True:
        raise SystemExit("not a test network's roots: refused")
    domain = roots["domain"]
    if not federation.domain_ok(domain):
        raise SystemExit("not a domain")
    folder.mkdir(parents=True, exist_ok=True)
    check_data(folder)
    now = int(time.time() if now is None else now)
    node_seed, issuer_seed = secrets.token_bytes(32), secrets.token_bytes(32)
    home = domain == federation.HOME_DOMAIN or domain.endswith("." + federation.HOME_DOMAIN)
    body = federation.node_body(domain, federation.FLAG_ISSUER, now - 60, now + NODE_DAYS * 86400,
                                ed25519.public_key(node_seed), ed25519.public_key(issuer_seed),
                                glyph=federation.HOME_GLYPH if home else 2,
                                color=b"\x4c\xc2\xff" if home else b"\xff\x8a\x2b")
    cert = federation.sign_node(bytes.fromhex(roots["keys"][0]["seed"]), body)
    for name, data in (("node.key", node_seed.hex()), ("issuer.key", issuer_seed.hex())):
        path = folder / name
        path.write_text(data + "\n")
        path.chmod(0o600)
    (folder / "node.cert").write_text(cert.hex() + "\n")
    (folder / "node.json").write_text(json.dumps({"domain": domain, "test_network": True}) + "\n")
    (folder / "network.json").write_text(json.dumps(network_list([roots])) + "\n")
    return cert


# ---------- the node


class Node:
    """one test node: folder holds node.key, node.cert, node.json and the
    databases; resolve(domain) is another node's base URL"""

    def __init__(self, folder, networks, resolve, clock=time.time):
        self.folder = Path(folder)
        check_data(self.folder)
        self.domain = json.loads((self.folder / "node.json").read_text())["domain"]
        self.seed = bytes.fromhex((self.folder / "node.key").read_text().strip())
        self.cert = bytes.fromhex((self.folder / "node.cert").read_text().strip())
        self.resolve = resolve
        self.clock = clock
        self.directory = federation.Directory(networks, clock=clock)
        if self.directory.add(self.cert) != self.domain:
            raise SystemExit("the node certificate is another domain's")
        self.nonces = federation.Nonces(clock=clock)
        self.lock = threading.RLock()
        self.db = sqlite3.connect(str(self.folder / "test-node.db"), check_same_thread=False)
        with self.lock:
            # (a remote player's row has its qualified name as its handle:
            # a local handle never has a colon, so the two never meet)
            self.db.execute("""CREATE TABLE IF NOT EXISTS profiles (player_id TEXT PRIMARY KEY,
                handle TEXT NOT NULL UNIQUE, display TEXT NOT NULL DEFAULT '', locked INTEGER NOT NULL DEFAULT 0)""")
            self.db.execute("""CREATE TABLE IF NOT EXISTS tokens (token_hash TEXT PRIMARY KEY, player_id TEXT NOT NULL,
                staff INTEGER NOT NULL DEFAULT 0)""")
            self.db.execute("""CREATE TABLE IF NOT EXISTS bans (player_id TEXT NOT NULL, kind TEXT NOT NULL,
                by_id TEXT NOT NULL, made INTEGER NOT NULL)""")
            self.db.commit()
        self.friends = friends.Friends(self.db, self.lock, clock=clock)
        self.remote = federation.RemoteAccounts(self.db, self.lock, clock=clock)
        self.presence = {}  # player ID -> {"title", "activity"}
        self.looked_up = {}  # domain -> when its certificate was last fetched

    # ---------- players

    def add_player(self, handle: str, staff: bool = False) -> tuple:
        """a local player and a token for them: (player ID, token)"""
        if not federation.identity.HANDLE.match(handle):
            raise SystemExit("not a handle")
        player_id, token = secrets.token_hex(16), secrets.token_hex(24)
        with self.lock:
            self.db.execute("INSERT INTO profiles (player_id, handle, display) VALUES (?, ?, ?)",
                            (player_id, handle, handle))
            self.db.execute("INSERT INTO tokens VALUES (?, ?, ?)",
                            (hashlib.sha256(token.encode()).hexdigest(), player_id, int(staff)))
            self.db.commit()
        return player_id, token

    def caller(self, headers) -> tuple:
        word, _, token = (headers.get("Authorization") or "").partition(" ")
        if word != "Test" or not token:
            raise Refused(401, "Sign in first.")
        with self.lock:
            row = self.db.execute("SELECT t.player_id, p.handle, t.staff FROM tokens t JOIN profiles p USING (player_id) "
                                  "WHERE t.token_hash = ?", (hashlib.sha256(token.encode()).hexdigest(),)).fetchone()
        if not row:
            raise Refused(401, "Sign in first.")
        return row[0], row[1], bool(row[2])

    def is_profile(self, player_id: str) -> bool:
        with self.lock:
            return self.db.execute("SELECT 1 FROM profiles WHERE player_id = ?", (player_id,)).fetchone() is not None

    def local_id(self, handle: str):
        """a local player's ID by handle (never a remote player's row)"""
        if not federation.identity.HANDLE.match(handle or ""):
            return None
        with self.lock:
            row = self.db.execute("SELECT player_id FROM profiles WHERE handle = ?", (handle,)).fetchone()
        return row[0] if row else None

    def remote_player(self, domain: str, remote_id: str, handle: str) -> str:
        """a remote player's local ID, with its profile row"""
        local_id = self.remote.local_for(domain, remote_id, handle, taken=self.is_profile)
        name = federation.show_name(handle, domain, self.domain)
        with self.lock:
            self.db.execute("DELETE FROM profiles WHERE handle = ? AND player_id != ?", (name, local_id))
            self.db.execute("INSERT INTO profiles (player_id, handle, display) VALUES (?, ?, ?) "
                            "ON CONFLICT (player_id) DO UPDATE SET handle = excluded.handle, display = excluded.display",
                            (local_id, name, name))
            self.db.commit()
        return local_id

    def shown(self, player_id: str) -> str:
        origin = self.remote.origin(player_id)
        if origin:
            return federation.show_name(origin["handle"], origin["domain"], self.domain)
        with self.lock:
            row = self.db.execute("SELECT handle FROM profiles WHERE player_id = ?", (player_id,)).fetchone()
        return row[0] if row else ""

    def open_bans(self, player_id: str) -> list:
        with self.lock:
            return [{"kind": row[0]} for row in self.db.execute("SELECT kind FROM bans WHERE player_id = ?",
                                                                 (player_id,))]

    def ban(self, player_id: str, kind: str, by: str):
        if kind not in ("play", "matchmaking", "voice", "chat"):
            raise Refused(400, "Not a kind of ban.")
        with self.lock:
            self.db.execute("INSERT INTO bans VALUES (?, ?, ?, ?)", (player_id, kind, by, int(self.clock())))
            self.db.commit()

    # ---------- node to node

    def base_of(self, domain: str) -> str:
        base = self.resolve(domain)
        if not base:
            raise Refused(404, "No node answers for that domain.")
        return base.rstrip("/")

    def discover(self, domain: str):
        """another node's certificate, fetched from its well-known address
        and checked, unless known"""
        if self.directory.node(domain):
            return
        if domain in self.directory.blocked:
            raise Refused(403, "This node doesn't federate with that one.")
        try:
            with urllib.request.urlopen(self.base_of(domain) + WELL_KNOWN, timeout=10) as answer:
                data = json.loads(answer.read(BODY_MOST))
            self.directory.add(bytes.fromhex(data["cert"]), domain=domain)
        except (OSError, ValueError, KeyError, TypeError) as error:
            raise Refused(502, f"That node can't be checked ({error}).")

    def send(self, domain: str, path: str, data: dict) -> dict:
        """a signed request to another node: its answer"""
        self.discover(domain)
        body = json.dumps(data).encode()
        headers = federation.sign_request(self.seed, self.domain, "POST", domain, path, body, now=int(self.clock()))
        headers["Content-Type"] = "application/json"
        request = urllib.request.Request(self.base_of(domain) + path, data=body, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(request, timeout=10) as answer:
                return json.loads(answer.read(BODY_MOST))
        except urllib.error.HTTPError as error:
            try:
                message = json.loads(error.read(BODY_MOST)).get("error", "")
            except ValueError:
                message = ""
            raise Refused(error.code, message or "That node said no.")
        except (OSError, ValueError) as error:
            raise Refused(502, f"That node can't be reached ({error}).")

    def federation_route(self, path: str, headers, body: bytes) -> dict:
        # (a node met for the first time: its certificate fetched from its
        # own domain, at most once a minute, before its signature is checked)
        sender = (headers.get("Delta-Node") or "").strip().lower()
        if federation.domain_ok(sender) and not self.directory.node(sender):
            now = self.clock()
            if now - self.looked_up.get(sender, -60) >= 60:
                self.looked_up[sender] = now
                try:
                    self.discover(sender)
                except Refused:
                    pass
        try:
            origin = federation.verify_request(headers, "POST", self.domain, path, body, self.directory, self.nonces,
                                               now=int(self.clock()))
        except federation.Unsigned as error:
            raise Refused(401, str(error))
        try:
            data = json.loads(body)
            sender = data.get("from") or {}
            remote_id, handle = str(sender.get("id", "")), str(sender.get("handle", ""))
        except (ValueError, AttributeError):
            raise Refused(400, "The body is a JSON object.")
        if path == "/v2/federation/inbox":
            kind = data.get("type")
            target = self.local_id(str(data.get("to", "")))
            if kind == "friend_request":
                try:
                    sender_id = self.remote_player(origin, remote_id, handle)
                except ValueError:
                    raise Refused(400, "Not a player.")
                if not target or target == sender_id:
                    raise Refused(404, "No profile has that handle.")
                # (a player banned here asks as anyone who isn't taking
                # requests would see: a ban never shows across nodes)
                if self.open_bans(sender_id):
                    raise Refused(403, "They aren't taking friend requests.")
                try:
                    result = self.friends.request(sender_id, self.shown(target))
                except friends.Refused as refusal:
                    raise Refused(refusal.status, refusal.message)
                return {"result": result, "to": {"id": target, "handle": self.shown(target)}}
            if kind == "friend_accept":
                sender_id = self.remote.find_remote(origin, remote_id)
                if not sender_id or not target:
                    raise Refused(404, "That request is gone.")
                with self.lock:
                    asked = self.db.execute("SELECT 1 FROM friend_requests WHERE from_id = ? AND to_id = ?",
                                            (target, sender_id)).fetchone()
                if not asked:
                    raise Refused(404, "That request is gone.")
                try:
                    return {"result": self.friends.request(sender_id, self.shown(target))}
                except friends.Refused as refusal:
                    raise Refused(refusal.status, refusal.message)
            raise Refused(400, "Not a kind of message this node takes.")
        if path == "/v2/federation/presence":
            # (one answer for a stranger, someone offline, someone who
            # appears offline and a handle that isn't anyone's)
            viewer = self.remote.find_remote(origin, remote_id)
            target = self.local_id(str(data.get("of", "")))
            return {"presence": self.presence_for(viewer, target) if viewer and target else None}
        raise Refused(404, "Not found.")

    def presence_for(self, viewer: str, target: str):
        if viewer != target and not self.friends.are_friends(viewer, target):
            return None
        if not self.friends.online(target):
            return None
        return dict(self.presence.get(target) or {"title": "", "activity": "online"})

    # ---------- the player routes

    def player_route(self, method: str, path: str, query: dict, headers, body: bytes) -> dict:
        me, my_handle, staff = self.caller(headers)
        try:
            data = json.loads(body) if body else {}
        except ValueError:
            raise Refused(400, "The body is JSON.")
        if not isinstance(data, dict):
            raise Refused(400, "The body is a JSON object.")
        name = data.get("name") or query.get("name", "")
        parsed = federation.parse_name(name, self.domain) if name else None
        if name and not parsed:
            raise Refused(400, "That isn't a name.")
        try:
            if method == "POST" and path == "/test/friends":
                handle, domain = parsed
                if domain == self.domain:
                    return {"result": self.friends.request(me, handle)}
                answer = self.send(domain, "/v2/federation/inbox",
                                   {"type": "friend_request", "from": {"id": me, "handle": my_handle}, "to": handle})
                to = answer.get("to") or {}
                other = self.remote_player(domain, str(to.get("id", "")), str(to.get("handle", "")))
                return {"result": self.friends.request(me, self.shown(other))}
            if method == "POST" and path == "/test/friends/answer":
                handle, domain = parsed
                shown = federation.show_name(handle, domain, self.domain)
                accept = bool(data.get("accept"))
                self.friends.answer(me, shown, accept)
                if accept and domain != self.domain:
                    self.send(domain, "/v2/federation/inbox",
                              {"type": "friend_accept", "from": {"id": me, "handle": my_handle}, "to": handle})
                return {"result": "friends" if accept else "declined"}
            if method == "GET" and path == "/test/friends":
                requests = self.friends.requests_of(me)
                return {"friends": sorted(self.shown(other) for other in self.friends.friend_ids(me)),
                        "incoming": [line["handle"] for line in requests["incoming"]],
                        "outgoing": [line["handle"] for line in requests["outgoing"]]}
            if method == "PUT" and path == "/test/presence":
                self.presence[me] = {"title": str(data.get("title", ""))[:16],
                                     "activity": str(data.get("activity", "online"))[:64]}
                self.friends.mark_online(me)
                return {"result": "set"}
            if method == "GET" and path == "/test/presence":
                handle, domain = parsed
                if domain == self.domain:
                    return {"presence": self.presence_for(me, self.local_id(handle))}
                answer = self.send(domain, "/v2/federation/presence",
                                   {"from": {"id": me, "handle": my_handle}, "of": handle})
                return {"presence": answer.get("presence")}
            if method == "POST" and path == "/test/bans":
                if not staff:
                    raise Refused(404, "Not found.")
                target = self.player_id_of(parsed)
                if not target:
                    raise Refused(404, "No player by that name here.")
                self.ban(target, str(data.get("kind", "play")), me)
                return {"result": "banned"}
            if method == "GET" and path == "/test/standing":
                target = self.player_id_of(parsed)
                found = self.open_bans(target) if target else []
                return {"banned": bool(found), "bans": [ban["kind"] for ban in found]}
        except friends.Refused as refusal:
            raise Refused(refusal.status, refusal.message)
        except TypeError:
            raise Refused(400, "Give a name.")
        raise Refused(404, "Not found.")

    def player_id_of(self, parsed):
        handle, domain = parsed
        if domain == self.domain:
            return self.local_id(handle)
        return self.remote.find(domain, handle)

    # ---------- HTTP

    def handler(self):
        node = self

        class Handler(BaseHTTPRequestHandler):
            server_version = "delta-testnet"

            def log_message(self, *args):
                pass

            def answer(self, status: int, data: dict):
                raw = json.dumps(data).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def run(self, method: str):
                parts = urlsplit(self.path)
                query = {k: v[0] for k, v in parse_qs(parts.query).items()}
                try:
                    length = int(self.headers.get("Content-Length") or 0)
                    if not 0 <= length <= BODY_MOST:
                        raise Refused(413, "That body is too large.")
                    body = self.rfile.read(length) if length else b""
                    if method == "GET" and parts.path == WELL_KNOWN:
                        return self.answer(200, {"domain": node.domain, "cert": node.cert.hex(), "test_network": True})
                    if parts.path.startswith("/v2/federation/") and method == "POST":
                        return self.answer(200, node.federation_route(parts.path, self.headers, body))
                    if parts.path.startswith("/test/"):
                        return self.answer(200, node.player_route(method, parts.path, query, self.headers, body))
                    raise Refused(404, "Not found.")
                except Refused as refusal:
                    return self.answer(refusal.status, {"error": refusal.message})
                except ValueError:
                    return self.answer(400, {"error": "That request doesn't parse."})

            def do_GET(self):
                self.run("GET")

            def do_POST(self):
                self.run("POST")

            def do_PUT(self):
                self.run("PUT")

        return Handler

    def serve(self, host: str, port: int) -> ThreadingHTTPServer:
        server = ThreadingHTTPServer((host, port), self.handler())
        threading.Thread(target=server.serve_forever, daemon=True).start()
        return server

    def close(self):
        self.db.close()


# ---------- the proof


def call(base: str, method: str, path: str, token: str = "", data=None, headers=None) -> tuple:
    body = json.dumps(data).encode() if data is not None else None
    request = urllib.request.Request(base.rstrip("/") + path, data=body, method=method,
                                     headers=dict(headers or {}, **({"Authorization": "Test " + token} if token else {}),
                                                  **({"Content-Type": "application/json"} if body else {})))
    try:
        with urllib.request.urlopen(request, timeout=15) as answer:
            return answer.status, json.loads(answer.read(BODY_MOST))
    except urllib.error.HTTPError as error:
        return error.code, json.loads(error.read(BODY_MOST) or b"{}")


def prove(one: dict, two: dict, say=print) -> list:
    """the proof between two nodes: one and two are {"domain", "base",
    "tokens": {"player", "stranger", "staff"}}. The failures, [] if none"""
    failures = []

    def check(what: str, ok: bool, seen=None):
        say(("ok   " if ok else "FAIL ") + what + ("" if ok else f": {seen}"))
        if not ok:
            failures.append(what)

    a, b = one["tokens"], two["tokens"]
    a_name = "alice:" + one["domain"]
    b_name = "bob:" + two["domain"]
    status, seen = call(one["base"], "POST", "/test/friends", a["player"], {"name": b_name})
    check(f"alice on {one['domain']} asks {b_name}", status == 200 and seen.get("result") == "sent", seen)
    status, seen = call(two["base"], "GET", "/test/friends", b["player"])
    check(f"bob sees the request from {a_name}", a_name in seen.get("incoming", []), seen)
    status, seen = call(two["base"], "POST", "/test/friends/answer", b["player"], {"name": a_name, "accept": True})
    check("bob accepts", status == 200, seen)
    status, seen = call(one["base"], "GET", "/test/friends", a["player"])
    check(f"alice's friends: {b_name}", seen.get("friends") == [b_name], seen)
    status, seen = call(two["base"], "GET", "/test/friends", b["player"])
    check(f"bob's friends: {a_name}", seen.get("friends") == [a_name], seen)

    call(one["base"], "PUT", "/test/presence", a["player"], {"title": "halo2", "activity": "Team Slayer"})
    status, seen = call(two["base"], "GET", "/test/presence?name=" + a_name, b["player"])
    check("bob (a friend) sees alice's presence", (seen.get("presence") or {}).get("activity") == "Team Slayer", seen)
    status, seen = call(two["base"], "GET", "/test/presence?name=" + a_name, b["stranger"])
    check("a stranger on bob's node sees nothing", status == 200 and seen.get("presence") is None, seen)
    status, seen = call(two["base"], "GET", "/test/presence?name=nobody:" + one["domain"], b["player"])
    check("a name that isn't anyone's looks the same as offline", status == 200 and seen.get("presence") is None, seen)

    status, seen = call(one["base"], "POST", "/test/bans", a["staff"], {"name": "alice", "kind": "play"})
    check(f"staff on {one['domain']} ban alice", status == 200, seen)
    status, seen = call(one["base"], "GET", "/test/standing?name=alice", a["staff"])
    check(f"alice is banned on {one['domain']}", seen.get("banned") is True, seen)
    status, seen = call(two["base"], "GET", "/test/standing?name=" + a_name, b["staff"])
    check(f"alice is not banned on {two['domain']}", status == 200 and seen.get("banned") is False, seen)
    status, seen = call(two["base"], "GET", "/test/presence?name=" + a_name, b["player"])
    check("bob still sees alice (the ban is her node's alone)", seen.get("presence") is not None, seen)

    status, seen = call(two["base"], "POST", "/test/bans", b["staff"], {"name": a_name, "kind": "play"})
    check(f"staff on {two['domain']} ban {a_name} there", status == 200, seen)
    status, seen = call(two["base"], "GET", "/test/standing?name=" + a_name, b["staff"])
    check(f"{a_name} is banned on {two['domain']}", seen.get("banned") is True, seen)
    status, seen = call(one["base"], "POST", "/test/friends", a["stranger"], {"name": b_name})
    check("a stranger from the other node can still ask bob", status == 200, seen)

    body = json.dumps({"type": "friend_request", "from": {"id": "ab" * 16, "handle": "mallory"}, "to": "bob"}).encode()
    status, seen = call_raw(two["base"], "/v2/federation/inbox", body, {"Delta-Node": one["domain"], "Delta-Date":
                            str(int(time.time())), "Delta-Nonce": "00" * 16, "Delta-Signature": "00" * 64})
    check("a forged node request is refused", status == 401, seen)
    return failures


def call_raw(base: str, path: str, body: bytes, headers: dict) -> tuple:
    request = urllib.request.Request(base.rstrip("/") + path, data=body, method="POST",
                                     headers=dict(headers, **{"Content-Type": "application/json"}))
    try:
        with urllib.request.urlopen(request, timeout=15) as answer:
            return answer.status, json.loads(answer.read(BODY_MOST))
    except urllib.error.HTTPError as error:
        return error.code, json.loads(error.read(BODY_MOST) or b"{}")


def players(node: Node) -> dict:
    tokens = {}
    for key, handle, staff in (("player", None, False), ("stranger", "stranger", False), ("staff", "staff", True)):
        handle = handle or ("alice" if "one" in node.folder.name else "bob")
        tokens[key] = node.add_player(handle, staff=staff)[1]
    return tokens


def local(domains=("example.org", "example.net"), say=print) -> list:
    """two nodes on loopback, the proof, and nothing left behind"""
    with tempfile.TemporaryDirectory(prefix="delta-testnet-") as scratch:
        roots = [test_roots(domain) for domain in domains]
        networks = {domain: [bytes.fromhex(key) for key in keys]
                    for domain, keys in network_list(roots)["networks"].items()}
        bases = {}
        resolve = bases.get
        nodes, servers = [], []
        for number, own in enumerate(roots):
            folder = Path(scratch) / ("one" if number == 0 else "two")
            make_node(own, folder)
            node = Node(folder, networks, resolve)
            server = node.serve("127.0.0.1", 0)
            bases[node.domain] = f"http://127.0.0.1:{server.server_address[1]}"
            nodes.append(node)
            servers.append(server)
        try:
            sides = [{"domain": node.domain, "base": bases[node.domain], "tokens": players(node)} for node in nodes]
            return prove(sides[0], sides[1], say=say)
        finally:
            for server in servers:
                server.shutdown()
                server.server_close()
            for node in nodes:
                node.close()


def main() -> int:
    parser = argparse.ArgumentParser(description="Two Delta test nodes that federate")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("local", help="two nodes on loopback and the proof between them")
    made = commands.add_parser("roots", help="a test network's own root keys")
    made.add_argument("--domain", required=True)
    made.add_argument("--out", required=True)
    listed = commands.add_parser("networks", help="the test list of networks from test roots")
    listed.add_argument("--roots", action="append", required=True)
    listed.add_argument("--out", required=True)
    cert = commands.add_parser("node-cert", help="a node's keys and certificate from its network's test roots")
    cert.add_argument("--roots", required=True)
    cert.add_argument("--data", required=True)
    player = commands.add_parser("add-player", help="a player on a node, and their token (printed once)")
    player.add_argument("--data", required=True)
    player.add_argument("--handle", required=True)
    player.add_argument("--staff", action="store_true")
    serve = commands.add_parser("serve", help="run a node")
    serve.add_argument("--data", required=True)
    serve.add_argument("--networks", required=True)
    serve.add_argument("--listen", default="127.0.0.1:8470")
    serve.add_argument("--map", action="append", default=[], help="DOMAIN=URL, for a node without DNS")
    check = commands.add_parser("prove", help="the proof between two running nodes")
    check.add_argument("--node", action="append", required=True, help="DOMAIN=URL,TOKENS.json (twice)")
    args = parser.parse_args()

    if args.command == "local":
        return 1 if local() else 0
    if args.command == "roots":
        out = Path(args.out)
        if out.exists():
            raise SystemExit(f"{out} exists: refused")
        out.write_text(json.dumps(test_roots(args.domain)) + "\n")
        out.chmod(0o600)
        print(f"test roots for {args.domain} in {out}")
        return 0
    if args.command == "networks":
        Path(args.out).write_text(json.dumps(network_list([json.loads(Path(p).read_text()) for p in args.roots])) + "\n")
        print(f"the test list of networks in {args.out}")
        return 0
    if args.command == "node-cert":
        roots = json.loads(Path(args.roots).read_text())
        make_node(roots, Path(args.data))
        print(f"node {roots.get('domain')} in {args.data}")
        return 0
    folder = Path(args.data) if hasattr(args, "data") else None
    if args.command == "add-player":
        node = Node(folder, read_networks(folder / "network.json"), lambda domain: None)
        print(node.add_player(args.handle, staff=args.staff)[1])
        node.close()
        return 0
    if args.command == "serve":
        mapped = dict(item.split("=", 1) for item in args.map)
        resolve = lambda domain: mapped.get(domain) or ("https://" + domain if federation.domain_ok(domain) else None)
        node = Node(folder, read_networks(args.networks), resolve)
        host, _, port = args.listen.rpartition(":")
        server = ThreadingHTTPServer((host, int(port)), node.handler())
        print(f"node {node.domain} listening on {args.listen}")
        server.serve_forever()
        return 0
    if args.command == "prove":
        sides = []
        for item in args.node:
            domain, _, rest = item.partition("=")
            base, _, tokens = rest.partition(",")
            sides.append({"domain": domain, "base": base, "tokens": json.loads(Path(tokens).read_text())})
        return 1 if prove(sides[0], sides[1]) else 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
