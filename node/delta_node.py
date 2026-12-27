#!/usr/bin/env python3
"""delta-server: a Delta network node (the game list, device identity and
the social services), standard-library Python.

    python3 node/delta_node.py serve [--config config.toml]
    python3 node/delta_node.py profile-add HANDLE (--player-key HEX | --player-id HEX) [--config ...]
    python3 node/delta_node.py link COPY_ID HANDLE [--config ...]

Serves on node.address:node.port (127.0.0.1:8390 by default); put a reverse
proxy with TLS in front of it for anything but local tests. Nothing is
shown or written with a whole IP address.

The interface is the Chupathingy site's (its list server's), where a node
has the same part:

    GET  /v1/health                 "ok"
    GET  /v1/node                   {"domain", "software", "version", "federation": false, "services"}
    POST /v1/announce, /v1/withdraw the game list (form fields, as the game sends them)
    GET  /v1/games, /v1/games.txt   the list (JSON, text)
    GET  /v1/console/games          the console list (plain text, warthog-list 1)
    GET  /v1/anchors.txt            the ping anchors (list.anchors_file)
    GET  /v1/delta/legacy(.sig)     Delta's signed legacy table, when delta_table.source is set
    GET  /v1/files/<title>/<language>/manifest.json, manifest.json.sig, <name>
                                    Delta's signed game files, mirrored when game_files.source
                                    is set (game_files.py); ETag and 304
    GET  /.well-known/open-network/roots.json
                                    this network's root keys (federation.roots_file)
    GET  /v1/delta/networks(.sig)   a signed list of networks (federation.networks_file)
    GET  /v1/identity/nonce, /v1/identity/revoked
    POST /v1/identity/legacy/enroll, refresh, token, device/start, device/poll,
         device/confirm, device/signout, devices, device/revoke
    GET  /v1/clients                approved Delta clients
    POST /v1/presence               {"key"|token, "invite", "title"?, "activity"?}
    GET  /v1/presence               {"online": n}
    POST /v1/social/state, /v1/social/join, /v1/social/invite, /v1/party
    POST /v1/game/friends, /v1/game/clan
    GET  /v1/match[?title=][&has=]  matchmaking's playlists and ticket key, with matchmaking.enabled
    POST /v1/match                  the game's search, cancel, joined, failed (matchmaking.py)
    POST /v1/match/server           a pool server's poll: {"server_id", "match"} with its token
                                    (Authorization: Bearer ...) -> {"match"?, "match_cancel"?, "match_done"?}
    GET  /v1/services               {"version": 1, "services"}: live and planned (services.py)
    *    the planned services' paths 501 {"error", "reason": "not_yet", "service"}

A copy of the game proves itself with its player key ({"key": hex}) or a
device token (Authorization: Delta ...), as on the site.

Federation (delta-spec's federation.md): the node is one network,
federation.network (node.domain unless set), and its players' names are
handle:domain. It publishes its root keys and may serve a signed list of
networks; checking other networks' names is federation.py's, offline.
TODO(federation): friends, invites and parties between networks.

SPDX-FileCopyrightText: 2026 Milenko x Horrible Dev
SPDX-License-Identifier: MIT
"""

import argparse
import hashlib
import hmac
import ipaddress
import io
import json
import socket
import sqlite3
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs

sys.path.insert(0, str(Path(__file__).resolve().parent))

import accounts  # noqa: E402
import addresses  # noqa: E402
import blocked_names  # noqa: E402
import clans  # noqa: E402
import config  # noqa: E402
import delta_clients  # noqa: E402
import delta_list  # noqa: E402
import delta_table  # noqa: E402
import doorbell  # noqa: E402
import game_files  # noqa: E402
import ed25519  # noqa: E402
import federation  # noqa: E402
import friends  # noqa: E402
import game_list  # noqa: E402
import game_list_rules  # noqa: E402
import grants  # noqa: E402
import identity  # noqa: E402
import matchmaking  # noqa: E402
import nameplates  # noqa: E402
import party  # noqa: E402
import services  # noqa: E402
import social  # noqa: E402
import title_results  # noqa: E402
import titles  # noqa: E402

VERSION = "0.1.0"
MAXIMUM_BODY = 2048
# a connection that sends nothing for REQUEST_TIMEOUT seconds is closed, and
# one whose whole request (headers and body) has not arrived
# REQUEST_DEADLINE seconds after it was taken; at most MAXIMUM_CONNECTIONS
# are served at once, MAXIMUM_CONNECTIONS_PER_ADDRESS of them one address's
# (this machine's own not counted: a reverse proxy's are its clients', each
# counted by its forwarded address once the headers are read), and one more
# is closed at once
REQUEST_TIMEOUT = 20
REQUEST_DEADLINE = 30
MAXIMUM_CONNECTIONS = 64
MAXIMUM_CONNECTIONS_PER_ADDRESS = 8
GAME_AGENT_PREFIX = "chupathingyce"
LOCKED_ERROR = "This profile is locked."
FIRST_COPY_ERROR = "This is the copy that made the profile."
DELTA_LEGACY_FILES = {
    "/v1/delta/legacy": ("delta_legacy.json", "application/json"),
    "/v1/delta/legacy.sig": ("delta_legacy.json.sig", "text/plain; charset=us-ascii"),
}
DELTA_LEGACY_SIZE = 16384
SECURITY_HEADERS = (
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "no-referrer"),
    ("X-Frame-Options", "DENY"),
)
IDENTITY_POST_PATHS = ("/v1/identity/legacy/enroll", "/v1/identity/refresh", "/v1/identity/token",
                       "/v1/identity/device/start", "/v1/identity/device/poll", "/v1/identity/device/confirm",
                       "/v1/identity/device/signout", "/v1/identity/devices", "/v1/identity/device/revoke")
# a pool server's poll: its status's match, with a result of up to 64 players
MATCH_SERVER_BODY = 16384

SOCIAL_PATHS = ("/v1/social/state", "/v1/social/join", "/v1/social/invite", "/v1/party")


class Node:
    """everything one node keeps: made from its settings"""

    def __init__(self, settings: dict, log=print):
        self.settings = settings
        self.log = log
        self.domain = settings["node"]["domain"]
        self.behind_proxy = config.behind_proxy(settings)
        self.forwarded_warned = False
        database_path = settings["node"]["database"]
        if database_path == ":memory:":
            self.data = None
        else:
            self.data = config.data_folder(settings)
            database_path = database_path or str(self.data / "node.db")
        self.database = sqlite3.connect(database_path, check_same_thread=False)
        self.lock = threading.RLock()
        self.address_key = addresses.load_key(self.data)
        self.games = game_list.GameList(settings["list"]["games_per_address"])
        self.console = game_list.ConsoleCache()
        self.console_hosts = {host.lower() for host in settings["list"]["console_hosts"]}
        self.anchors = ""
        if settings["list"]["anchors_file"]:
            text = Path(settings["list"]["anchors_file"]).read_text()
            self.anchors = "".join(line + "\n" for line in text.splitlines()
                                   if game_list.ANCHOR_LINE.fullmatch(line))
        self.accounts = accounts.Accounts(self.database, self.lock, settings["node"]["reserved_names"])
        self.clans = clans.Clans(self.database, self.lock)
        self.friends = friends.Friends(self.database, self.lock)
        self.clans.blocks = self.friends.blocks
        self.parties = party.Parties(self.friends.are_friends, self.friends.blocks)
        self.doorbell = self._doorbell()
        if self.doorbell is not None:
            self.friends.ring = self.doorbell.ring
            self.parties.ring = self.doorbell.ring
            self.accounts.on_presence = lambda player_id: self.ring_friends_of(player_id, "presence")
        self.clients = delta_clients.Clients(self.database, self.lock, delta_list.PLATFORMS)
        # (the network's domain: none when node.domain isn't one and none is set)
        self.network = settings["federation"]["network"] or (
            self.domain if federation.valid_domain(self.domain) else "")
        self.roots_json, self.roots = self._roots()
        if self.roots and settings["identity"]["issuer_cert_file"]:
            issuer = identity.parse_issuer(identity.read_hex_file(settings["identity"]["issuer_cert_file"]))
            if not issuer or not any(ed25519.verify(key, identity.ISSUER_LABEL + issuer["body"], issuer["signature"])
                                     for key in self.roots):
                raise config.ConfigError("the issuer certificate isn't signed by a root key of federation.roots_file")
        self.grants, self.plates = self._grants()
        self.identity = self._identity()
        if self.identity is not None:
            self.identity.clients = self.clients
        social.configure(self.accounts, self.games, self.friends, self.parties, self.clans)
        self.versions = game_list_rules.Versions(self.data) if self.data else None
        self.table = None
        source = settings["delta_table"]["source"]
        if source and self.data:
            keys = {f"key{n}": bytes.fromhex(key) for n, key in enumerate(settings["delta_table"]["keys"])}
            if not keys:
                raise config.ConfigError("delta_table.source needs delta_table.keys (the table's public keys)")
            self.table = delta_table.Puller(self.data, source=source, keys=keys, log=log)
        self.files, self.files_puller = self._game_files(log)
        self.matchmaking, self.pool_tokens = self._matchmaking(log)
        self.results, self.result_tokens = self._title_results(log)
        self.ticking = False

    def _game_files(self, log):
        """the game files' store and puller (game_files.source and keys), or
        (None, None)"""
        settings = self.settings["game_files"]
        if not settings["source"] or not self.data:
            return None, None
        if not settings["keys"]:
            raise config.ConfigError("game_files.source needs game_files.keys (the manifests' public keys)")
        keys = {("primary" if n == 0 else f"recovery{n}"): bytes.fromhex(key) for n, key in enumerate(settings["keys"])}
        return (game_files.Store(self.data, keys),
                game_files.Puller(self.data, source=settings["source"], keys=keys, log=log))

    def _matchmaking(self, log):
        """matchmaking (matchmaking.py) with matchmaking.enabled: the queue
        and its pool, from matchmaking.pool_file ("<server ID> <token>" a
        line; the pool is exactly the servers listed). (None, {}) when off"""
        settings = self.settings["matchmaking"]
        if not settings["enabled"]:
            return None, {}
        key_file = settings["ticket_key_file"] or (str(self.data / "match_ticket.key") if self.data else "")
        if not key_file:
            raise config.ConfigError("matchmaking needs matchmaking.ticket_key_file, or a data folder")
        playlists = matchmaking.load_playlists(settings["playlists_file"] or matchmaking.PLAYLISTS_FILE,
                                               gates=frozenset(settings["gates"]))
        made = matchmaking.Matchmaking(self.database, self.lock, matchmaking.load_seed(key_file),
                                       playlists=playlists, party_of=self.parties.members_of,
                                       log=lambda text: log(text))
        tokens = read_tokens(settings["pool_file"], "matchmaking.pool_file") if settings["pool_file"] else {}
        for entry in made.pool_view():
            if entry["server_id"] not in tokens:
                made.set_pool(entry["server_id"], False, "pool_file")
        for server_id in tokens:
            made.set_pool(server_id, True, "pool_file")
        log(f"matchmaking on: {len(made.playlists)} playlists, {len(tokens)} pool servers")
        return made, tokens

    def _title_results(self, log):
        """Halo 2's and Halo 3's full results (title_results.py) with
        title_results.enabled, and its trusted servers' tokens
        (title_results.servers_file, as matchmaking.pool_file). (None, {})
        when off"""
        settings = self.settings["title_results"]
        if not settings["enabled"]:
            return None, {}
        tokens = read_tokens(settings["servers_file"], "title_results.servers_file") \
            if settings["servers_file"] else {}
        log(f"title results on: {len(tokens)} trusted servers")
        return title_results.TitleResults(self.database, self.lock), tokens

    def result_server(self, authorization: str):
        """the trusted server whose token a request carries, or "" """
        token = authorization[7:].strip() if authorization.startswith("Bearer ") else ""
        if not token:
            return ""
        digest = hashlib.sha256(token.encode()).digest()
        for server_id, known in self.result_tokens.items():
            if hmac.compare_digest(known, digest):
                return server_id
        return ""

    def pool_server(self, authorization: str, server_id: str) -> bool:
        """whether a pool server's poll carries its own token"""
        token = authorization[7:].strip() if authorization.startswith("Bearer ") else ""
        known = self.pool_tokens.get(server_id)
        return bool(known and token) and hmac.compare_digest(known, hashlib.sha256(token.encode()).digest())

    def _doorbell(self):
        settings = self.settings["doorbell"]
        if not settings["key_file"] or not settings["brokers"]:
            return None
        password = settings.get("password", "")
        if not password and settings["password_file"]:
            password = Path(settings["password_file"]).read_text().strip()
        brokers = [doorbell.Broker(url, settings["user"] or doorbell.DEFAULT_USER, password, log=self.log)
                   for url in settings["brokers"]]
        ring = doorbell.Doorbell(doorbell.load_key(settings["key_file"]), brokers, self.accounts.copies_of)
        ring.start()
        self.log("doorbell: ringing on " + ", ".join(b.host for b in brokers))
        return ring

    def _roots(self):
        """this network's roots.json (checked: format, its domain, every
        proof) and its keys, or (None, [])"""
        path = self.settings["federation"]["roots_file"]
        if not path:
            return None, []
        data = Path(path).read_bytes()[:federation.ROOTS_MOST + 1]
        try:
            roots = federation.parse_roots(data, self.network)
        except federation.FederationError as problem:
            raise config.ConfigError(f"federation.roots_file: {problem}") from None
        keys = [root["key"] for root in roots["roots"]]
        configured = {bytes.fromhex(key.lower()) for key in self.settings["identity"]["roots"]}
        if configured and configured != set(keys):
            raise config.ConfigError("identity.roots and federation.roots_file name different root keys "
                                     "(leave identity.roots empty to use the file's)")
        return data, keys

    def _grants(self):
        """grants.db and the nameplates (grants.enabled, with a data folder),
        or (None, None)"""
        if not self.settings["grants"]["enabled"]:
            return None, None
        if not self.data:
            raise config.ConfigError("grants.enabled needs a data folder")
        plates = nameplates.Nameplates(self.database, self.lock)
        found = grants.Grants(self.data / "grants.db", profile_of=self.profile_named,
                              handle_of=lambda player_id: (self.accounts.get(player_id) or {}).get("handle", ""),
                              plates=plates)
        return found, plates

    def profile_named(self, text: str):
        """(player ID, handle) of a handle or a player ID, or None"""
        text = (text or "").strip().lower().lstrip("@")
        if accounts.PLAYER_ID.match(text):
            profile = self.accounts.get(text)
            return (text, profile["handle"]) if profile else None
        found = self.accounts.by_handle(text)
        return (found[0], text) if found else None

    def grant_hooks(self) -> dict:
        """identity.py's grants_of and plates_of, with grants on"""
        if self.grants is None:
            return {}
        return {"grants_of": self.grants.proof_of,
                "plates_of": lambda account: self.grants.plates_with_pro(account, self.plates.of(account))}

    def _identity(self):
        settings = self.settings["identity"]
        audiences = settings["audiences"] or [self.domain]
        roots = settings["roots"] or [key.hex() for key in self.roots]
        return identity.setup(self.database, self.lock, settings["issuer_cert_file"], ",".join(roots),
                              settings["signer_socket"], settings["issuer_key_file"], self.accounts.account_of,
                              None, delta_list.PLATFORMS, log=self.log, audiences_text=",".join(audiences),
                              hooks={"copies_of": self.accounts.copies_of, "link_copy": self.accounts.link_copy,
                                     "unlink_copy": self.accounts.unlink_copy, **self.grant_hooks()})

    def ring_friends_of(self, player_id: str, kind: str):
        if self.doorbell is None:
            return
        if self.friends.privacy_of(player_id)["appear_offline"] or self.accounts.presence_hidden(player_id):
            return
        self.doorbell.ring(self.friends.friend_ids(player_id), kind)

    def ring_clan_invite(self, handle: str, inviter: str):
        if self.doorbell is None:
            return
        found = self.accounts.by_handle(str(handle).strip().lower().lstrip("@")[:24])
        if not found or found[2] or self.friends.blocks(found[0], inviter):
            return
        self.doorbell.ring([found[0]], "clan")

    def legacy_key_refused(self, game_id: str) -> bool:
        return self.identity is not None and self.identity.legacy_key_off(game_id)

    def join_versions(self):
        return self.versions.get() if self.versions else None

    def info(self) -> dict:
        return {"domain": self.domain, "network": self.network, "software": "delta-server", "version": VERSION,
                "federation": self.roots_json is not None,
                "services": {"list": True, "identity": self.identity is not None, "social": True,
                             "doorbell": self.doorbell is not None, "legacy_table": self.table is not None,
                             "game_files": self.files is not None,
                             "matchmaking": self.matchmaking is not None}}

    def warn_forwarded(self):
        """said once: a reverse proxy is sending requests and
        node.behind_proxy is false, so every client counts as one address"""
        if not self.forwarded_warned:
            self.forwarded_warned = True
            self.log("config: requests arrive with X-Forwarded-For from this machine, and node.behind_proxy is "
                     "false: every client is counted as one address (one request limit, one set of listed "
                     "games). Set node.behind_proxy = true behind a reverse proxy.")

    def start(self):
        if self.table is not None:
            self.table.start()
        if self.files_puller is not None:
            self.files_puller.start()
        if self.matchmaking is not None and not self.ticking:
            self.ticking = True
            threading.Thread(target=self._tick, daemon=True).start()

    def _tick(self):
        while self.ticking:
            try:
                self.matchmaking.tick()
            except Exception as problem:  # (the queue must keep going)
                self.log(f"matchmaking: {type(problem).__name__}: {problem}")
            time.sleep(matchmaking.TICK)

    def close(self):
        self.ticking = False
        if self.doorbell is not None:
            self.doorbell.stop()
        if self.grants is not None:
            self.grants.close()
        self.database.close()


def read_tokens(path: str, setting: str) -> dict:
    """a servers' file: "<server ID> <token>" a line ("s" and 16 hex
    digits; a token of 32 characters or more), # for a note -> {server ID:
    the token's SHA-256}"""
    tokens = {}
    for number, line in enumerate(Path(path).read_text().splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        server_id, _, token = line.partition(" ")
        token = token.strip()
        if not matchmaking.SERVER_ID.match(server_id) or len(token) < 32:
            raise config.ConfigError(f"{setting} line {number}: \"s<16 hex digits> <token, 32 characters or more>\"")
        tokens[server_id] = hashlib.sha256(token.encode()).digest()
    return tokens


def parse_json(data: bytes):
    try:
        return json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise ValueError("not JSON") from None


class DeadlineReader(io.RawIOBase):
    """a connection's bytes for its handler, each read given no longer than
    is left of the request's deadline (Handler.deadline_at)"""

    def __init__(self, handler):
        super().__init__()
        self.handler = handler

    def readable(self) -> bool:
        return True

    def readinto(self, buffer) -> int:
        handler = self.handler
        left = handler.deadline_at - time.monotonic()
        if left <= 0:
            raise socket.timeout("the request took too long")
        handler.connection.settimeout(min(handler.timeout, left))
        try:
            return handler.connection.recv_into(buffer)
        finally:
            handler.connection.settimeout(handler.timeout)


class Handler(BaseHTTPRequestHandler):
    server_version = "delta-server/" + VERSION.split(".")[0]
    trusted_proxies = ("127.0.0.1", "::1")
    timeout = REQUEST_TIMEOUT
    deadline = REQUEST_DEADLINE
    node: Node = None

    def setup(self):
        super().setup()
        self.counted_address = None
        self.deadline_at = time.monotonic() + self.deadline
        self.rfile.close()
        self.rfile = io.BufferedReader(DeadlineReader(self))

    def parse_request(self) -> bool:
        if not super().parse_request():
            return False
        # (a reverse proxy's connection is its client's: counted by the
        # forwarded address, now that the headers say it)
        address = self.client_address_text()
        if address != self.client_address[0]:
            if not self.server.enter(address):
                self.send_error(429, "Too Many Requests")
                return False
            self.counted_address = address
        return True

    def finish(self):
        try:
            super().finish()
        finally:
            if self.counted_address is not None:
                self.server.leave(self.counted_address)
                self.counted_address = None

    def version_string(self) -> str:
        return self.server_version

    def log_message(self, format, *args):
        # (no address in the log: the request line and status only)
        sys.stderr.write("%s\n" % (format % args))

    def end_headers(self):
        for name, value in SECURITY_HEADERS:
            self.send_header(name, value)
        super().end_headers()

    def client_address_text(self) -> str:
        """the client's address: the connection's, or behind a reverse proxy
        on this machine (config.behind_proxy) the last one X-Forwarded-For
        names, the one the proxy saw. Limits and the list's listings go by
        it, so each client must have its own"""
        address = self.client_address[0]
        forwarded = self.headers.get("X-Forwarded-For")
        if not forwarded or address not in self.trusted_proxies:
            return address
        if not self.node.behind_proxy:
            self.node.warn_forwarded()
            return address
        try:
            return str(ipaddress.ip_address(forwarded.split(",")[-1].strip()))
        except ValueError:
            return address

    def host(self) -> str:
        host = self.headers.get("Host", "").strip().lower()
        return host.partition("]")[0] + "]" if host.startswith("[") else host.partition(":")[0]

    def from_game(self) -> bool:
        return self.headers.get("User-Agent", "").lower().startswith(GAME_AGENT_PREFIX)

    def reply(self, code: int, body: str, content_type: str = "text/plain; charset=utf-8", headers=()):
        data = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def reply_bytes(self, code: int, data: bytes, content_type: str):
        """a file's bytes exactly as they are (a signed one must not change)"""
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def game_files_get(self, path: str):
        """Delta's game files, read-only (game_files.py): a set only once it
        verifies; 404 {"error", "reason"} otherwise"""
        if self.node.files is None:
            status, data, content_type, etag = game_files.missing("No game files on this node.", "no_files")
        else:
            status, data, content_type, etag = self.node.files.answer(path)
        if status == 200 and game_files.etag_matches(self.headers.get("If-None-Match", ""), etag):
            self.send_response(304)
            self.send_header("ETag", etag)
            self.send_header("Cache-Control", game_files.CACHE)
            self.end_headers()
            return None
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        if etag:
            self.send_header("ETag", etag)
        self.send_header("Cache-Control", game_files.CACHE if status == 200 else "no-store")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)
        return None

    def reply_json(self, code: int, body):
        self.reply(code, json.dumps(body), "application/json")

    def read_body(self, most: int = MAXIMUM_BODY):
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return None
        if length <= 0 or length > most:
            return None
        return self.rfile.read(length)

    def read_json(self, most: int = MAXIMUM_BODY):
        raw = self.read_body(most)
        if raw is None:
            return None
        try:
            body = parse_json(raw)
        except ValueError:
            return None
        return body if isinstance(body, dict) else None

    def copy_of(self, body: dict, capability: str):
        """(game ID, None) of the copy asking, by its key or its device
        token, or (None, (status, answer))"""
        node = self.node
        if "key" not in body and identity.delta_header(self.headers.get("Authorization")):
            return identity.bearer_copy(node.identity, self.headers.get("Authorization"), capability)
        key = str(body.get("key", "")).lower()
        if not accounts.PLAYER_KEY.match(key):
            return None, (400, {"error": "bad key"})
        game_id = accounts.player_id_of(key)
        if node.legacy_key_refused(game_id):
            return None, (403, {"error": identity.LEGACY_OFF_ERROR, "legacy_key_off": True})
        if node.identity is not None:
            node.identity.note_key_seen(game_id)
        return game_id, None

    # ---------- GET

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        node = self.node
        path, _, query = self.path.partition("?")
        address = self.client_address_text()
        if path.startswith("/v1/") and not node.games.allow(address):
            return self.reply(429, "slow down\n")
        if path == game_list.CONSOLE_PATH or self.host() in node.console_hosts:
            if path not in (game_list.CONSOLE_PATH, "/"):
                return self.reply(404, "not found\n")
            node.games.expire()
            return self.reply(200, node.console.get(node.games, game_list.console_players(query),
                                                    game_list.console_packs(query), game_list.console_coop(query)),
                              "text/plain; charset=us-ascii")
        if path == "/v1/health":
            return self.reply(200, "ok\n")
        if path == "/v1/node":
            return self.reply_json(200, node.info())
        if path == "/v1/files" or path.startswith("/v1/files/"):
            return self.game_files_get(path)
        if path == "/v1/games":
            fields = {k: v[0] for k, v in parse_qs(query, keep_blank_values=True).items()}
            try:
                filters = delta_list.parse_filters(fields)
            except ValueError as problem:
                return self.reply(400, f"bad filter ({problem})\n")
            coop = fields.get("coop") == "1" or "coop" in filters.get("mode", ())
            node.games.expire()
            versions = node.join_versions()
            games = [dict(g, joinable=game_list_rules.game_joinable(g, versions)) for g in node.games.public_snapshot()
                     if delta_list.matches(g, filters) and (coop or g.get("mode") != "coop")]
            if fields.get("joinable") == "1":
                games = [g for g in games if g["joinable"]]
            return self.reply_json(200, {"games": games})
        if path == "/v1/games.txt":
            fields = {k: v[0] for k, v in parse_qs(query).items()}
            coop = fields.get("coop") == "1"
            try:
                count = game_list.clean_integer(fields.get("fields", str(game_list.TEXT_FIELDS_READ)),
                                                game_list.TEXT_FIELDS_READ, 255)
            except ValueError:
                return self.reply(400, "bad query\n")
            knows_bomb = count >= game_list.TEXT_FIELDS_BOMB or self.from_game()
            # (the titles asked for, ?title=: one, a comma list, or all; Halo
            # 1's alone when none is asked, as an older build plays Halo 1 only)
            wanted = titles.wanted_set(fields.get("title"))
            node.games.expire()
            lines = ["\t".join(game_list.text_field(g, k) for k in game_list.TEXT_FIELDS[:count])
                     for g in node.games.public_snapshot()
                     if g["map"] and g["invite"] and (knows_bomb or g.get("engine") != game_list.ENGINE_BOMB)
                     and (coop or g.get("mode") != "coop")
                     and (wanted is None or g.get("title", titles.DEFAULT) in wanted)]
            return self.reply(200, "".join(line + "\n" for line in lines))
        if path == "/v1/anchors.txt":
            return self.reply(200, node.anchors)
        if path == federation.ROOTS_PATH:
            if node.roots_json is None:
                return self.reply(404, "not found\n")
            return self.reply_bytes(200, node.roots_json, "application/json")
        if path in federation.LIST_PATHS:
            name = node.settings["federation"]["networks_file"]
            try:
                data = None
                if name:
                    with open(name + (".sig" if path.endswith(".sig") else ""), "rb") as handle:
                        data = handle.read(federation.LIST_MOST + 1)
            except OSError:
                data = None
            if data is None or len(data) > federation.LIST_MOST:
                return self.reply(404, "no list\n")
            return self.reply_bytes(200, data,
                                    "text/plain; charset=us-ascii" if path.endswith(".sig") else "application/json")
        if path in DELTA_LEGACY_FILES:
            name, content_type = DELTA_LEGACY_FILES[path]
            try:
                data = (node.data / name).read_bytes()[:DELTA_LEGACY_SIZE] if node.data else None
            except OSError:
                data = None
            if data is None:
                return self.reply(404, "no table yet\n")
            return self.reply(200, data.decode("utf-8", "replace"), content_type)
        if path in ("/v1/identity/nonce", "/v1/identity/revoked"):
            return self.identity_request(path, {})
        if path == "/v1/clients":
            return self.reply_json(200, {"clients": node.clients.directory()})
        if path == "/v1/presence":
            return self.reply_json(200, {"online": node.accounts.presence_online()})
        if path == "/v1/services":
            return self.reply_json(200, {"version": services.VERSION, "services": services.directory()})
        if path == "/v1/match" and node.matchmaking is not None:
            fields = {k: v[0] for k, v in parse_qs(query).items()}
            has = matchmaking.clean_has((fields.get("has") or "").split(",")[:matchmaking.MOST_SETS])
            return self.reply_json(200, node.matchmaking.public_view(titles.clean(fields.get("title")), has))
        if services.not_yet(path):
            return self.reply_json(501, services.not_yet(path))
        return self.reply(404, "not found\n")

    # ---------- POST

    def do_POST(self):
        node = self.node
        path = self.path.partition("?")[0]
        address = self.client_address_text()
        if self.host() in node.console_hosts:
            return self.reply(405, "not allowed\n")
        if not node.games.allow(address):
            return self.reply(429, "slow down\n")
        if path in ("/v1/announce", "/v1/withdraw"):
            return self.list_request(path, address)
        if path in IDENTITY_POST_PATHS:
            body = self.read_json()
            if body is None:
                return self.reply_json(400, {"error": "bad request"})
            return self.identity_request(path, body)
        if path == "/v1/presence":
            return self.presence_request(address)
        if path in SOCIAL_PATHS:
            return self.social_request(path, address)
        if path in ("/v1/game/friends", "/v1/game/clan"):
            return self.game_request(path, address)
        if path == "/v1/match" and node.matchmaking is not None:
            return self.match_request(address)
        if path == "/v1/match/server" and node.matchmaking is not None:
            return self.match_server_request()
        if path == "/v1/title_results" and node.results is not None:
            return self.title_results_request(address)
        if services.not_yet(path):
            return self.reply_json(501, services.not_yet(path))
        return self.reply(404, "not found\n")

    def title_results_request(self, address: str):
        """a Halo 2 or Halo 3 game's full results (title_results.py),
        checked and kept whole -> {"ok", "result", "duplicate"}: from a
        trusted server's token, else from the address that lists the game"""
        node = self.node
        if self.headers.get("Content-Type", "").split(";")[0].strip().lower() != "application/json":
            self.close_connection = True
            return self.reply_json(415, {"error": "send application/json, identity or gzip"})
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = 0
        if length <= 0:
            return self.reply_json(400, {"error": "empty"})
        if length > title_results.MAXIMUM_BODY:
            self.close_connection = True
            return self.reply_json(413, {"error": "too large"})
        raw = self.rfile.read(length)
        authorization = self.headers.get("Authorization", "").strip()
        if authorization:
            server_id = node.result_server(authorization)
            if not server_id:
                return self.reply_json(401, {"error": "unknown token"})
            # (a server's number in the store: its ID's first 15 hex digits)
            tier, limit_key, server = "trusted", "server:" + server_id, int(server_id[1:16], 16)
        else:
            tier, limit_key, server = "host", "address:" + game_list.rate_key(address), 0
        wait = node.results.allow(limit_key)
        if wait:
            return self.reply(429, json.dumps({"error": "too many"}), "application/json",
                              headers=[("Retry-After", str(wait))])
        try:
            body = title_results.read_body(raw, self.headers.get("Content-Encoding", "identity"))
            if len(json.dumps(body, separators=(",", ":"))) > title_results.MAXIMUM_JSON:
                return self.reply_json(413, {"error": "too large unzipped"})
            checked = title_results.check(body, time.time())
            game = checked["game"]
            if tier == "host":
                node.games.expire()
                if not game["invite"] or not node.games.lister(address, game["invite"]):
                    return self.reply_json(403, {"error": "not a game this address lists"})
            result, duplicate = node.results.keep(body, checked, server, tier)
        except title_results.Refused as refused:
            return self.reply_json(refused.status, {"error": refused.message})
        return self.reply_json(200, {"ok": True, "result": result, "duplicate": duplicate})

    def list_request(self, path: str, address: str):
        raw = self.read_body(game_list.MAXIMUM_ANNOUNCE_BODY)
        if raw is None:
            return self.reply(400, "bad length\n")
        form = {k: v[0] for k, v in parse_qs(raw.decode("utf-8", "replace")).items()}
        invite = form.get("invite", "").lower()
        if not game_list.INVITE.match(invite):
            return self.reply(400, "bad invite\n")
        self.node.games.expire()
        if path == "/v1/withdraw":
            self.node.games.withdraw(address, invite)
            return self.reply(200, "ok\n")
        try:
            fields = game_list.parse_announce(form)
        except ValueError as problem:
            return self.reply(400, f"{problem if str(problem) == 'bad map' else 'bad field'}\n")
        refused = self.node.games.announce(address, fields)
        if refused:
            return self.reply(403, refused + "\n")
        return self.reply(200, f"ok {game_list.EXPIRY}\n")

    def identity_request(self, path: str, body: dict):
        """device identity (identity.py); 503 until the node has an issuer.
        Never logs a key, signature or token"""
        service = self.node.identity
        if service is None:
            return self.reply_json(503, {"error": "Device certificates aren't issued here yet."})
        rate = game_list.rate_key(self.client_address_text())
        if path == "/v1/identity/nonce":
            status, answer = service.nonce(rate)
        elif path == "/v1/identity/revoked":
            status, answer = service.revoked()
        elif path == "/v1/identity/legacy/enroll":
            status, answer = service.enroll(body, rate)
        elif path == "/v1/identity/refresh":
            status, answer = service.refresh(body, rate)
        elif path == "/v1/identity/token":
            status, answer = service.token(body, rate)
        elif path == "/v1/identity/device/start":
            status, answer = service.start_code(body, rate)
        elif path == "/v1/identity/device/poll":
            status, answer = service.poll(body, rate)
        elif path == "/v1/identity/device/confirm":
            status, answer = service.confirm(body, rate)
            answer.pop("added", None)
        elif path == "/v1/identity/device/signout":
            status, answer = service.signout(body, rate)
        else:
            status, answer = self.device_request(path, body)
        return self.reply_json(status, answer)

    def device_request(self, path: str, body: dict):
        """a signed-in device's list of its account's devices, or another
        one revoked (TODO: approving a code from a device, as the site
        does, needs the account sign-up decision first)"""
        service = self.node.identity
        capability = "profile" if path == "/v1/identity/devices" else "devices"
        row, why = service.bearer_device(self.headers.get("Authorization"), capability)
        if not row:
            return 401, {"error": "token", "token": why}
        found = self.node.accounts.profile_of_game(row["copy_id"] or row["account_id"])
        if not found:
            return 404, {"linked": False, "error": "This device isn't signed in to a Delta profile."}
        account, locked = found
        if locked:
            return 403, {"error": LOCKED_ERROR}
        if not self.node.accounts.allow_game_request(row["device_id"], self.client_address_text()):
            return 429, {"error": "too many requests"}
        if path == "/v1/identity/devices":
            return 200, {"devices": service.devices_of(account, row["device_id"])}
        target = str(body.get("device_id", "")).lower()
        if target == row["device_id"]:
            return 409, {"error": "Sign out on this device instead.", "this": True}
        if not service.revoke_for(account, target, from_site=False):
            return 404, {"error": "No such device on your profile."}
        return 200, {"ok": True}

    def presence_request(self, address: str):
        body = self.read_json()
        if body is None:
            return self.reply(400, "bad request\n")
        game_id, refused = self.copy_of(body, "social")
        if refused:
            return self.reply_json(*refused)
        # (newer builds: the title and what it is doing, titles.py; with
        # an activity, no invite: a game nobody joins, or the menus)
        invite = str(body.get("invite", "")).lower()
        title = titles.clean(body.get("title"))
        activity = titles.clean_activity(body.get("activity"))
        if not game_list.INVITE.match(invite) and (invite or not activity):
            return self.reply(400, "bad request\n")
        answer = self.node.accounts.note_presence(game_id, invite, address, title, activity)
        return self.reply(200 if answer else 429, (answer or "too many requests") + "\n")

    def match_request(self, address: str):
        """POST /v1/match (matchmaking.py) from the game: a profile's copy or
        a guest's (a copy linked to no profile), counted by its member key
        and its address (never kept)"""
        node = self.node
        body = self.read_json()
        if body is None:
            return self.reply_json(400, {"error": "bad request"})
        if not self.from_game():
            return self.reply_json(403, {"error": "not the game"})
        game_id, refused = self.copy_of(body, "social")
        if refused:
            return self.reply_json(*refused)
        found = node.accounts.profile_of_game(game_id)
        if found and found[1]:
            return self.reply_json(403, {"error": LOCKED_ERROR})
        member = "p:" + found[0] if found else "c:" + game_id
        if not node.matchmaking.allow(member, game_list.rate_key(address)):
            return self.reply_json(429, {"error": "Too many tries. Wait a minute.", "reason": "busy"})
        try:
            return self.reply_json(200, node.matchmaking.request(member, body))
        except matchmaking.Refused as refused:
            return self.reply_json(refused.status, {"error": refused.message, "reason": refused.reason})

    def match_server_request(self):
        """POST /v1/match/server: a pool server's poll, {"server_id",
        "match" (its status's)}, with its token from matchmaking.pool_file"""
        node = self.node
        body = self.read_json(MATCH_SERVER_BODY)
        if body is None or not isinstance(body.get("server_id"), str):
            return self.reply_json(400, {"error": "bad request"})
        server_id = body["server_id"]
        if not node.pool_server(self.headers.get("Authorization", ""), server_id):
            return self.reply_json(401, {"error": "not a pool server"})
        node.matchmaking.server_polled(server_id, matchmaking.clean_match(body.get("match")))
        return self.reply_json(200, dict(node.matchmaking.answer_for(server_id), poll_seconds=matchmaking.POLL_SECONDS))

    def social_request(self, path: str, address: str):
        """/v1/social/* and /v1/party from the game (list_server.py's
        social_request without the site's session half)"""
        node = self.node
        body = self.read_json()
        if body is None:
            return self.reply_json(400, {"error": "bad request"})
        if not self.from_game():
            return self.reply_json(403, {"error": "not the game"})
        game_id, refused = self.copy_of(body, "social")
        if refused:
            return self.reply_json(*refused)
        action = path in ("/v1/social/join", "/v1/social/invite") or (path == "/v1/party" and bool(body.get("action")))
        if not node.accounts.allow_social_request(game_id, address, action):
            return self.reply_json(429, {"error": "Too many tries. Wait a minute.", "reason": "busy"})
        found = node.accounts.profile_of_game(game_id)
        if not found and path == "/v1/party":
            status, answer = social.party_action(social.party_member(None, game_id, body, address), body)
            return self.reply_json(status, answer)
        if not found:
            return self.reply_json(404, {"linked": False, "error": "This copy isn't linked to a Delta profile."})
        player_id, locked = found
        if locked:
            return self.reply_json(403, {"error": LOCKED_ERROR})
        if path == "/v1/social/state":
            since = str(body.get("since", ""))
            limit = body.get("limit", 0)
            if not isinstance(limit, int) or isinstance(limit, bool) or limit < 0:
                return self.reply_json(400, {"error": "bad request"})
            state = social.social_state(player_id, mark=True, limit=limit, clan=body.get("clan") is True)
            extra = {"doorbell": node.doorbell.heard(game_id)} if node.doorbell is not None else {}
            if since and since == state["cursor"]:
                return self.reply_json(200, dict({"cursor": state["cursor"], "same": True}, **extra))
            return self.reply_json(200, dict(state, same=False, **extra))
        if path == "/v1/social/join":
            status, answer = social.social_join(player_id, str(body.get("friend", "")))
            return self.reply_json(status, answer)
        if path == "/v1/party":
            node.friends.mark_online(player_id)
            status, answer = social.party_action(social.party_member(player_id, None, body, address), body)
            return self.reply_json(status, answer)
        invite = ""
        if body.get("invite"):
            match = social.JOIN_LINK.match(str(body.get("invite", "")).strip())
            if not match:
                return self.reply_json(400, {"error": "bad invite"})
            invite = match.group(1).lower()
        status, answer = social.social_invite(player_id, str(body.get("to", "")), invite, body.get("title", ""))
        return self.reply_json(status, answer)

    def game_request(self, path: str, address: str):
        """/v1/game/friends and /v1/game/clan (list_server.py's game_request,
        those two)"""
        node = self.node
        if not self.from_game():
            return self.reply_json(403, {"error": "not the game"})
        body = self.read_json()
        if body is None:
            return self.reply_json(400, {"error": "bad request"})
        game_id, refused = self.copy_of(body, "social")
        if refused:
            return self.reply_json(*refused)
        if not node.accounts.allow_game_request(game_id, address):
            return self.reply_json(429, {"error": "too many requests"})
        found = node.accounts.profile_of_game(game_id)
        if not found:
            return self.reply_json(404, {"linked": False, "error": "This copy isn't linked to a Delta profile."})
        player_id, locked = found
        if locked:
            return self.reply_json(403, {"error": LOCKED_ERROR})
        if path == "/v1/game/friends":
            status, answer = social.friends_action(player_id, body, None)
            if status != 200:
                return self.reply_json(status, answer)
            return self.reply_json(200, dict(social.social_state(player_id, mark=True), **answer))
        action = body.get("action")
        target = body.get("handle")
        if action in ("invite", "kick") and (not isinstance(target, str) or not 0 < len(target) <= 64):
            return self.reply_json(400, {"error": "bad request"})
        try:
            if action in ("accept", "decline"):
                node.clans.answer_invite(player_id, body.get("clan"), action == "accept")
            elif action == "leave":
                node.clans.leave(player_id)
            elif action == "invite":
                node.clans.invite(player_id, target[:24])
                node.ring_clan_invite(target[:24], player_id)
            elif action == "kick":
                node.clans.kick(player_id, target[:24])
            elif action != "roster":
                return self.reply_json(400, {"error": "bad request"})
        except clans.Refused as refused:
            return self.reply_json(refused.status, {"error": refused.message})
        return self.reply_json(200, blocked_names.scrub(social.game_clan(player_id, presence=True)))


class Server(ThreadingHTTPServer):
    """each request in a thread of its own, MAXIMUM_CONNECTIONS at most and
    MAXIMUM_CONNECTIONS_PER_ADDRESS of one address: one more is closed
    unanswered"""

    daemon_threads = True
    # (this machine's own connections are a reverse proxy's or a local
    # tool's: the handler counts a proxy's by its client, Handler.parse_request)
    counts_loopback = False

    def __init__(self, address, handler, connections: int = MAXIMUM_CONNECTIONS,
                 per_address: int = MAXIMUM_CONNECTIONS_PER_ADDRESS):
        self.slots = threading.BoundedSemaphore(connections)
        self.per_address = per_address
        self.open_lock = threading.Lock()
        self.open = {}  # address (game_list.rate_key's) -> connections open
        super().__init__(address, handler)

    def enter(self, address: str) -> bool:
        """a connection of an address's counted, unless it has per_address open"""
        key = game_list.rate_key(address)
        with self.open_lock:
            if self.open.get(key, 0) >= self.per_address:
                return False
            self.open[key] = self.open.get(key, 0) + 1
            return True

    def leave(self, address: str):
        key = game_list.rate_key(address)
        with self.open_lock:
            if self.open.get(key, 0) <= 1:
                self.open.pop(key, None)
            else:
                self.open[key] -= 1

    def counted(self, address: str) -> bool:
        return self.counts_loopback or address not in Handler.trusted_proxies

    def process_request(self, request, client_address):
        address = client_address[0]
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        if self.counted(address) and not self.enter(address):
            self.slots.release()
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.release(address)
            raise

    def release(self, address: str):
        if self.counted(address):
            self.leave(address)
        self.slots.release()

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.release(client_address[0])


def make_server(node: Node, address: str, port: int, connections: int = MAXIMUM_CONNECTIONS,
                per_address: int = MAXIMUM_CONNECTIONS_PER_ADDRESS) -> Server:
    handler = type("NodeHandler", (Handler,), {"node": node})
    return Server((address, port), handler, connections, per_address)


# (the command line acts as an admin of the node: whoever runs it holds the
# node's data folder already, so it needs no code again)
COMMAND_LINE = {"account_id": "", "handle": "command-line", "role": "admin"}


def grant_command(node, arguments) -> int:
    if node.grants is None:
        print("grants are off (grants.enabled)")
        return 1
    found = node.profile_named(arguments.handle)
    if not found:
        print("no such profile")
        return 1
    if arguments.command == "grants":
        for grant in node.grants.open_grants(found[0]):
            print(f"{grant['id']}  title {grant['title']}  {grant['kind']} {grant['value']}  "
                  f"until {grant['expires'] or 'revoked'}  {grant['reason']}")
        return 0
    body = {"player": found[0], "kind": arguments.kind, "title": arguments.title, "value": arguments.value,
            "reason": arguments.reason, "days": arguments.days}
    answer = node.grants.handle("POST", "/v1/grants", {"X-Halo": "1"}, json.dumps(body).encode(),
                                session=COMMAND_LINE, recheck=lambda account_id, code: True)
    if answer.status >= 400:
        print(answer.body["error"]["message"])
        return 1
    print(("granted" if answer.body["new"] else "already held") + f" ({answer.body['grant']['id']})")
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="delta-server: a Delta network node")
    parser.add_argument("--config", default="", help="the settings file (config.example.toml has every setting)")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("serve")
    command = commands.add_parser("profile-add", help="make a profile (until account sign-up is decided)")
    command.add_argument("handle")
    group = command.add_mutually_exclusive_group(required=True)
    group.add_argument("--player-key", help="the copy's player key (64 hex digits): its player ID is worked out")
    group.add_argument("--player-id", help="the copy's player ID (32 hex digits)")
    command.add_argument("--display", default="")
    command = commands.add_parser("link", help="count a copy of the game for a profile")
    command.add_argument("copy_id")
    command.add_argument("handle")
    command = commands.add_parser("grant", help="give a profile an unlock, plate or role (grants.enabled)")
    command.add_argument("handle")
    command.add_argument("kind", choices=("unlock", "plate", "role"))
    command.add_argument("value")
    command.add_argument("--title", type=int, default=0)
    command.add_argument("--days", type=int, default=0)
    command.add_argument("--reason", required=True)
    command = commands.add_parser("grants", help="a profile's grants in force (grants.enabled)")
    command.add_argument("handle")
    arguments = parser.parse_args(argv)
    try:
        settings = config.load(arguments.config)
    except (OSError, config.ConfigError) as problem:
        print(f"config: {problem}", file=sys.stderr)
        return 2
    node = Node(settings, log=lambda text: print(text, flush=True))
    if arguments.command == "profile-add":
        player_id = accounts.player_id_of(arguments.player_key.lower()) if arguments.player_key else \
            arguments.player_id.lower()
        problem = node.accounts.create(player_id, arguments.handle, arguments.display)
        print(problem or f"made {arguments.handle.lower()}")
        return 1 if problem else 0
    if arguments.command == "link":
        found = node.accounts.by_handle(arguments.handle.lower())
        if not found or not accounts.PLAYER_ID.match(arguments.copy_id.lower()):
            print("no such profile, or a bad copy ID")
            return 1
        problem = node.accounts.link_copy(arguments.copy_id.lower(), found[0])
        print(problem or "linked")
        return 1 if problem else 0
    if arguments.command in ("grant", "grants"):
        return grant_command(node, arguments)
    node.start()
    httpd = make_server(node, settings["node"]["address"], settings["node"]["port"])
    print(f"delta-server {VERSION}: {node.domain} on port {httpd.server_address[1]}", flush=True)
    if node.behind_proxy:
        print("clients' addresses: from X-Forwarded-For on requests from this machine (a reverse proxy in front)",
              flush=True)
    elif config.loopback(settings["node"]["address"]):
        print("clients' addresses: every request counts as this machine's (node.behind_proxy is false on the "
              "loopback address)", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
        node.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
