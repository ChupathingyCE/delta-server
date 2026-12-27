"""Federation between nodes (the spec's federation.md, "Between nodes"):
the pieces a Delta node needs to work with another node, kept on their own
so nothing the node serves uses them yet. delta_node.py doesn't import
this file; tools/two_nodes.py runs two nodes with it, and
tests/test_federation_nodes.py tests both.

Which network a player's certificates belong to (roots.json, the signed
list of networks, the offline name check) is delta-server's
node/federation.py, the spec's federation.md. This file adds what nodes
need to talk to each other: a node key the network's own roots vouch for,
signed requests, and remote players kept under local IDs.

Names. A player is handle:domain (milenko:chupathingy.org). A node shows
its own players without the domain, and everyone else's with it. A local
handle never has a colon in it (identity.HANDLE), so a qualified name can
never be mistaken for a local one. Any other ID that crosses nodes (a clan,
a server, a game, a file, a ban, a report) is qualified the same way:
<id>:<domain>.

    parse_name("bob:example.net", home) -> ("bob", "example.net")
    parse_name("@alice", home)            -> ("alice", home)
    show_name(handle, domain, home)       -> "alice" or "bob:example.net"
    qualify(local_id, domain), split_id(qualified, home)

CNOD, a node certificate (format 1, 148 + D bytes): one of a network's own
root keys (its roots.json's, as the list of networks carries them) vouches
that a node key and an issuer key speak for its domain, and which network
mark its players show with in games (a glyph from the game's fixed set and
a color). The Delta glyph is chupathingy.org's alone, whoever signs.

    0   4   magic "CNOD"
    4   1   format, 1
    5   1   domain length D, 4 to 63
    6   1   flags: 0x01 its issuer may sign device certificates
    7   1   the mark's glyph (MARK_GLYPHS; 0 none: the plain network mark)
    8   4   valid from, Unix seconds
    12  4   valid until
    16  3   the mark's color, red, green, blue
    19  1   reserved, 0
    20  32  the node key: it signs the node's requests to other nodes
    52  32  the issuer key: it signs the domain's device certificates
    84  D   the domain, lowercase
    84+D 64 Ed25519 signature by a root key of NODE_LABEL + bytes before it

The directory (Directory) keeps the node certificates it has checked, each
against its own domain's root keys alone (from the list of networks):
roots are never pooled, so one network's keys can never vouch for
another's node.

Requests between nodes are signed by the sender's node key over the
method, the receiving domain, the path, a time, a one-use nonce and the
body's SHA-256 (sign_request, verify_request). The receiver checks the
sender's certificate, the time window and the nonce, and takes the
sender's domain from the certificate, never from the body.

Remote players are kept locally under a local ID of their own
(RemoteAccounts): every store that keys on a 32-hex player ID (friends,
blocks, bans, reports) works for them unchanged, and a remote node can
never pick an ID that lands on a local player.

Standard library only (and ed25519.py, identity.py).

SPDX-FileCopyrightText: 2026 The Chupathingy contributors
SPDX-FileCopyrightText: 2026 Milenko x Horrible Dev
SPDX-License-Identifier: MIT
"""

import hashlib
import re
import secrets
import struct
import threading
import time

import ed25519
import identity

NODE_MAGIC = b"CNOD"
FORMAT = 1
NODE_LABEL = b"delta node cert v1\n"
REQUEST_LABEL = b"delta node request v1\n"
NODE_HEADER = 84
# (the network marks a game can draw beside a name: an index into its fixed
# set; "delta" is the home network's alone)
MARK_GLYPHS = ("none", "delta", "circle", "square", "diamond", "triangle", "star", "hex")
HOME_GLYPH = 1
# (the one network the Delta mark belongs to, and its test networks under it)
HOME_DOMAIN = "chupathingy.org"
SIGNATURE = 64
FLAG_ISSUER = 0x01
# (a node certificate's validity, at most)
NODE_MOST_DAYS = 120
# (how far a request's time may be from ours, and how long a nonce is kept)
WINDOW = 300
NONCE = re.compile(r"^[0-9a-f]{32}\Z")
SIGNATURE_HEX = re.compile(r"^[0-9a-f]{128}\Z")
TIME = re.compile(r"^[0-9]{1,10}\Z")
PLAYER_ID = re.compile(r"^[0-9a-f]{32}\Z")
LOCAL_ID = re.compile(r"^[0-9A-Za-z_-]{1,64}\Z")
# (lowercase labels of letters, digits and hyphens, at least two of them,
# 4 to 63 characters in all, the last label not all digits)
DOMAIN = re.compile(r"^(?=.{4,63}\Z)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
                    r"(?=[a-z0-9-]*[a-z])[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
NAME_MOST = 20 + 1 + 63


# ---------- names and IDs


def domain_ok(domain) -> bool:
    return isinstance(domain, str) and DOMAIN.match(domain) is not None


def parse_name(text, home: str):
    """(handle, domain) of a name as a player types it ("bob",
    "@bob", "bob:example.net"), or None. No domain is the home one"""
    if not isinstance(text, str):
        return None
    text = text.strip().lower().lstrip("@")
    handle, colon, domain = text.partition(":")
    if not colon:
        domain = home
    if not identity.HANDLE.match(handle) or not domain_ok(domain):
        return None
    return handle, domain


def show_name(handle: str, domain: str, home: str) -> str:
    """the name as a player reads it: ours bare, everyone else's with
    their domain, so a familiar name never hides where it came from"""
    return handle if domain == home else f"{handle}:{domain}"


def qualify(local_id: str, domain: str) -> str:
    if not LOCAL_ID.match(local_id or "") or not domain_ok(domain):
        raise ValueError("not an ID, or not a domain")
    return f"{local_id}:{domain}"


def split_id(text, home: str):
    """(local ID, domain) of a qualified ID, or of a bare one (home's)"""
    if not isinstance(text, str):
        return None
    local, colon, domain = text.partition(":")
    if not colon:
        domain = home
    if not LOCAL_ID.match(local) or not domain_ok(domain):
        return None
    return local, domain


# ---------- CNOD


def node_body(domain: str, flags: int, valid_from: int, valid_until: int, node_key: bytes, issuer_key: bytes,
              glyph: int = 0, color: bytes = b"\xff\xff\xff") -> bytes:
    if not domain_ok(domain) or len(node_key) != 32 or len(issuer_key) != 32 or len(color) != 3 or \
            not 0 < valid_from < valid_until <= 0xFFFFFFFF or not 0 <= flags <= 0xFF or \
            not 0 <= glyph < len(MARK_GLYPHS):
        raise ValueError("not a node certificate's fields")
    raw = domain.encode("ascii")
    return (NODE_MAGIC + bytes((FORMAT, len(raw), flags, glyph)) + struct.pack("<II", valid_from, valid_until) +
            bytes(color) + b"\x00" + node_key + issuer_key + raw)


def sign_node(root_seed: bytes, body: bytes) -> bytes:
    return body + ed25519.sign(root_seed, NODE_LABEL + body)


def parse_node(data: bytes):
    """{"domain", "flags", "valid_from", "valid_until", "node_key",
    "issuer_key", "body", "signature"}, or None"""
    if not isinstance(data, (bytes, bytearray)) or len(data) < NODE_HEADER + SIGNATURE or \
            data[:4] != NODE_MAGIC or data[4] != FORMAT or data[19] != 0:
        return None
    length = data[5]
    if len(data) != NODE_HEADER + length + SIGNATURE:
        return None
    try:
        domain = bytes(data[NODE_HEADER:NODE_HEADER + length]).decode("ascii")
    except UnicodeDecodeError:
        return None
    if not domain_ok(domain):
        return None
    valid_from, valid_until = struct.unpack("<II", data[8:16])
    if not valid_from < valid_until:
        return None
    return {"domain": domain, "flags": data[6], "glyph": data[7], "color": bytes(data[16:19]),
            "valid_from": valid_from, "valid_until": valid_until,
            "node_key": bytes(data[20:52]), "issuer_key": bytes(data[52:84]),
            "body": bytes(data[:NODE_HEADER + length]), "signature": bytes(data[NODE_HEADER + length:])}


def check_node(fields, roots, now: int, domain: str = None) -> str:
    """why a node certificate is not one to trust now (for domain, if
    given), or "" """
    if not fields:
        return "not a node certificate"
    if domain is not None and fields["domain"] != domain:
        return "for another domain"
    if not any(ed25519.verify(root, NODE_LABEL + fields["body"], fields["signature"]) for root in roots):
        return "not signed by a root key"
    if identity.small_order(fields["node_key"]) or identity.small_order(fields["issuer_key"]):
        return "a weak key"
    if fields["glyph"] >= len(MARK_GLYPHS):
        return "a mark this node doesn't know"
    if fields["glyph"] == HOME_GLYPH and not (fields["domain"] == HOME_DOMAIN or
                                              fields["domain"].endswith("." + HOME_DOMAIN)):
        return "the Delta mark on another network"
    if fields["node_key"] == fields["issuer_key"]:
        return "the node key and the issuer key are one key"
    if fields["valid_until"] - fields["valid_from"] > NODE_MOST_DAYS * 86400:
        return "valid too long"
    if now + identity.GRACE < fields["valid_from"]:
        return "not valid yet"
    if now >= fields["valid_until"] + identity.GRACE:
        return "expired"
    return ""


class Directory:
    """the nodes this node knows: networks is {domain: [its root keys]}
    (the list of networks, plus local additions); a node certificate is
    checked against its own domain's keys alone"""

    def __init__(self, networks, clock=time.time):
        self.networks = {domain: [bytes(root) for root in keys] for domain, keys in networks.items()}
        self.clock = clock
        self.nodes = {}
        self.blocked = set()
        self.lock = threading.Lock()

    def roots_for(self, domain: str) -> list:
        return self.networks.get(domain, [])

    def add(self, data: bytes, domain: str = None) -> str:
        """a node certificate taken: its domain, or ValueError with why"""
        fields = parse_node(data)
        if not fields:
            raise ValueError("not a node certificate")
        if fields["domain"] in self.blocked:
            raise ValueError("a network this node doesn't federate with")
        if not self.roots_for(fields["domain"]):
            raise ValueError("a network this node doesn't list")
        why = check_node(fields, self.roots_for(fields["domain"]), int(self.clock()), domain)
        if why:
            raise ValueError(why)
        with self.lock:
            self.nodes[fields["domain"]] = fields
        return fields["domain"]

    def node(self, domain: str):
        """a known node's certificate fields, still valid now, or None"""
        with self.lock:
            fields = self.nodes.get(domain)
        if not fields or domain in self.blocked:
            return None
        if check_node(fields, self.roots_for(domain), int(self.clock()), domain):
            return None
        return fields

    def block(self, domain: str):
        """defederate: this node takes nothing from that network any more"""
        with self.lock:
            self.blocked.add(domain)
            self.nodes.pop(domain, None)


# ---------- signed requests between nodes


def body_digest(body: bytes) -> str:
    return hashlib.sha256(body or b"").hexdigest()


def request_message(method: str, audience: str, target: str, when: str, nonce: str, body: bytes) -> bytes:
    return REQUEST_LABEL + "\n".join((method.upper(), audience, target, when, nonce, body_digest(body))).encode("utf-8")


def sign_request(node_seed: bytes, domain: str, method: str, audience: str, target: str, body: bytes = b"",
                 now: int = None) -> dict:
    """the headers of a request from domain's node to audience's"""
    when = str(int(time.time() if now is None else now))
    nonce = secrets.token_hex(16)
    signature = ed25519.sign(node_seed, request_message(method, audience, target, when, nonce, body))
    return {"Delta-Node": domain, "Delta-Date": when, "Delta-Nonce": nonce, "Delta-Signature": signature.hex()}


class Nonces:
    """the nonces seen inside the window: one use each"""

    def __init__(self, clock=time.time):
        self.clock = clock
        self.seen = {}
        self.lock = threading.Lock()

    def take(self, domain: str, nonce: str) -> bool:
        now = self.clock()
        with self.lock:
            for key in [key for key, when in self.seen.items() if when < now - 2 * WINDOW]:
                del self.seen[key]
            if (domain, nonce) in self.seen:
                return False
            self.seen[(domain, nonce)] = now
            return True


class Unsigned(Exception):
    """a node request that doesn't check: its words"""


def verify_request(headers, method: str, audience: str, target: str, body: bytes, directory: Directory,
                   nonces: Nonces, now: int = None) -> str:
    """the sending node's domain, or Unsigned with why. audience is our own
    domain: a request signed for another node is refused"""
    get = headers.get
    domain = (get("Delta-Node") or "").strip().lower()
    when = get("Delta-Date") or ""
    nonce = get("Delta-Nonce") or ""
    signature = get("Delta-Signature") or ""
    if not domain_ok(domain) or not TIME.match(when) or not NONCE.match(nonce) or not SIGNATURE_HEX.match(signature):
        raise Unsigned("not a signed node request")
    now = int(time.time() if now is None else now)
    if abs(now - int(when)) > WINDOW:
        raise Unsigned("the request's time is too far from ours")
    fields = directory.node(domain)
    if not fields:
        raise Unsigned("a node this node doesn't know")
    if not ed25519.verify(fields["node_key"], request_message(method, audience, target, when, nonce, body),
                          bytes.fromhex(signature)):
        raise Unsigned("the signature doesn't check")
    if not nonces.take(domain, nonce):
        raise Unsigned("a request seen before")
    return domain


# ---------- remote players under local IDs


class RemoteAccounts:
    """remote players as this node keeps them: each (domain, their ID) has
    a local ID of our own making, a random 32-hex ID like a local
    player's, so the stores that key on player IDs take them unchanged"""

    def __init__(self, database, lock, clock=time.time):
        self.database = database
        self.lock = lock
        self.clock = clock
        with self.lock:
            self.database.execute("""CREATE TABLE IF NOT EXISTS remote_accounts (
                local_id TEXT PRIMARY KEY, domain TEXT NOT NULL, remote_id TEXT NOT NULL, handle TEXT NOT NULL,
                first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL, UNIQUE (domain, remote_id))""")
            self.database.execute("CREATE INDEX IF NOT EXISTS remote_accounts_handle ON remote_accounts (domain, handle)")
            self.database.commit()

    def local_for(self, domain: str, remote_id: str, handle: str, taken=lambda local_id: False) -> str:
        """the local ID of a remote player, made the first time (taken says
        whether a local ID is already a local player's)"""
        if not domain_ok(domain) or not PLAYER_ID.match(remote_id or "") or not identity.HANDLE.match(handle or ""):
            raise ValueError("not a remote player")
        now = int(self.clock())
        with self.lock:
            row = self.database.execute("SELECT local_id FROM remote_accounts WHERE domain = ? AND remote_id = ?",
                                        (domain, remote_id)).fetchone()
            if row:
                self.database.execute("UPDATE remote_accounts SET handle = ?, last_seen = ? WHERE local_id = ?",
                                      (handle, now, row[0]))
                self.database.commit()
                return row[0]
            while True:
                local_id = secrets.token_hex(16)
                if not taken(local_id) and not self.database.execute(
                        "SELECT 1 FROM remote_accounts WHERE local_id = ?", (local_id,)).fetchone():
                    break
            self.database.execute("INSERT INTO remote_accounts VALUES (?, ?, ?, ?, ?, ?)",
                                  (local_id, domain, remote_id, handle, now, now))
            self.database.commit()
            return local_id

    def find(self, domain: str, handle: str):
        """the local ID last seen with handle on domain, or None (never
        made here: a lookup alone tells a remote node nothing new)"""
        with self.lock:
            row = self.database.execute("SELECT local_id FROM remote_accounts WHERE domain = ? AND handle = ? "
                                        "ORDER BY last_seen DESC LIMIT 1", (domain, handle)).fetchone()
        return row[0] if row else None

    def find_remote(self, domain: str, remote_id: str):
        with self.lock:
            row = self.database.execute("SELECT local_id FROM remote_accounts WHERE domain = ? AND remote_id = ?",
                                        (domain, remote_id)).fetchone()
        return row[0] if row else None

    def origin(self, local_id: str):
        """{"domain", "remote_id", "handle"} of a remote player's local ID,
        or None for one of ours"""
        with self.lock:
            row = self.database.execute("SELECT domain, remote_id, handle FROM remote_accounts WHERE local_id = ?",
                                        (local_id,)).fetchone()
        return {"domain": row[0], "remote_id": row[1], "handle": row[2]} if row else None
