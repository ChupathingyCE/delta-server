"""Matchmaking (the node's /v1/match, with matchmaking.enabled): pick a
playlist, wait in its queue alone or with your party, and the node puts a
game together on a dedicated server of the matchmaking pool.

The pool: dedicated servers in matchmaking mode (the game's
HALO_DEDICATED_MATCHMAKING) that the node's operator put in the pool
(matchmaking.pool_file: each server's ID and its token). A server can't
put itself in: one outside the pool that says it is in matchmaking mode is
left alone. Pool servers are listed nowhere. Each one polls the node
(POST /v1/match/server, delta_node.py) with its status's "match" member,
idle until the node gives it a match; the answer carries the reservation
("match"), a cancel ("match_cancel") or the receipt of a result
("match_done"). (A network that runs Delta Control carries the same
members on its control poll instead: server_polled and answer_for are the
whole interface.)

    POST /v1/match {"action": "" | "search" | "cancel" | "joined" | "failed",
                    "playlist"?, "players"? (1-4), "regions"?, "match"?,
                    "has"? (the map sets the copy has)}
        from the game, as /v1/party (a profile's copy, or a guest's: a copy
        linked to no profile) -> {"state": idle | searching | found |
        no_game, "playlists", "search"?, "found"?, "poll_seconds"}
    GET  /v1/match[?title=halo2][&has=xbox,ce] -> {"playlists", "ticket_key"}

Titles: every playlist is one title's (its "title", titles.py; none is
Halo 1's), and each title has its own list: a copy is shown only its own
title's playlists (the "title" its POST says, as /v1/party's; the GET's
?title=; a copy that says none is Halo 1's, as every build before titles),
searches only those ("title" refused otherwise), and a party searches only
when every member last said the playlist's title. No match mixes titles:
a match is one playlist's. A pool server is offered only the playlists it
names, and the IDs are the same across titles, so a Halo 2 server named
h2_team_slayer is never given another title's match.

Map sets: a playlist's entry may need a set of maps past the Xbox's
("needs": "ce", Custom Edition's stock maps). The game says the sets it has
("has": ["xbox", "ce"]: sets, never map names; a copy that never said is
taken for the Xbox's maps alone). An entry is played only when every
player of the match has its set; a search for a playlist none of whose
entries the party can play is refused ("needs_maps"), and a playlist whose
every entry needs a set lists them ("needs": the game hides it when it has
none of them). A playlist may need a set as a whole (its own "needs": Big
Team), whatever its entries need. Memory only, like the queue.

Halo 2's and Halo 3's sets are the files a copy plays ("mcc", "xbox",
"xbox360": file_sets.py's), one a copy: each title's playlists need one
(MCC's, or the Xbox's for Halo 2, the Xbox 360's for Halo 3), and each
set's playlists have their own IDs (h2x_, h3x_), so a pool server plays
one set's. Their maps are only those the set has: the Xbox disc's twelve
for Halo 2, the Xbox 360 disc's eleven for Halo 3 (no map pack's). A pool
server that says its set ("files" in its status: newer servers) is never
given a playlist that needs another set, whatever IDs it names.

The 360's shape (Halo 3's hopper format, game/multiplayer_game_hopper.cpp
in the H3 original: a hopper's category and type, ranked or social, its
party sizes and veto; each game-set entry's minimum player count and its
"optional" flag, left out of the pick after a veto): a playlist may say
its "category" ("ranked" or "social", shown to the game as is), and an
entry its "min_players" (the game's players and bots together: an entry
needing more is not picked for a smaller match; when none fits, those that
need the fewest) and "skip_after_veto" (kept for veto, #4166: nothing
reads it until then). Veto itself isn't built.

A copy shown its playlists (a POST that says "has", or the GET's ?has=)
is not shown one that needs only sets it hasn't got: the game keeps at
most 8 of a title's playlists, and one it can't play would push out one
it can.

Gates: a playlist that says "gate" is left out unless the node turns that
gate on (matchmaking.gates; "file_sets": the Xbox and Xbox 360 sets'
playlists), so it is neither shown nor searched until then.

Standing (Matchmaking.standing, a callable the node may set): a member
with an open play, matchmaking or lock ban can't search ("banned"), and a
playlist that says "ranked": true takes only profiles in good standing
("standing": a Delta profile, a confirmed email, two-step sign-in, no open
ban). The rest stay open to guests. With none set nothing is checked.

Queue: one ticket a party (or a solo player). The party's leader searches
and cancels; its members see the same state and get their own match
tickets. A ticket whose leader has not asked for LEADER_SILENT seconds is
dropped; after SEARCH_LIMIT seconds the search ends with "no_game".

Grouping, every TICK seconds a playlist, oldest ticket first: tickets whose
region estimates fit (optional), whole parties, teams within one player of
each other; started when full, or at the playlist's least once the oldest
waited START_AT_LEAST seconds.

Bots: once the oldest ticket waited the playlist's "bots_after" seconds
(BOTS_AFTER when it says none; 0: never), and a pool server that plays the
playlist can add bots (its status's "bots": true), the match starts with
whoever is searching. Short of the playlist's least, it is a short match:
the server adds BOTS_PER_PLAYER bots for each of its players at most, the
whole game never past the playlist's most ("bots" in the reservation; its
"min_players" then 1), and only such a server is given it. Teams may then
be uneven (the bots even them). An older server never says "bots", so it is
never given a short match. A match already formed takes no one later: a
player who searches after it formed goes into the next one.

A formed match is offered to an idle pool server that plays its playlist
and polled within SERVER_SILENT seconds. Not taken in OFFER_WAIT seconds, or
refused: the next server. A server that stops polling while it holds a match
is gone: the match is cancelled and its players go back in at the front of
the queue with the time they had, marked with nothing. So do the others when
a player can't reach the server ("failed", kept on their row and counted:
past FAILED_MOST an hour it cancels nothing) or cancels after they were
shown the game found (a dodge, kept on their row). A match no server took in
LOOKING_LIMIT goes back in too. A match is given a server only while every
one of its machines asked within MEMBER_FRESH seconds, and it is kept
(match_games, match_players) only once a server took it.

Match tickets (CMTK, format 1, 128 bytes, little-endian), one a machine:

    0   4   magic "CMTK"
    4   1   format, 1
    5   1   players on the machine, 1-4
    6   1   team: 0 red, 1 blue, 255 none
    7   1   slot: the machine's place in the reservation, 0-15
    8   4   issued, Unix seconds
    12  4   expires
    16  16  match ID
    32  8   server ID (its 16 hex digits after "s")
    40  16  account: the profile's player ID, or the copy's own ID (a guest)
    56  8   key ID: the first 8 bytes of SHA-256 of the ticket key
    64  64  Ed25519 signature by the ticket key of TICKET_LABEL + bytes 0-63

Every match a server took is kept (match_games, match_players in the
node's database) with its players by account (a profile's player ID, or a guest
copy's ID; never an address), playlist, teams, scores, and whether each one
arrived, quit, dodged, said they couldn't reach the server, or never showed
(only as the server says: it waited the whole time for them), so that
ratings can be worked out later. Nothing is rated here.

Limits: REQUESTS_PER_MINUTE a member key; REQUESTS_PER_ADDRESS an hour and
MEMBERS_PER_ADDRESS new member keys an hour from one address (counted by a
salted hash of its rate key, in memory only), and TICKETS_PER_ADDRESS
searching at once.

Standard library only (and ed25519.py).

SPDX-FileCopyrightText: 2026 The Chupathingy contributors
SPDX-FileCopyrightText: 2026 Milenko x Horrible Dev
SPDX-License-Identifier: MIT
"""

import hashlib
import json
import random
import re
import secrets
import struct
import threading
import time
from pathlib import Path

import ed25519
import titles

PLAYLISTS_FILE = Path(__file__).resolve().parent / "matchmaking" / "playlists.json"
TICK = 2
LEADER_SILENT = 20
SEARCH_LIMIT = 600
NO_GAME_SHOWN = 120  # "no_game" answered this long after a search ended
START_AT_LEAST = 60
# a playlist's wait before a match starts with bots (its "bots_after")
BOTS_AFTER = 25
# a short match: the most bots for each of its players
BOTS_PER_PLAYER = 3
OFFER_WAIT = 10
SERVER_SILENT = 15
TICKET_LIFETIME = 120
# a found game's ticket made again on a poll this long before it runs out
# (while the match is on and the player is in it: one who dropped comes back)
TICKET_RENEW = 40
POLL_SECONDS = 3
REQUESTS_PER_MINUTE = 40
# (one address: a LAN party or players behind one NAT, each polling every
# 3 s while searching or playing, about 1200 an hour)
REQUESTS_PER_ADDRESS = 8000  # an hour
MEMBERS_PER_ADDRESS = 24  # new member keys an hour
TICKETS_PER_ADDRESS = 8  # searching at once
# a formed match is given a server only while every machine of it asked
# this recently; one silent LEADER_SILENT puts the rest back in the queue
MEMBER_FRESH = 10
# a formed match with no server this long: its players back in the queue
LOOKING_LIMIT = 60
# "failed" (a player couldn't reach the server) cancels the match at most
# this many times an hour a member; past that it is only kept on the row
FAILED_MOST = 2
# a member who stopped asking: forgotten this long after
FORGET_AFTER = 600
# the pool read again from match_pool this often (a row an admin added or
# took out by hand counts too)
POOL_READ = 10
# region estimates: others join the oldest ticket's best region within
# REGION_START ms, REGION_GROWTH more each REGION_STEP seconds waited, and
# anywhere after REGION_ANY seconds
REGION_START = 120
REGION_GROWTH = 40
REGION_STEP = 30
REGION_ANY = 120
# a ticket kept apart from one its players avoid (apart) for this many
# seconds of the oldest ticket's search, then not
AVOID_FOR = 120
MOST_SLOTS = 16
MOST_TICKETS = 20000
TICKET_LABEL = b"delta match ticket v1\n"
TICKET_MAGIC = b"CMTK"
TICKET_SIZE = 128
ACTIONS = ("", "search", "cancel", "joined", "failed")
STATES = ("idle", "reserved", "waiting", "playing", "done")
HEX32 = re.compile(r"^[0-9a-f]{32}\Z")
PLAYLIST_ID = re.compile(r"^[a-z0-9_]{1,32}\Z")
MAP_SET = re.compile(r"^[a-z0-9_]{1,16}\Z")
MOST_SETS = 8
CATEGORIES = ("ranked", "social")
NO_SETS = frozenset()
REGION = re.compile(r"^[a-z]{2,3}\Z")
INVITE = re.compile(r"^(?:[0-9a-f]{64}|[0-9a-f]{44})\Z")
SERVER_ID = re.compile(r"^s[0-9a-f]{16}\Z")
REASON = re.compile(r"^[a-z_]{1,32}\Z")
KINDS = ("profile", "guest")


class Refused(Exception):
    """(HTTP status, words, reason)"""

    def __init__(self, status: int, message: str, reason: str):
        super().__init__(message)
        self.status = status
        self.message = message
        self.reason = reason


def tables(database):
    database.executescript("""
        CREATE TABLE IF NOT EXISTS match_games (
            id TEXT PRIMARY KEY, playlist TEXT NOT NULL, map TEXT NOT NULL, game_type TEXT NOT NULL,
            server_id TEXT NOT NULL DEFAULT '', created INTEGER NOT NULL, started INTEGER, ended INTEGER,
            state TEXT NOT NULL, reason TEXT NOT NULL DEFAULT '', team_scores TEXT, seconds INTEGER);
        CREATE TABLE IF NOT EXISTS match_players (
            match_id TEXT NOT NULL, account TEXT NOT NULL, kind TEXT NOT NULL, party TEXT NOT NULL DEFAULT '',
            slot INTEGER NOT NULL, team INTEGER, players INTEGER NOT NULL DEFAULT 1, arrived INTEGER NOT NULL DEFAULT 0,
            score INTEGER, kills INTEGER, deaths INTEGER, quit INTEGER NOT NULL DEFAULT 0,
            dodged INTEGER NOT NULL DEFAULT 0, no_show INTEGER NOT NULL DEFAULT 0, failed INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (match_id, account));
        CREATE INDEX IF NOT EXISTS match_players_account ON match_players (account);
        CREATE TABLE IF NOT EXISTS match_pool (
            server_id TEXT PRIMARY KEY, added_by TEXT NOT NULL, added INTEGER NOT NULL);
    """)
    # (a database made before the failed column: added)
    columns = {row[1] for row in database.execute("PRAGMA table_info(match_players)")}
    if "failed" not in columns:
        database.execute("ALTER TABLE match_players ADD COLUMN failed INTEGER NOT NULL DEFAULT 0")
    # (each match's title: Halo 1's for every one kept before, titles.py)
    columns = {row[1] for row in database.execute("PRAGMA table_info(match_games)")}
    if "title" not in columns:
        database.execute(f"ALTER TABLE match_games ADD COLUMN title TEXT NOT NULL DEFAULT '{titles.DEFAULT}'")
    database.commit()


def load_playlists(path=PLAYLISTS_FILE, gates=NO_SETS) -> list:
    """the playlists, checked: [{"id", "name", "teams", "min_players",
    "max_players", "largest_party", "needs", "entries", "title"}], an entry
    {"map", "game_type", "weight", "needs" (a map set, "" for none)}. A
    playlist's own "needs" (a map set, "" for none) is one every player must
    have, whichever entry is played. One whose "gate" isn't in gates is
    checked, then left out"""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    playlists = []
    kept = []
    for entry in data["playlists"]:
        playlist = {"id": entry["id"], "name": str(entry["name"]), "teams": int(entry["teams"]),
                    "min_players": int(entry["min_players"]), "max_players": int(entry["max_players"]),
                    "largest_party": int(entry["largest_party"]), "needs": str(entry.get("needs") or ""),
                    "entries": [{"map": e["map"], "game_type": e["game_type"], "weight": max(1, int(e.get("weight", 1))),
                                 "needs": str(e.get("needs") or ""),
                                 # (the 360's: the match's players and bots at least; kept for veto)
                                 "min_players": int(e.get("min_players", 0)),
                                 "skip_after_veto": e.get("skip_after_veto") is True} for e in entry["entries"]],
                    # (the 360's: ranked or social, "" for none)
                    "category": str(entry.get("category") or ""),
                    # (its title, titles.py: Halo 1's when it says none)
                    "title": titles.clean(entry.get("title")),
                    # (seconds before a match starts with bots; 0 never)
                    "bots_after": int(entry.get("bots_after", BOTS_AFTER)),
                    # (ranked: only for profiles in good standing, Matchmaking.standing)
                    "ranked": entry.get("ranked") is True}
        if (not PLAYLIST_ID.match(playlist["id"]) or playlist["teams"] not in (0, 2) or
                not 1 <= playlist["min_players"] <= playlist["max_players"] <= MOST_SLOTS or
                not 1 <= playlist["largest_party"] <= playlist["max_players"] or not playlist["entries"] or
                not 0 <= playlist["bots_after"] <= SEARCH_LIMIT or
                (playlist["needs"] and not MAP_SET.match(playlist["needs"])) or
                any(e["needs"] and not MAP_SET.match(e["needs"]) for e in playlist["entries"]) or
                (playlist["category"] and playlist["category"] not in CATEGORIES) or
                any(not 0 <= e["min_players"] <= playlist["max_players"] for e in playlist["entries"])):
            raise ValueError(f"playlist {entry.get('id')!r}")
        # (one ID, one playlist, across every title: a pool server names
        # the IDs it plays)
        if any(p["id"] == playlist["id"] for p in playlists):
            raise ValueError(f"playlist {entry.get('id')!r} twice")
        gate = entry.get("gate") or ""
        if gate and (not isinstance(gate, str) or not MAP_SET.match(gate)):
            raise ValueError(f"playlist {entry.get('id')!r}")
        playlists.append(playlist)
        if not gate or gate in gates:
            kept.append(playlist)
    return kept


def key_id(public_key: bytes) -> bytes:
    return hashlib.sha256(public_key).digest()[:8]


def make_ticket(seed: bytes, match_id: str, server_id: str, account: str, slot: int, team, players: int,
                issued: int) -> bytes:
    """a machine's match ticket (the layout at the top), signed"""
    body = struct.pack("<4sBBBBII16s8s16s8s", TICKET_MAGIC, 1, players, 255 if team is None else team, slot,
                       issued, issued + TICKET_LIFETIME, bytes.fromhex(match_id), bytes.fromhex(server_id[1:]),
                       bytes.fromhex(account), key_id(ed25519.public_key(seed)))
    return body + ed25519.sign(seed, TICKET_LABEL + body)


def read_ticket(ticket: bytes, public_key: bytes):
    """a ticket's fields if its signature is the key's, else None"""
    if len(ticket) != TICKET_SIZE or ticket[:4] != TICKET_MAGIC or ticket[4] != 1:
        return None
    if not ed25519.verify(public_key, TICKET_LABEL + ticket[:64], ticket[64:]):
        return None
    (_, _, players, team, slot, issued, expires, match_id, server_id, account,
     kid) = struct.unpack("<4sBBBBII16s8s16s8s", ticket[:64])
    return {"players": players, "team": None if team == 255 else team, "slot": slot, "issued": issued,
            "expires": expires, "match": match_id.hex(), "server_id": "s" + server_id.hex(), "account": account.hex(),
            "key_id": kid.hex()}


def clean_int(value, low: int, high: int):
    return value if isinstance(value, int) and not isinstance(value, bool) and low <= value <= high else None


def clean_match(raw):
    """a pool server's status "match", checked (None: not a pool server)"""
    if not isinstance(raw, dict) or raw.get("state") not in STATES:
        return None
    # ("bots": the server adds bots to a short match: newer servers)
    match = {"state": raw["state"], "playlists": [], "bots": raw.get("bots") is True}
    # (the set of files it plays, file_sets.py's: newer Halo 2 and Halo 3 servers)
    if isinstance(raw.get("files"), str) and MAP_SET.match(raw["files"]):
        match["files"] = raw["files"]
    for playlist in raw.get("playlists") if isinstance(raw.get("playlists"), list) else []:
        if isinstance(playlist, str) and PLAYLIST_ID.match(playlist) and len(match["playlists"]) < 16:
            match["playlists"].append(playlist)
    if isinstance(raw.get("id"), str) and HEX32.match(raw["id"]):
        match["id"] = raw["id"]
    if isinstance(raw.get("invite"), str) and INVITE.match(raw["invite"].lower()):
        match["invite"] = raw["invite"].lower()
    arrived = raw.get("arrived")
    if isinstance(arrived, list):
        match["arrived"] = [a for a in arrived[:64] if isinstance(a, str) and HEX32.match(a)]
    refused = raw.get("refused")
    if isinstance(refused, dict) and isinstance(refused.get("id"), str) and HEX32.match(refused["id"]):
        reason = refused.get("reason")
        match["refused"] = {"id": refused["id"],
                            "reason": reason if isinstance(reason, str) and REASON.match(reason) else ""}
    result = raw.get("result")
    if isinstance(result, dict) and isinstance(result.get("id"), str) and HEX32.match(result["id"]):
        clean = {"id": result["id"], "completed": result.get("completed") is True,
                 "seconds": clean_int(result.get("seconds"), 0, 86400) or 0, "team_scores": None, "players": []}
        reason = result.get("reason")
        clean["reason"] = reason if isinstance(reason, str) and REASON.match(reason) else ""
        scores = result.get("team_scores")
        if isinstance(scores, list) and len(scores) == 2 and all(clean_int(s, -10 ** 6, 10 ** 6) is not None for s in scores):
            clean["team_scores"] = scores
        for player in result.get("players") or []:
            if not isinstance(player, dict) or not isinstance(player.get("account"), str) or \
                    not HEX32.match(player["account"]) or len(clean["players"]) >= 64:
                continue
            clean["players"].append({"account": player["account"], "team": clean_int(player.get("team"), 0, 1),
                                     "score": clean_int(player.get("score"), -10 ** 6, 10 ** 6),
                                     "kills": clean_int(player.get("kills"), 0, 10 ** 6),
                                     "deaths": clean_int(player.get("deaths"), 0, 10 ** 6),
                                     "quit": player.get("quit") is True,
                                     # (a reserved player the server never had: "arrived": false; a
                                     # no-show only when the server says it waited the whole time)
                                     "arrived": player.get("arrived") is not False,
                                     "no_show": player.get("no_show") is True and player.get("arrived") is False})
        match["result"] = clean
    return match


def clean_has(raw) -> frozenset:
    """the map sets a copy says it has: a list of set names (anything else,
    or a name that isn't one, left out)"""
    if not isinstance(raw, list):
        return NO_SETS
    return frozenset(s for s in raw[:MOST_SETS] if isinstance(s, str) and MAP_SET.match(s))


def usable(playlist: dict, has) -> list:
    """the playlist's entries whose map set (if any) is in has (none
    without the playlist's own set)"""
    if playlist.get("needs") and playlist["needs"] not in has:
        return []
    return [e for e in playlist["entries"] if not e["needs"] or e["needs"] in has]


def server_plays(server_match: dict, playlist: dict) -> bool:
    """whether a pool server (its status's clean_match) plays the playlist:
    it names it, and a server that says its set of files has the set the
    playlist needs (one that says none: as it names)"""
    if playlist["id"] not in server_match["playlists"]:
        return False
    files = server_match.get("files")
    return not files or not playlist.get("needs") or playlist["needs"] == files


def needs_of(playlist: dict) -> list:
    """the sets one of which a player needs to play the playlist at all
    (none when an entry needs no set; the playlist's own set when it has
    one)"""
    if playlist.get("needs"):
        return [playlist["needs"]]
    if any(not e["needs"] for e in playlist["entries"]):
        return []
    return sorted({e["needs"] for e in playlist["entries"]})


def clean_regions(raw) -> dict:
    """a client's region estimates ({"na": 40}): milliseconds, at most 8"""
    regions = {}
    if isinstance(raw, dict):
        for name, value in raw.items():
            if isinstance(name, str) and REGION.match(name) and clean_int(value, 0, 5000) is not None and len(regions) < 8:
                regions[name] = value
    return regions


def account_of(key: str):
    """(account, kind) of a member key: "p:" a profile, "c:" a guest copy"""
    return key[2:], "profile" if key.startswith("p:") else "guest"


def split_teams(sizes: list, team_cap: int):
    """the tickets' sizes put on two teams, whole, at most team_cap each,
    within one player of each other: a list of 0/1 per ticket, or None"""
    best = None
    count = len(sizes)
    total = sum(sizes)
    for mask in range(1 << max(0, count - 1)):
        # (the first ticket on red: each split looked at once)
        red = sizes[0] + sum(sizes[i] for i in range(1, count) if mask >> (i - 1) & 1) if count else 0
        blue = total - red
        if red > team_cap or blue > team_cap or abs(red - blue) > 1:
            continue
        best = [0] + [0 if mask >> (i - 1) & 1 else 1 for i in range(1, count)]
        break
    return best if count else []


class Matchmaking:
    """the queue, the matches forming and playing, and the pool servers as
    their polls say. party_of(member key) -> None or {"leader" (a member
    key or None), "members" [member keys], "id"}; wake() rouses servers'
    held polls, if the node holds them; apart(member keys, member keys)
    says whether two tickets are kept apart by an avoid list, for the
    first AVOID_FOR seconds of the oldest ticket's search only"""

    def __init__(self, database, database_lock, seed: bytes, playlists=None, clock=time.time,
                 party_of=lambda key: None, wake=lambda: None, log=lambda text: None, apart=lambda ones, others: False):
        self.database = database
        self.database_lock = database_lock
        self.seed = seed
        self.public_key = ed25519.public_key(seed)
        self.playlists = playlists if playlists is not None else load_playlists()
        self.by_id = {playlist["id"]: playlist for playlist in self.playlists}
        self.clock = clock
        self.party_of = party_of
        self.apart = apart
        self.wake = wake
        self.log = log
        # (standing(member, ranked) -> None, or (message, reason) to refuse
        # a search: None checks nothing)
        self.standing = None
        self.lock = threading.RLock()
        self.tickets = {}  # ticket ID -> ticket
        self.of_member = {}  # member key -> ticket ID (searching) or ("match", match ID)
        self.matches = {}  # match ID -> match
        self.servers = {}  # server ID -> {"seen", "match" (its status's)}
        self.cancels = {}  # server ID -> [match IDs to cancel]
        self.done = {}  # server ID -> [match IDs whose result was taken]
        self.notices = {}  # member key -> ("no_game", when)
        self.players = {}  # member key -> local players its copy said (1-4)
        self.has = {}  # member key -> the map sets its copy said (clean_has)
        self.titles = {}  # member key -> the title its copy last said (titles.py)
        self.seen = {}  # member key -> when it last asked
        self.address_of = {}  # member key -> its address's tag (address_tag)
        self.requests = {}  # member key -> [times]
        self.address_requests = {}  # address tag -> [times]
        self.address_members = {}  # address tag -> {member key: when first seen}
        self.failures = {}  # member key -> [times it said "failed" and it counted]
        self.outside = set()  # linked servers in matchmaking mode outside the pool (logged once)
        self.salt = secrets.token_bytes(16)
        self.random = random.Random()
        with self.database_lock:
            tables(self.database)
        self.pool = set()
        self.pool_read = None
        self.read_pool(self.clock())

    # ---------- small things

    def address_tag(self, address_key: str) -> str:
        """an address (its rate key, game_list.rate_key's) as the limits
        count it: a salted hash, kept in memory only"""
        return hashlib.sha256(self.salt + address_key.encode()).hexdigest()[:16]

    def allow(self, key: str, address_key: str = "") -> bool:
        """a request counted, if within REQUESTS_PER_MINUTE (the member
        key's), REQUESTS_PER_ADDRESS and MEMBERS_PER_ADDRESS (its address's)"""
        now = self.clock()
        tag = self.address_tag(address_key) if address_key else ""
        with self.lock:
            times = [t for t in self.requests.get(key, ()) if now - t < 60]
            self.requests[key] = times
            if len(times) >= REQUESTS_PER_MINUTE:
                return False
            if tag:
                hour = [t for t in self.address_requests.get(tag, ()) if now - t < 3600]
                self.address_requests[tag] = hour
                members = {k: t for k, t in self.address_members.get(tag, {}).items() if now - t < 3600}
                self.address_members[tag] = members
                if len(hour) >= REQUESTS_PER_ADDRESS or (key not in members and len(members) >= MEMBERS_PER_ADDRESS):
                    return False
                hour.append(now)
                members.setdefault(key, now)
                self.address_of[key] = tag
            times.append(now)
        return True

    def searching(self, playlist_id: str) -> int:
        with self.lock:
            return sum(t["size"] for t in self.tickets.values() if t["playlist"] == playlist_id)

    def playlists_view(self, title=None, has=NO_SETS) -> list:
        """the playlists as the game is shown them: one title's (title, a
        titles.py key), or every title's (None);
        has (the copy's sets, when it said them): none it can't play"""
        with self.lock:
            views = []
            for p in self.playlists:
                if title is not None and p.get("title", titles.DEFAULT) != title:
                    continue
                if has and needs_of(p) and not set(needs_of(p)) & has:
                    continue
                view = {"id": p["id"], "name": p["name"], "teams": p["teams"], "min_players": p["min_players"],
                        "max_players": p["max_players"], "largest_party": p["largest_party"],
                        "searching": self.searching(p["id"])}
                if needs_of(p):
                    view["needs"] = needs_of(p)
                if p.get("ranked"):
                    view["ranked"] = True
                if p.get("category"):
                    view["category"] = p["category"]
                # (another title's playlist says its title, titles.py)
                if p.get("title", titles.DEFAULT) != titles.DEFAULT:
                    view["title"] = p["title"]
                views.append(view)
            return views

    def sets_of(self, members) -> frozenset:
        """the map sets every one of the members has (one that never said:
        none)"""
        sets = None
        for member in members:
            mine = self.has.get(member, NO_SETS)
            sets = mine if sets is None else sets & mine
        return sets or NO_SETS

    def public_view(self, title=None, has=NO_SETS) -> dict:
        return {"playlists": self.playlists_view(title, has), "ticket_key": self.public_key.hex()}

    def write(self, statement: str, values=()):
        with self.database_lock:
            self.database.execute(statement, values)
            self.database.commit()

    # ---------- the pool: chosen by the node's operator, never by a server

    def set_pool(self, server_id: str, on: bool, handle: str) -> bool:
        """a linked server put in the pool, or taken out (its match, if it
        has one, cancelled): whether anything changed"""
        if not SERVER_ID.match(server_id):
            raise ValueError("server ID")
        with self.lock:
            if on == (server_id in self.pool):
                return False
            with self.database_lock:
                if on:
                    self.database.execute("INSERT OR REPLACE INTO match_pool (server_id, added_by, added) VALUES (?, ?, ?)",
                                          (server_id, handle, int(self.clock())))
                else:
                    self.database.execute("DELETE FROM match_pool WHERE server_id = ?", (server_id,))
                self.database.commit()
            if on:
                self.pool.add(server_id)
                self.outside.discard(server_id)
            else:
                self.pool.discard(server_id)
                mine = next((m for m in self.matches.values() if m.get("server_id") == server_id), None)
                if mine and mine["state"] != "playing":
                    self.end_match(mine, "cancelled", "server_gone", requeue=list(mine["tickets"]))
                # (a match it plays is played to its end and its result
                # taken; it gets no other)
                if not self.playing_on(server_id):
                    self.servers.pop(server_id, None)
        self.wake()
        return True

    def read_pool(self, now: float):
        """the pool as match_pool has it (every POOL_READ seconds): a server
        taken out leaves the pool's state here at once"""
        if self.pool_read is not None and now - self.pool_read < POOL_READ:
            return
        self.pool_read = now
        with self.database_lock:
            pool = {row[0] for row in self.database.execute("SELECT server_id FROM match_pool")}
        for server_id in self.pool - pool:
            if not self.playing_on(server_id):
                self.servers.pop(server_id, None)
        self.outside -= pool
        self.pool = pool

    def playing_on(self, server_id: str) -> bool:
        """whether a match is being played on that server (it stays known
        until the match ends, in the pool or not)"""
        return any(m.get("server_id") == server_id and m["state"] == "playing" for m in self.matches.values())

    def pool_view(self) -> list:
        with self.database_lock:
            rows = self.database.execute("SELECT server_id, added_by, added FROM match_pool ORDER BY added").fetchall()
        with self.lock:
            return [{"server_id": row[0], "added_by": row[1], "added": row[2],
                     "state": (self.servers.get(row[0]) or {}).get("match", {}).get("state", "")} for row in rows]

    # ---------- the game's requests

    def request(self, key: str, body: dict) -> dict:
        """POST /v1/match for a member key ("p:" + player ID, "c:" + copy
        ID): the answer, or Refused"""
        action = body.get("action") or ""
        if action not in ACTIONS:
            raise Refused(400, "Bad request.", "bad")
        players = clean_int(body.get("players"), 1, 4)
        now = self.clock()
        with self.lock:
            self.seen[key] = now
            if players:
                self.players[key] = players
            if "has" in body:
                self.has[key] = clean_has(body.get("has"))
            # (its title on every ask: none is Halo 1's, as every build
            # before titles sends)
            self.titles[key] = titles.clean(body.get("title"))
            if action == "search":
                self.search(key, str(body.get("playlist", "")), clean_regions(body.get("regions")), now)
            elif action == "cancel":
                self.cancel(key, now)
            elif action == "failed":
                self.failed(key, str(body.get("match", "")), now)
            ticket = self.ticket_of(key)
            if ticket and ticket["leader"] == key:
                ticket["polled"] = now
            return self.answer(key, now)

    def ticket_of(self, key: str):
        found = self.of_member.get(key)
        return self.tickets.get(found) if isinstance(found, str) else None

    def match_of(self, key: str):
        found = self.of_member.get(key)
        return self.matches.get(found[1]) if isinstance(found, tuple) else None

    def search(self, key: str, playlist_id: str, regions: dict, now: float):
        playlist = self.by_id.get(playlist_id)
        if not playlist:
            raise Refused(404, "No such playlist.", "playlist")
        title = playlist.get("title", titles.DEFAULT)
        if self.titles.get(key, titles.DEFAULT) != title:
            raise Refused(409, "That playlist is another game's.", "title")
        current = self.ticket_of(key)
        if current and current["playlist"] == playlist_id:
            return
        if self.match_of(key):
            raise Refused(409, "You're in a match already.", "busy")
        party = self.party_of(key)
        if party:
            if party["leader"] != key:
                raise Refused(403, "Only the party's leader can search.", "leader")
            members = list(party["members"])
        else:
            members = [key]
        # (a member in a match: the search waits for it, never pulls it out)
        if any(self.match_of(member) for member in members):
            raise Refused(409, "Someone in your party is in a match.", "busy")
        # (each title its own list: a party plays one title together)
        if any(self.titles.get(member, titles.DEFAULT) != title for member in members):
            raise Refused(409, "Someone in your party is playing another game.", "title")
        size = sum(self.players.get(member, 1) for member in members)
        if size > playlist["largest_party"] or len(members) > MOST_SLOTS:
            raise Refused(409, f"Your party is too big for {playlist['name']}.", "party_size")
        if self.standing is not None:
            for member in members:
                refused = self.standing(member, playlist.get("ranked", False))
                if refused:
                    message = refused[0] if member == key else "Someone in your party can't play this playlist."
                    raise Refused(403, message, refused[1])
        if not usable(playlist, self.sets_of(members)):
            raise Refused(409, "Someone in your party is missing maps for this playlist." if len(members) > 1 else
                          "You're missing maps for this playlist.", "needs_maps")
        if len(self.tickets) >= MOST_TICKETS:
            raise Refused(503, "Matchmaking is busy. Try again soon.", "busy")
        tag = self.address_of.get(key, "")
        if tag and sum(1 for t in self.tickets.values() if t["address"] == tag and t["leader"] != key) >= \
                TICKETS_PER_ADDRESS:
            raise Refused(429, "Too many searches from here. Wait a minute.", "busy")
        for member in members:
            self.drop_member(member)
            self.notices.pop(member, None)
        ticket = {"id": secrets.token_hex(8), "playlist": playlist_id, "leader": key, "members": members,
                  "party": party["id"] if party else "", "size": size, "since": now, "front": False,
                  "polled": now, "regions": regions, "address": tag}
        self.tickets[ticket["id"]] = ticket
        for member in members:
            self.of_member[member] = ticket["id"]

    def drop_member(self, key: str):
        """a member out of whatever ticket they were searching in (the
        ticket dropped: its party searches again as it is)"""
        ticket = self.ticket_of(key)
        if ticket:
            self.drop_ticket(ticket)

    def drop_ticket(self, ticket: dict):
        self.tickets.pop(ticket["id"], None)
        for member in ticket["members"]:
            if self.of_member.get(member) == ticket["id"]:
                del self.of_member[member]

    def cancel(self, key: str, now: float):
        ticket = self.ticket_of(key)
        if ticket:
            if ticket["leader"] != key:
                raise Refused(403, "Only the party's leader can cancel.", "leader")
            self.drop_ticket(ticket)
            return
        match = self.match_of(key)
        if not match or match["state"] == "playing":
            return
        slot = next((s for s in match["slots"] if s["key"] == key), None)
        own = next((t for t in match["tickets"] if key in t["members"]), None)
        if slot and slot["shown"]:
            # (a dodge: they were shown the game found. Kept on their row;
            # their party goes idle, the rest back in at the front)
            self.write("UPDATE match_players SET dodged = 1 WHERE match_id = ? AND account = ?",
                       (match["id"], account_of(key)[0]))
            self.end_match(match, "cancelled", "dodge", requeue=[t for t in match["tickets"] if t is not own])
            return
        # (not shown it yet: a plain cancel of the leader's search, marked
        # with nothing)
        if not own or own["leader"] != key:
            raise Refused(403, "Only the party's leader can cancel.", "leader")
        self.end_match(match, "cancelled", "cancel", requeue=[t for t in match["tickets"] if t is not own])

    def failed(self, key: str, match_id: str, now: float):
        """a player who couldn't reach the server: kept on their row; the
        match cancelled (everyone back in at the front) unless they said so
        FAILED_MOST times this hour already"""
        match = self.match_of(key)
        if not match or match["id"] != match_id or match["state"] != "waiting":
            return
        slot = next((s for s in match["slots"] if s["key"] == key), None)
        if not slot or not slot["shown"]:
            return
        self.write("UPDATE match_players SET failed = 1 WHERE match_id = ? AND account = ?",
                   (match["id"], account_of(key)[0]))
        times = [t for t in self.failures.get(key, ()) if now - t < 3600]
        self.failures[key] = times
        if len(times) >= FAILED_MOST:
            self.log("matchmaking: a player said again they couldn't reach the server: kept, the match goes on")
            return
        times.append(now)
        self.end_match(match, "cancelled", "unreachable", requeue=list(match["tickets"]))

    def answer(self, key: str, now: float) -> dict:
        answer = {"state": "idle", "playlists": self.playlists_view(self.titles.get(key, titles.DEFAULT),
                                                                     self.has.get(key, NO_SETS)),
                  "poll_seconds": POLL_SECONDS}
        ticket = self.ticket_of(key)
        match = self.match_of(key)
        if ticket:
            answer["state"] = "searching"
            answer["search"] = {"playlist": ticket["playlist"], "seconds": int(now - ticket["since"]),
                                "leader": ticket["leader"] == key, "searching": self.searching(ticket["playlist"])}
        elif match:
            slot = next((s for s in match["slots"] if s["key"] == key), None)
            if match["state"] in ("waiting", "playing") and slot and match.get("invite"):
                if now >= slot["issued"] + TICKET_LIFETIME - TICKET_RENEW:
                    # (made again while the match is on: a player who dropped
                    # comes back in with a ticket still good)
                    self.issue(match, slot, int(now))
                slot["shown"] = True
                answer["state"] = "found"
                answer["found"] = {"match": match["id"], "playlist": match["playlist"], "map": match["map"],
                                   "game_type": match["game_type"], "team": slot["team"],
                                   "join": "halo://join/" + match["invite"], "ticket": slot["ticket"].hex(),
                                   "expires": int(slot["issued"]) + TICKET_LIFETIME}
            else:
                first = min(t["since"] for t in match["tickets"])
                answer["state"] = "searching"
                answer["search"] = {"playlist": match["playlist"], "seconds": int(now - first),
                                    "leader": any(t["leader"] == key for t in match["tickets"]),
                                    "searching": self.searching(match["playlist"])}
                if match["state"] == "looking":
                    answer["search"]["server"] = "looking"
        else:
            notice = self.notices.get(key)
            if notice and now - notice[1] < NO_GAME_SHOWN:
                answer["state"] = notice[0]
        return answer

    def issue(self, match: dict, slot: dict, issued: int):
        slot["ticket"] = make_ticket(self.seed, match["id"], match["server_id"], account_of(slot["key"])[0],
                                     slot["slot"], slot["team"], slot["players"], issued)
        slot["issued"] = issued

    # ---------- every TICK seconds (the node's thread; the tests call it)

    def tick(self):
        now = self.clock()
        with self.lock:
            self.expire(now)
            for playlist in self.playlists:
                while self.group(playlist, now):
                    pass
            self.allocate(now)

    def fresh(self, key: str, now: float, within: float, since: float = -10 ** 9) -> bool:
        """whether a member asked within that many seconds (one that never
        asked: as if it had at since)"""
        return now - self.seen.get(key, since) <= within

    def expire(self, now: float):
        self.read_pool(now)
        for ticket in list(self.tickets.values()):
            if now - ticket["polled"] > LEADER_SILENT:
                self.log("matchmaking: a ticket dropped (its leader stopped asking)")
                self.drop_ticket(ticket)
            elif now - ticket["since"] > SEARCH_LIMIT:
                self.drop_ticket(ticket)
                for member in ticket["members"]:
                    self.notices[member] = ("no_game", now)
            else:
                self.reform(ticket)
        for key, notice in list(self.notices.items()):
            if now - notice[1] > NO_GAME_SHOWN:
                del self.notices[key]
        for match in list(self.matches.values()):
            server = self.servers.get(match.get("server_id") or "")
            if match.get("server_id") and (not server or now - server["seen"] > SERVER_SILENT):
                self.log("matchmaking: a pool server stopped answering; its match is cancelled")
                if match["state"] == "playing":
                    self.end_match(match, "failed", "server_gone", requeue=[])
                else:
                    self.end_match(match, "cancelled", "server_gone", requeue=list(match["tickets"]))
            elif match["state"] == "offered" and now - match["offered"] > OFFER_WAIT:
                self.next_server(match)
            elif match["state"] == "looking" and now - min(t["since"] for t in match["tickets"]) > SEARCH_LIMIT:
                # (searched as long as a search goes: no game)
                self.end_match(match, "cancelled", "no_server", requeue=[])
                for slot in match["slots"]:
                    self.notices[slot["key"]] = ("no_game", now)
            elif match["state"] == "looking":
                silent = [t for t in match["tickets"]
                          if any(not self.fresh(m, now, LEADER_SILENT, match["created"]) for m in t["members"])]
                if silent:
                    # (someone stopped asking before a server was found: the
                    # rest back in at the front, the silent ones' tickets out)
                    self.log("matchmaking: a player stopped asking before a server was found")
                    self.end_match(match, "cancelled", "silent", requeue=[t for t in match["tickets"] if t not in silent])
                elif now - match["created"] > LOOKING_LIMIT:
                    self.log("matchmaking: no server for a match in time; its players back in the queue")
                    self.end_match(match, "cancelled", "no_server", requeue=list(match["tickets"]))
        for server_id, server in list(self.servers.items()):
            if now - server["seen"] > 3600:
                del self.servers[server_id]
        self.prune(now)

    def prune(self, now: float):
        """members who stopped asking, and the limits' old counts, forgotten"""
        for key in [k for k, t in self.seen.items() if now - t > FORGET_AFTER and k not in self.of_member]:
            for table in (self.seen, self.players, self.has, self.titles, self.address_of, self.failures):
                table.pop(key, None)
        for key in [k for k, times in self.requests.items() if not times or now - times[-1] >= 60]:
            del self.requests[key]
        for key in [k for k, times in self.failures.items() if not times or now - times[-1] >= 3600]:
            if key not in self.seen:
                del self.failures[key]
        for tag in [t for t, times in self.address_requests.items() if not times or now - times[-1] >= 3600]:
            del self.address_requests[tag]
        for tag, members in list(self.address_members.items()):
            kept = {k: t for k, t in members.items() if now - t < 3600}
            if kept:
                self.address_members[tag] = kept
            else:
                del self.address_members[tag]

    def reform(self, ticket: dict):
        """a party that changed while it searched: its ticket follows it
        (a leader no longer leading drops it)"""
        party = self.party_of(ticket["leader"])
        members = list(party["members"]) if party else [ticket["leader"]]
        if party and party["leader"] != ticket["leader"]:
            self.drop_ticket(ticket)
            return
        if sorted(members) == sorted(ticket["members"]):
            ticket["size"] = sum(self.players.get(m, 1) for m in members)
            return
        size = sum(self.players.get(m, 1) for m in members)
        if size > self.by_id[ticket["playlist"]]["largest_party"] or any(
                self.of_member.get(m) not in (None, ticket["id"]) for m in members):
            self.drop_ticket(ticket)
            return
        for member in ticket["members"]:
            if member not in members and self.of_member.get(member) == ticket["id"]:
                del self.of_member[member]
        for member in members:
            self.of_member[member] = ticket["id"]
        ticket.update(members=members, size=size, party=party["id"] if party else "")

    def fits_region(self, oldest: dict, ticket: dict, now: float) -> bool:
        if not oldest["regions"] or not ticket["regions"]:
            return True
        waited = now - oldest["since"]
        if waited >= REGION_ANY:
            return True
        region = min(oldest["regions"], key=oldest["regions"].get)
        limit = REGION_START + REGION_GROWTH * int(waited // REGION_STEP)
        return ticket["regions"].get(region, 10 ** 6) < limit

    def group(self, playlist: dict, now: float) -> bool:
        """one match formed in the playlist, if its tickets make one"""
        # (a ticket that can play none of its entries now, a member's maps
        # gone since it searched: left waiting, holding no one up)
        queue = sorted((t for t in self.tickets.values()
                        if t["playlist"] == playlist["id"] and usable(playlist, self.sets_of(t["members"]))),
                       key=lambda t: (not t["front"], t["since"]))
        if not queue:
            return False
        oldest = queue[0]
        chosen = []
        total = 0
        sets = None
        cap = playlist["max_players"] // 2 if playlist["teams"] else playlist["max_players"]
        for ticket in queue:
            if not self.fits_region(oldest, ticket, now) or total + ticket["size"] > playlist["max_players"]:
                continue
            if len(chosen) + len(ticket["members"]) > MOST_SLOTS:
                continue
            # (an avoid list holds for a while, never keeping anyone from a game)
            if chosen and now - oldest["since"] < AVOID_FOR and any(self.apart(t["members"], ticket["members"]) for t in chosen):
                continue
            # (an entry every player of the match can play, always)
            mine = self.sets_of(ticket["members"])
            if not usable(playlist, mine if sets is None else sets & mine):
                continue
            trial = chosen + [ticket]
            if playlist["teams"] and split_teams([t["size"] for t in trial], cap) is None and \
                    total + ticket["size"] >= playlist["max_players"]:
                continue
            chosen = trial
            sets = mine if sets is None else sets & mine
            total += ticket["size"]
            if total == playlist["max_players"]:
                break
        if oldest not in chosen:
            return False
        teams = split_teams([t["size"] for t in chosen], cap) if playlist["teams"] else [None] * len(chosen)
        if teams is None and total < playlist["min_players"] and self.bots_now(playlist, oldest, now):
            # (a short match: the bots even the teams)
            teams = self.short_teams(playlist, chosen)
        if teams is None:
            # (no fair split of everyone: the largest fair group that has
            # the oldest ticket, tried by leaving later tickets out)
            for leave in range(len(chosen) - 1, 0, -1):
                trial = chosen[:leave]
                split = split_teams([t["size"] for t in trial], cap)
                if split is not None:
                    chosen, teams = trial, split
                    total = sum(t["size"] for t in chosen)
                    break
            else:
                return False
        full = total == playlist["max_players"]
        if not full and not (total >= playlist["min_players"] and now - oldest["since"] >= START_AT_LEAST):
            if not self.bots_now(playlist, oldest, now):
                return False
        return self.form(playlist, chosen, teams, now)

    def bots_now(self, playlist: dict, oldest: dict, now: float) -> bool:
        """whether the playlist's match starts now with whoever searches,
        bots filling it: its oldest ticket waited its bots_after, and a
        pool server that plays it can add bots"""
        wait = playlist.get("bots_after", BOTS_AFTER)
        if not wait or now - oldest["since"] < wait:
            return False
        return any(server_id in self.pool and now - server["seen"] <= SERVER_SILENT and server["match"].get("bots") and
                   server_plays(server["match"], playlist) for server_id, server in self.servers.items())

    def short_teams(self, playlist: dict, tickets: list):
        """a short match's teams (the bots even them out): whole tickets,
        largest first, each on the smaller team, none past half the
        playlist's most; None when they don't fit"""
        cap = playlist["max_players"] // 2
        sizes = [0, 0]
        teams = [None] * len(tickets)
        for index in sorted(range(len(tickets)), key=lambda i: -tickets[i]["size"]):
            team = 0 if sizes[0] <= sizes[1] else 1
            if sizes[team] + tickets[index]["size"] > cap:
                return None
            teams[index] = team
            sizes[team] += tickets[index]["size"]
        return teams

    def form(self, playlist: dict, tickets: list, teams: list, now: float) -> bool:
        """a match made of the tickets, looking for a server (kept in
        reports.db only once a server takes it: server_polled), on an entry
        every one of its players has the maps of"""
        entries = usable(playlist, self.sets_of([m for t in tickets for m in t["members"]]))
        if not entries:
            return False
        players = sum(t["size"] for t in tickets)
        # (short of the playlist's least: the server adds bots, at most
        # BOTS_PER_PLAYER a player, the game never past its most)
        bots = min(BOTS_PER_PLAYER * players, playlist["max_players"] - players) \
            if players < playlist["min_players"] else 0
        # (the 360's minimum player count: an entry for more than the game
        # will have is not picked; none fits, those needing the fewest)
        least = min(e.get("min_players", 0) for e in entries)
        fits = [e for e in entries if e.get("min_players", 0) <= players + bots] or \
            [e for e in entries if e.get("min_players", 0) == least]
        entry = self.random.choices(fits, weights=[e["weight"] for e in fits])[0]
        match = {"id": secrets.token_hex(16), "playlist": playlist["id"], "map": entry["map"], "bots": bots,
                 "title": playlist.get("title", titles.DEFAULT),
                 "game_type": entry["game_type"], "teams": bool(playlist["teams"]),
                 "min_players": 1 if bots else playlist["min_players"], "tickets": tickets, "slots": [],
                 "state": "looking",
                 "server_id": "", "tried": set(), "created": now, "offered": 0, "invite": "", "kept": False}
        for ticket, team in zip(tickets, teams):
            self.drop_ticket(ticket)
            for member in ticket["members"]:
                match["slots"].append({"key": member, "slot": len(match["slots"]), "team": team,
                                       "players": self.players.get(member, 1), "party": ticket["party"],
                                       "ticket": b"", "issued": 0, "shown": False})
                self.of_member[member] = ("match", match["id"])
        self.matches[match["id"]] = match
        self.log(f"matchmaking: a {playlist['id']} match formed, {len(match['slots'])} machines" +
                 (f", {bots} bots" if bots else ""))
        return True

    def keep(self, match: dict, now: float):
        """a match a server took, kept with its players"""
        if match["kept"]:
            return
        match["kept"] = True
        with self.database_lock:
            self.database.execute("INSERT OR REPLACE INTO match_games (id, playlist, map, game_type, server_id, created, "
                                  "state, title) VALUES (?, ?, ?, ?, ?, ?, 'forming', ?)",
                                  (match["id"], match["playlist"], match["map"], match["game_type"], match["server_id"],
                                   int(now), match.get("title", titles.DEFAULT)))
            for slot in match["slots"]:
                account, kind = account_of(slot["key"])
                self.database.execute("INSERT OR REPLACE INTO match_players (match_id, account, kind, party, slot, team, "
                                      "players) VALUES (?, ?, ?, ?, ?, ?, ?)",
                                      (match["id"], account, kind, slot["party"], slot["slot"], slot["team"],
                                       slot["players"]))
            self.database.commit()

    def free_servers(self, match: dict, now: float) -> list:
        busy = {m["server_id"] for m in self.matches.values() if m.get("server_id")}
        return [server_id for server_id, server in self.servers.items()
                if server_id in self.pool and now - server["seen"] <= SERVER_SILENT and
                server["match"]["state"] == "idle" and match["playlist"] in self.by_id and
                server_plays(server["match"], self.by_id[match["playlist"]]) and
                (not match.get("bots") or server["match"].get("bots")) and
                server_id not in busy and server_id not in match["tried"] and not self.cancels.get(server_id)]

    def allocate(self, now: float):
        for match in sorted(self.matches.values(), key=lambda m: m["created"]):
            if match["state"] != "looking":
                continue
            # (only while every machine of it is still asking: a match of
            # players who went away holds no server)
            if not all(self.fresh(slot["key"], now, MEMBER_FRESH) for slot in match["slots"]):
                continue
            free = self.free_servers(match, now)
            if not free:
                continue
            match["server_id"] = self.random.choice(free)
            match["state"] = "offered"
            match["offered"] = now
            self.wake()

    def next_server(self, match: dict):
        """an offer not taken (refused, or no word in OFFER_WAIT): told to
        let it go, and the match looks for another server"""
        server_id = match["server_id"]
        match["tried"].add(server_id)
        self.cancels.setdefault(server_id, []).append(match["id"])
        match.update(server_id="", state="looking", offered=0)

    def end_match(self, match: dict, state: str, reason: str, requeue: list, result=None):
        """a match over: kept as it ended (if it was kept); its server told
        to let it go (unless the server ended it); the tickets in requeue
        back in at the front with their time, every other member idle. No
        one is marked here: a no-show only by the server's result
        (take_result), a dodge and a failed by cancel and failed"""
        now = self.clock()
        self.matches.pop(match["id"], None)
        if match.get("server_id") and state != "completed" and not result:
            self.cancels.setdefault(match["server_id"], []).append(match["id"])
            self.wake()
        for slot in match["slots"]:
            if self.of_member.get(slot["key"]) == ("match", match["id"]):
                del self.of_member[slot["key"]]
        for ticket in requeue:
            ticket.update(front=True, polled=now)
            members = [m for m in ticket["members"] if m not in self.of_member]
            if not members or ticket["leader"] not in members:
                continue
            ticket["members"] = members
            ticket["size"] = sum(self.players.get(m, 1) for m in members)
            self.tickets[ticket["id"]] = ticket
            for member in members:
                self.of_member[member] = ticket["id"]
        if match.get("kept"):
            self.write("UPDATE match_games SET state = ?, reason = ?, ended = ? WHERE id = ?",
                       (state, reason, int(now), match["id"]))
        self.log(f"matchmaking: a match ended ({state}, {reason})")

    # ---------- the pool servers (their polls call these)

    def server_polled(self, server_id: str, raw_match):
        """a linked server's poll, its status's "match" (clean_match's, or
        None: not in matchmaking mode). A server the admins didn't put in
        the pool is left alone, whatever it says"""
        now = self.clock()
        with self.lock:
            if raw_match is not None and server_id not in self.pool and not self.playing_on(server_id):
                if server_id not in self.outside:
                    self.outside.add(server_id)
                    self.log("matchmaking: a linked server in matchmaking mode is not in the pool: left alone")
                raw_match = None
            if raw_match is None:
                self.servers.pop(server_id, None)
                return
            self.servers[server_id] = {"seen": now, "match": raw_match}
            match_id = raw_match.get("id")
            mine = next((m for m in self.matches.values() if m.get("server_id") == server_id), None)
            refused = raw_match.get("refused")
            if mine and refused and refused["id"] == mine["id"] and mine["state"] == "offered":
                self.log(f"matchmaking: a pool server refused a match ({refused['reason'] or 'no reason'})")
                self.next_server(mine)
                mine = None
            if raw_match["state"] == "done" and "result" in raw_match:
                self.take_result(server_id, raw_match["result"], mine)
                return
            if not mine:
                if match_id and raw_match["state"] in ("reserved", "waiting", "playing") and \
                        match_id not in self.cancels.get(server_id, []):
                    # (a match this node no longer has: let go)
                    self.cancels.setdefault(server_id, []).append(match_id)
                return
            if match_id != mine["id"]:
                return
            if raw_match["state"] in ("reserved", "waiting", "playing") and mine["state"] == "offered":
                mine["state"] = "reserved"
                self.keep(mine, now)
            if raw_match["state"] in ("waiting", "playing") and raw_match.get("invite") and not mine["invite"]:
                mine["invite"] = raw_match["invite"]
                mine["state"] = "waiting"
                for slot in mine["slots"]:
                    self.issue(mine, slot, int(now))
                self.write("UPDATE match_games SET state = 'waiting' WHERE id = ?", (mine["id"],))
            if raw_match.get("arrived"):
                with self.database_lock:
                    for account in raw_match["arrived"]:
                        self.database.execute("UPDATE match_players SET arrived = 1 WHERE match_id = ? AND account = ?",
                                              (mine["id"], account))
                    self.database.commit()
            if raw_match["state"] == "playing" and mine["state"] != "playing":
                mine["state"] = "playing"
                self.write("UPDATE match_games SET state = 'playing', started = ? WHERE id = ?", (int(now), mine["id"]))

    def take_result(self, server_id: str, result: dict, mine):
        """a finished (or failed) match's result: kept, acknowledged
        (match_done), and if no game was played the arrivals go back in at
        the front. No-shows are those the server says it waited the whole
        time for"""
        acknowledged = self.done.setdefault(server_id, [])
        if result["id"] not in acknowledged:
            acknowledged.append(result["id"])
        with self.database_lock:
            row = self.database.execute("SELECT state FROM match_games WHERE id = ? AND server_id = ?",
                                        (result["id"], server_id)).fetchone()
        if not row or row[0] in ("completed", "failed"):
            return
        match = mine if mine and mine["id"] == result["id"] else None
        with self.database_lock:
            self.database.execute("UPDATE match_games SET team_scores = ?, seconds = ? WHERE id = ?",
                                  (json.dumps(result["team_scores"]) if result["team_scores"] else None,
                                   result["seconds"], result["id"]))
            for player in result["players"]:
                if player["arrived"]:
                    self.database.execute("UPDATE match_players SET arrived = 1, score = ?, kills = ?, deaths = ?, "
                                          "quit = ? WHERE match_id = ? AND account = ?",
                                          (player["score"], player["kills"], player["deaths"], int(player["quit"]),
                                           result["id"], player["account"]))
                elif player["no_show"]:
                    self.database.execute("UPDATE match_players SET no_show = 1 WHERE match_id = ? AND account = ? "
                                          "AND arrived = 0 AND dodged = 0", (result["id"], player["account"]))
            self.database.commit()
        if match:
            arrived = {p["account"] for p in result["players"] if p["arrived"]}
            requeue = [] if result["completed"] else [t for t in match["tickets"]
                                                      if account_of(t["leader"])[0] in arrived]
            self.end_match(match, "completed" if result["completed"] else "failed", result["reason"] or
                           ("ended" if result["completed"] else "no_players"), requeue, result=result)
        else:
            self.write("UPDATE match_games SET state = ?, reason = ?, ended = ? WHERE id = ?",
                       ("completed" if result["completed"] else "failed", result["reason"], int(self.clock()),
                        result["id"]))

    def answer_for(self, server_id: str) -> dict:
        """what a pool server's poll answer carries: the match offered to it
        (until its status names it), a cancel, a result's receipt"""
        answer = {}
        with self.lock:
            server = self.servers.get(server_id)
            if server is None:
                return answer
            shown = server["match"].get("id")
            mine = next((m for m in self.matches.values() if m.get("server_id") == server_id), None)
            if mine and mine["state"] == "offered" and shown != mine["id"]:
                # ("now": the node's clock, so that a server whose clock is
                # off checks the tickets' times by the node's)
                answer["match"] = {"id": mine["id"], "playlist": mine["playlist"], "map": mine["map"],
                                   "game_type": mine["game_type"], "teams": mine["teams"],
                                   "min_players": mine["min_players"],
                                   **({"bots": mine["bots"]} if mine.get("bots") else {}),
                                   "expires": int(mine["offered"]) + OFFER_WAIT + 60, "now": int(self.clock()),
                                   "ticket_key": self.public_key.hex(),
                                   "players": [{"account": account_of(s["key"])[0], "slot": s["slot"], "team": s["team"],
                                                "players": s["players"], "kind": account_of(s["key"])[1]}
                                               for s in mine["slots"]]}
            # (a cancel is sent while the server shows the match; one it
            # shows again later is cancelled again: server_polled)
            cancels = [c for c in self.cancels.get(server_id, []) if c == shown]
            if cancels:
                self.cancels[server_id] = cancels
                answer["match_cancel"] = cancels[0]
            else:
                self.cancels.pop(server_id, None)
            acknowledged = self.done.get(server_id) or []
            if acknowledged:
                if shown in acknowledged and server["match"]["state"] == "done":
                    answer["match_done"] = shown
                else:
                    acknowledged.clear()
        return answer

    def due(self, server_id: str) -> bool:
        """whether a held poll should answer now"""
        with self.lock:
            return bool(self.answer_for(server_id))

    def rows(self, match_id: str) -> dict:
        """a match's rows as kept (tests, the admin's look)"""
        with self.database_lock:
            game = self.database.execute("SELECT id, playlist, map, game_type, server_id, state, reason, team_scores, "
                                         "started, ended FROM match_games WHERE id = ?", (match_id,)).fetchone()
            players = self.database.execute("SELECT account, kind, party, slot, team, players, arrived, score, kills, "
                                            "deaths, quit, dodged, no_show, failed FROM match_players WHERE match_id = ? "
                                            "ORDER BY slot", (match_id,)).fetchall()
        names = ("account", "kind", "party", "slot", "team", "players", "arrived", "score", "kills", "deaths", "quit",
                 "dodged", "no_show", "failed")
        return {"game": dict(zip(("id", "playlist", "map", "game_type", "server_id", "state", "reason", "team_scores",
                                  "started", "ended"), game)) if game else None,
                "players": [dict(zip(names, row)) for row in players]}


def load_seed(path: str) -> bytes:
    """the ticket key's seed (64 hex digits), made (0600) if the file is
    missing"""
    import os
    file = Path(path)
    if not file.exists():
        descriptor = os.open(str(file), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "w") as out:
            out.write(secrets.token_bytes(32).hex() + "\n")
    text = file.read_text().strip()
    if not re.fullmatch(r"[0-9a-f]{64}", text):
        raise ValueError(f"{path}: not a key (64 hexadecimal digits)")
    return bytes.fromhex(text)
