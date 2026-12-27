"""Title results: a Halo 2 or Halo 3 game's full results, as its host sends
them when the game ends (POST /v1/title_results; the spec's
title-results.md). The document holds everything the original game sent
to the stats services it had, so later pages can read any of it.

It is kept as it came: one stored document a game and one a player, with
the basics in columns of their own for lookups (the title, map, game type,
when, bots; each player's name, team and main counts). A field this file
does not know is kept, never dropped. Nothing here is read by a page yet.

Who may send: a trusted server with its token ("Authorization: Bearer",
title_results.servers_file), or a host whose game the node's list has from
the same address (its invite is in the document). Its own rate limit, size
caps and checks are below. A game with bots in it is kept, marked as one
(bots), so the boards can leave it out.

The tables live in the node's database and are only added: no older table
is changed. Off unless title_results.enabled.

SPDX-FileCopyrightText: 2026 The Chupathingy contributors
SPDX-FileCopyrightText: 2026 Milenko x Horrible Dev
SPDX-License-Identifier: MIT
"""

import hashlib
import json
import math
import re
import zlib
import sqlite3
import threading
import time

# the document's versions this node takes (registry.json "title_results")
VERSIONS = (1,)
TITLES = ("halo2", "halo3")
MAXIMUM_BODY = 1024 * 1024  # as sent
MAXIMUM_JSON = 4 * 1024 * 1024  # unzipped
MAXIMUM_PLAYERS = 128
MAXIMUM_DEPTH = 12
MAXIMUM_STRING = 1024
MAXIMUM_KEYS = 1024
MAXIMUM_LIST = 100000
MAXIMUM_DURATION = 6 * 3600
LATE_WINDOW = 7 * 86400
CLOCK_SLACK = 300
COUNT_LIMIT = 10 ** 9
# a server's documents: one each INTERVAL seconds, PER_HOUR an hour
INTERVAL = 10
PER_HOUR = 120
GAME_ID = re.compile(r"^[A-Za-z0-9_.:-]{8,64}\Z")
INVITE = re.compile(r"^(?:[0-9a-f]{64}|[0-9a-f]{44})\Z")
# each player's counts kept in columns of their own (the rest stay in the
# player's document)
PLAYER_COUNTS = ("score", "kills", "deaths", "assists", "betrayals", "suicides")


class Refused(Exception):
    """a document refused: (HTTP status, what to tell the host)"""

    def __init__(self, status: int, message: str):
        super().__init__(status, message)
        self.status, self.message = status, message


def tables(database):
    """the tables, added to the node's database (nothing else in it changes)"""
    database.execute(
        "CREATE TABLE IF NOT EXISTS title_results (id INTEGER PRIMARY KEY, title TEXT NOT NULL, server INTEGER NOT NULL, "
        "tier TEXT NOT NULL, game_key TEXT NOT NULL, invite TEXT NOT NULL DEFAULT '', map TEXT NOT NULL DEFAULT '', "
        "gametype TEXT NOT NULL DEFAULT '', engine INTEGER NOT NULL DEFAULT 0, started INTEGER NOT NULL DEFAULT 0, "
        "ended INTEGER NOT NULL DEFAULT 0, duration INTEGER NOT NULL DEFAULT 0, bots INTEGER NOT NULL DEFAULT 0, "
        "players INTEGER NOT NULL DEFAULT 0, version INTEGER NOT NULL, report INTEGER NOT NULL DEFAULT 0, "
        "digest TEXT NOT NULL, received INTEGER NOT NULL, document TEXT NOT NULL, UNIQUE (server, game_key))")
    database.execute("CREATE INDEX IF NOT EXISTS title_results_when ON title_results (title, ended)")
    database.execute("CREATE INDEX IF NOT EXISTS title_results_map ON title_results (title, map)")
    database.execute("CREATE INDEX IF NOT EXISTS title_results_report ON title_results (report)")
    database.execute(
        "CREATE TABLE IF NOT EXISTS title_result_players (result INTEGER NOT NULL, slot INTEGER NOT NULL, "
        "name TEXT NOT NULL, team INTEGER NOT NULL DEFAULT -1, bot INTEGER NOT NULL DEFAULT 0, "
        "score INTEGER NOT NULL DEFAULT 0, kills INTEGER NOT NULL DEFAULT 0, deaths INTEGER NOT NULL DEFAULT 0, "
        "assists INTEGER NOT NULL DEFAULT 0, betrayals INTEGER NOT NULL DEFAULT 0, suicides INTEGER NOT NULL DEFAULT 0, "
        "document TEXT NOT NULL, PRIMARY KEY (result, slot))")
    database.execute("CREATE INDEX IF NOT EXISTS title_result_players_name ON title_result_players (name)")
    database.commit()


# ---------- checking a document

def _walk(value, depth: int, counter: list):
    """the document's shape held to its caps: depth, strings, keys, lists,
    numbers that are numbers (Refused 400 naming the cap)"""
    if depth > MAXIMUM_DEPTH:
        raise Refused(400, "nested too deep")
    if isinstance(value, dict):
        if len(value) > MAXIMUM_KEYS:
            raise Refused(400, "too many keys")
        for key, item in value.items():
            if len(key) > 64:
                raise Refused(400, "a key too long")
            _walk(item, depth + 1, counter)
    elif isinstance(value, list):
        counter[0] += len(value)
        if len(value) > MAXIMUM_LIST or counter[0] > MAXIMUM_LIST * 4:
            raise Refused(400, "a list too long")
        for item in value:
            _walk(item, depth + 1, counter)
    elif isinstance(value, str):
        if len(value) > MAXIMUM_STRING:
            raise Refused(400, "a string too long")
    elif isinstance(value, bool) or value is None:
        pass
    elif isinstance(value, int):
        if abs(value) > 2 ** 53:
            raise Refused(400, "a number too large")
    elif isinstance(value, float):
        if not math.isfinite(value):
            raise Refused(400, "not a number")
    else:
        raise Refused(400, "not JSON")


def _integer(value, name: str, low: int, high: int) -> int:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        raise Refused(400, f"bad {name}")
    return max(low, min(high, int(value)))


def _text(value, name: str, most: int) -> str:
    if not isinstance(value, str):
        raise Refused(400, f"bad {name}")
    return "".join(c for c in value if c >= " " and c != "\x7f")[:most]


def check(body: dict, now: float) -> dict:
    """a document checked (Refused if it can't be taken): {"title",
    "version", "game": the basics, "players": [the basics]}; the document
    itself is kept whole, every field this node does not know too"""
    if not isinstance(body, dict):
        raise Refused(400, "not an object")
    _walk(body, 0, [0])
    version = body.get("version")
    if isinstance(version, bool) or version not in VERSIONS:
        raise Refused(400, "bad version")
    title = body.get("title")
    if title not in TITLES:
        raise Refused(400, "bad title")
    game = body.get("game")
    if not isinstance(game, dict):
        raise Refused(400, "bad game")
    game_id = game.get("id")
    if not isinstance(game_id, str) or not GAME_ID.match(game_id):
        raise Refused(400, "bad game.id")
    invite = game.get("invite", "")
    if invite and (not isinstance(invite, str) or not INVITE.match(invite)):
        raise Refused(400, "bad game.invite")
    ended = _integer(game.get("ended"), "game.ended", 0, 2 ** 40)
    started = _integer(game.get("started", ended), "game.started", 0, 2 ** 40)
    if ended > now + CLOCK_SLACK or ended < now - LATE_WINDOW:
        raise Refused(400, "game.ended is not recent")
    if started > ended or ended - started > MAXIMUM_DURATION:
        raise Refused(400, "bad game.started")
    if game.get("coop") is True:
        raise Refused(422, "co-op games are not kept")
    basics = {"id": game_id, "invite": invite or "", "map": _text(game.get("map", ""), "game.map", 128),
              "gametype": _text(game.get("gametype", ""), "game.gametype", 64),
              "engine": _integer(game.get("engine", 0), "game.engine", 0, 255), "started": started, "ended": ended,
              "duration": ended - started, "bots": False}
    players = body.get("players")
    if not isinstance(players, list) or not players or len(players) > MAXIMUM_PLAYERS:
        raise Refused(400, "bad players")
    lines = []
    for slot, player in enumerate(players):
        if not isinstance(player, dict):
            raise Refused(400, "bad players")
        line = {"slot": slot, "name": _text(player.get("name", ""), "players.name", 32),
                "team": _integer(player.get("team", -1), "players.team", -1, 255),
                "bot": player.get("bot") is True}
        if not line["name"]:
            raise Refused(400, "a player needs a name")
        for key in PLAYER_COUNTS:
            line[key] = _integer(player.get(key, 0), "players." + key, -COUNT_LIMIT, COUNT_LIMIT)
        if line["bot"]:
            basics["bots"] = True
        lines.append(line)
    # (the host's word that bots played, even if none is in the lines: one
    # who left)
    if game.get("bots") is True:
        basics["bots"] = True
    return {"title": title, "version": version, "game": basics, "players": lines}


def read_body(raw: bytes, encoding: str) -> dict:
    """the document's JSON from the body as sent (gzip or not): Refused for
    too much once unzipped (a zip bomb stops at MAXIMUM_JSON), not JSON, or
    not an object"""
    encoding = (encoding or "identity").strip().lower()
    if encoding == "gzip":
        unzip = zlib.decompressobj(16 + zlib.MAX_WBITS)
        try:
            data = unzip.decompress(raw, MAXIMUM_JSON + 1)
            if len(data) > MAXIMUM_JSON or unzip.unconsumed_tail:
                raise Refused(413, "too large unzipped")
            data += unzip.flush()
        except zlib.error:
            raise Refused(400, "not gzip") from None
        if len(data) > MAXIMUM_JSON:
            raise Refused(413, "too large unzipped")
        if not unzip.eof:
            raise Refused(400, "gzip cut short")
    elif encoding == "identity":
        data = raw
    else:
        raise Refused(415, "send application/json, identity or gzip")

    def constant(name):
        raise ValueError("not a number: " + name)

    try:
        body = json.loads(data.decode("utf-8"), parse_constant=constant)
    except RecursionError:
        raise Refused(400, "nested too deep") from None
    except (ValueError, UnicodeDecodeError):
        raise Refused(400, "not JSON") from None
    if not isinstance(body, dict):
        raise Refused(400, "not an object")
    return body


def digest(body: dict) -> str:
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


# ---------- the store

class TitleResults:
    """the documents, in the node's database (its connection and lock)"""

    def __init__(self, database, lock=None, clock=time.time):
        self.database = database
        self.lock = lock or threading.Lock()
        self.clock = clock
        self.sent = {}  # server key -> [times this hour]: memory only
        with self.lock:
            tables(self.database)

    def allow(self, server_key: str) -> int:
        """0 if a server may send one now, else the seconds to wait"""
        now = self.clock()
        with self.lock:
            if len(self.sent) > 1024:
                for key in [k for k, times in self.sent.items() if not times or now - times[-1] >= 3600]:
                    del self.sent[key]
            times = [t for t in self.sent.get(server_key, []) if now - t < 3600]
            self.sent[server_key] = times
            if times and now - times[-1] < INTERVAL:
                return int(INTERVAL - (now - times[-1])) + 1
            if len(times) >= PER_HOUR:
                return int(3600 - (now - times[0])) + 1
            times.append(now)
            return 0

    def keep(self, body: dict, checked: dict, server: int, tier: str, report: int = 0) -> tuple:
        """a checked document kept whole: (its ID, duplicate). The same
        game sent again as it was is a duplicate; changed, Refused 409"""
        game = checked["game"]
        text = json.dumps(body, separators=(",", ":"), ensure_ascii=False)
        signature = digest(body)
        with self.lock:
            row = self.database.execute("SELECT id, digest FROM title_results WHERE server = ? AND game_key = ?",
                                        (server, game["id"])).fetchone()
            if row:
                if row[1] == signature:
                    return row[0], True
                raise Refused(409, "a different document of a game already kept")
            cursor = self.database.execute(
                "INSERT INTO title_results (title, server, tier, game_key, invite, map, gametype, engine, started, ended, "
                "duration, bots, players, version, report, digest, received, document) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (checked["title"], server, tier, game["id"], game["invite"], game["map"], game["gametype"], game["engine"],
                 game["started"], game["ended"], game["duration"], int(game["bots"]), len(checked["players"]),
                 checked["version"], report or 0, signature, int(self.clock()), text))
            result = cursor.lastrowid
            for line, player in zip(checked["players"], body["players"]):
                self.database.execute(
                    "INSERT INTO title_result_players (result, slot, name, team, bot, score, kills, deaths, assists, "
                    "betrayals, suicides, document) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (result, line["slot"], line["name"], line["team"], int(line["bot"]), line["score"], line["kills"],
                     line["deaths"], line["assists"], line["betrayals"], line["suicides"],
                     json.dumps(player, separators=(",", ":"), ensure_ascii=False)))
            self.database.commit()
            return result, False

    def get(self, result: int):
        """a kept game: {"id", "title", ..., "document"} or None"""
        with self.lock:
            row = self.database.execute(
                "SELECT id, title, server, tier, game_key, map, gametype, engine, started, ended, duration, bots, players, "
                "version, report, received, document FROM title_results WHERE id = ?", (result,)).fetchone()
        if not row:
            return None
        keys = ("id", "title", "server", "tier", "game", "map", "gametype", "engine", "started", "ended", "duration",
                "bots", "players", "version", "report", "received")
        found = dict(zip(keys, row[:-1]))
        found["bots"] = bool(found["bots"])
        found["document"] = json.loads(row[-1])
        return found

    def latest(self, title: str = "", limit: int = 20) -> list:
        with self.lock:
            rows = self.database.execute(
                "SELECT id, title, map, gametype, ended, players, bots FROM title_results "
                "WHERE (? = '' OR title = ?) ORDER BY ended DESC, id DESC LIMIT ?", (title, title, limit)).fetchall()
        return [dict(zip(("id", "title", "map", "gametype", "ended", "players", "bots"), row)) for row in rows]
