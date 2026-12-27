"""Grants: what staff give a profile and take back, the prize events, the
free Pro role, and the audit of every change. Off unless grants.enabled:
then each certificate answer carries the profile's grant records
(identity.py's CGRT) and nameplates (CPLT), and Grants.handle answers
/v1/grants/* (staff) and /v1/session/grants (a profile's own) for a node
that has signed-in sessions to give it. Off, no record rides.

A grant (the grants table) gives one thing to one profile:

    unlock  a Halo 3 armor piece (UNLOCKS): the staff chest with its flame
            and Recon by grant only; the pieces Halo 3 gated on
            achievements stay locked for everyone until we track
            achievements, with no grant but an Admin's override
    badge   a profile badge of the granted kind (a badges store the node
            gives: get, grant, revoke, definitions), not one that carries
            a flame
    plate   a nameplate (nameplates.py: Halo 2's level, Halo 3's bar)
    role    the account's roles (ROLES): Pro, free and never sold, for
            testers, contributors and supporters: Halo 3's Pro plate and
            more File Share slots

Each has a reason, a source ("admin:<handle>", "event:<id>"), who gave it,
when, and an end (0: kept until revoked; prizes are kept unless revoked).
A revoked grant stays in the table, marked. Badges and plates are kept by
their own modules too: a grant here gives and takes them there, and one
that runs out is taken back there by sweep().

The game gets the unlocks and roles signed (CGRT, one per title, with the
certificate), so a copy checks them offline and on System Link with the
root keys alone. proof_of() is what they carry.

Who may do what (ROLE_ACTIONS): the caller's role ("player", "support",
"mod" or "admin") is the session's, which the node gives (Grants.handle's
session; the command line acts as an admin). Revoking, revoking an event's
prizes, the Pro role and the override ask for an authenticator code again
(handle's recheck), at most once every RECHECK_SECONDS.

The audit (the audit table) is append-only (a trigger refuses any change)
and kept two years: who, the role they had, what, to whom, the grant before
and after, the reason, and the ticket or report it came from.

Its own database, grants.db in the node's data folder, made and moved on
by the numbered migrations in migrations/grants/ (020 to 029).

    Grants(path, ...)
    Grants.handle(method, path, headers, body, session=None, recheck=None) -> Answer

Standard library only.

SPDX-FileCopyrightText: 2026 The Chupathingy contributors
SPDX-FileCopyrightText: 2026 Milenko x Horrible Dev
SPDX-License-Identifier: MIT
"""

import json
import re
import sqlite3
import threading
import time
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import nameplates

HERE = Path(__file__).resolve().parent
MIGRATIONS = HERE / "migrations" / "grants"
MIGRATION_NUMBERS = range(20, 30)

# every path (contract/paths.json lists them; 1 an ID)
PATHS = (
    "/v1/session/grants", "/v1/grants/catalog", "/v1/grants", "/v1/grants/revoke", "/v1/grants/change",
    "/v1/grants/events", "/v1/grants/events/1", "/v1/grants/events/1/give", "/v1/grants/events/1/revoke",
    "/v1/grants/audit",
)

# Halo 3's armor pieces a grant names (titles.h: 3), as the game's
# armor_unlock_rules.h counts them (the staff chest's key is ours; the
# bits are what the game reads): key -> (CGRT unlock bit, name, rule). "grant": staff
# give it; "achievement": locked until achievements are tracked, an Admin's
# override only. Bits are never reused.
HALO3 = 3
UNLOCKS = {
    HALO3: {
        "staff": (0x00000001, "Staff chest", "grant"),
        "recon": (0x00000002, "Recon", "grant"),
        "security": (0x00000100, "Security", "achievement"),
        "katana": (0x00000200, "Katana", "achievement"),
        "mark_v": (0x00000400, "Mark V", "achievement"),
        "odst": (0x00000800, "ODST", "achievement"),
        "rogue": (0x00001000, "Rogue", "achievement"),
        "scout": (0x00002000, "Scout", "achievement"),
        "scythe": (0x00004000, "Ascetic", "achievement"),
        "predator": (0x00008000, "Commando", "achievement"),
    },
}
# (the account marks that open the staff chest too: identity.py's MARKS,
# the flames; the game checks them on the certificate itself)
STAFF_PIECE = "staff"

# the account's roles (CGRT title 0): key -> (bit, name)
ROLES = {"pro": (0x00000001, "Pro")}
# what Pro gives: Halo 3's Pro plate (nameplates.py's plate 2) when no other
# Halo 3 plate is granted, and this many File Share slots in all
PRO_PLATE = (3, 2)
FILE_SHARE_SLOTS = 24
PRO_FILE_SHARE_SLOTS = 48

KINDS = ("unlock", "badge", "plate", "role")
PRIZE_KINDS = ("unlock", "badge", "plate")
TITLE_NAMES = {0: "Every game", 2: "Halo 2", 3: "Halo 3"}

STAFF_READ = {"own", "read"}
STAFF_GIVE = STAFF_READ | {"grant", "revoke", "change", "event"}
ROLE_ACTIONS = {
    "player": {"own"},
    "support": STAFF_READ,
    "mod": STAFF_GIVE,
    "admin": STAFF_GIVE | {"override", "role", "audit", "event_revoke"},
}
# (what asks for the code again)
RECHECKED = ("revoke", "event_revoke", "override", "role")
RECHECK_SECONDS = 15 * 60

REASON_MOST = 200
NAME_MOST = 60
SOURCE_MOST = 80
DAYS_MOST = 3650
GIVE_MOST = 200
LIST_MOST = 200
BODY_BYTES_MOST = 64 * 1024
AUDIT_KEPT = 2 * 365 * 86400

HANDLE = re.compile(r"@?([a-z0-9_-]{3,20})\Z")
PLAYER_ID = re.compile(r"[0-9a-f]{32}\Z")
BADGE_ID = re.compile(r"[a-z][a-z0-9_]{1,31}\Z")
SOURCE = re.compile(r"[A-Za-z0-9_.:#/ -]{1,80}\Z")


class Refused(Exception):
    """a refusal: status, code, message, details"""

    def __init__(self, status: int, code: str, message: str, details=None):
        super().__init__(message)
        self.status, self.code, self.message, self.details = status, code, message, details or {}

    def body(self) -> dict:
        return {"error": {"code": self.code, "message": self.message, "details": self.details}}


class Answer:
    def __init__(self, status: int, body):
        self.status, self.body = status, body

    def data(self) -> bytes:
        return json.dumps(self.body).encode("utf-8")


def clean_text(value, most: int) -> str:
    return " ".join(str(value or "").split())[:most]


def unlock_of(title: int, key: str):
    """(bit, name, rule) of a piece, or None"""
    return UNLOCKS.get(title, {}).get(key)


def thing_name(kind: str, title: int, value: str, badge_name=None, plate_name=None) -> str:
    """what a grant gives, in words"""
    if kind == "unlock":
        found = unlock_of(title, value)
        return found[1] if found else value
    if kind == "role":
        return ROLES[value][1] if value in ROLES else value
    if kind == "badge":
        return (badge_name(value) if badge_name else "") or value
    if kind == "plate":
        return (plate_name(title, int(value)) if plate_name and value.isdigit() else "") or "Plate " + value
    return value


class Grants:
    def __init__(self, path, clock=time.time, profile_of=None, handle_of=None, marks_of=None, badges=None,
                 plates=None, clan_members=None):
        """profile_of(text) -> (player_id, handle) of a handle or player ID, or
        None; handle_of(player_id) -> handle or ""; marks_of(player_id) ->
        whether it holds a flame (the staff chest's other proof); badges:
        a badges store or None; plates: nameplates.Nameplates; clan_members(tag) ->
        player IDs, or None for no such clan"""
        self.clock = clock
        self.profile_of = profile_of or (lambda text: None)
        self.handle_of = handle_of or (lambda player_id: "")
        self.marks_of = marks_of or (lambda player_id: False)
        self.badges = badges
        self.plates = plates
        self.clan_members = clan_members
        self.lock = threading.RLock()
        self.database = sqlite3.connect(str(path), check_same_thread=False, isolation_level=None)
        self.database.row_factory = sqlite3.Row
        self.database.execute("PRAGMA foreign_keys = ON")
        # (account ID -> when it last gave its code again)
        self.rechecked = {}
        self.migrate()

    # ---------- storage

    def migrate(self) -> int:
        """the numbered migrations not run yet, in order; how many ran"""
        with self.lock:
            self.database.execute("CREATE TABLE IF NOT EXISTS schema_version (number INTEGER PRIMARY KEY, "
                                  "name TEXT NOT NULL, applied INTEGER NOT NULL)")
            done = {row[0] for row in self.database.execute("SELECT number FROM schema_version")}
            ran = 0
            for file in sorted(MIGRATIONS.glob("[0-9][0-9][0-9]_*.sql")):
                number = int(file.name[:3])
                if number in done:
                    continue
                if number not in MIGRATION_NUMBERS:
                    raise RuntimeError(f"{file.name}: grants' migrations are numbered 020 to 029")
                self.database.executescript("BEGIN;\n" + file.read_text() +
                                            f"\nINSERT INTO schema_version VALUES ({number}, '{file.stem}', "
                                            f"{int(self.clock())});\nCOMMIT;")
                ran += 1
            return ran

    def close(self):
        with self.lock:
            self.database.close()

    def audit(self, caller: dict, action: str, reason: str, grant_id=None, event_id=None, player_id: str = "",
              before=None, after=None, source: str = "") -> None:
        self.database.execute(
            "INSERT INTO audit (at, actor, actor_handle, role, action, grant_id, event_id, player_id, before, after, "
            "reason, source) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (int(self.clock()), caller["account_id"], caller["handle"], caller["role"], action, grant_id, event_id,
             player_id, json.dumps(before, sort_keys=True) if before else "",
             json.dumps(after, sort_keys=True) if after else "", reason, source))

    def purge(self) -> int:
        """audit lines older than two years taken out; how many"""
        with self.lock:
            return self.database.execute("DELETE FROM audit WHERE at < ?", (int(self.clock()) - AUDIT_KEPT,)).rowcount

    def forget(self, player_id: str) -> None:
        """a deleted profile's grants (account data, gone with the account);
        the audit keeps its lines"""
        with self.lock:
            self.database.execute("DELETE FROM grants WHERE player_id = ?", (player_id,))

    @staticmethod
    def row(found) -> dict:
        return dict(found) if found else None

    def open_grants(self, player_id: str) -> list:
        """a profile's grants in force now"""
        now = int(self.clock())
        with self.lock:
            rows = self.database.execute("SELECT * FROM grants WHERE player_id = ? AND revoked = 0 AND "
                                         "(expires = 0 OR expires > ?) ORDER BY id", (player_id, now)).fetchall()
        return [dict(row) for row in rows]

    # ---------- what a profile holds

    def proof_of(self, player_id: str) -> list:
        """what its next certificate carries signed (identity.py's
        grants_of): (title, unlocks, roles, expires or 0) a title, the
        soonest end of the grants in it"""
        bits, ends = {}, {}
        for grant in self.open_grants(player_id):
            if grant["kind"] == "unlock":
                found = unlock_of(grant["title"], grant["value"])
                if not found:
                    continue
                unlocks, roles = bits.get(grant["title"], (0, 0))
                bits[grant["title"]] = (unlocks | found[0], roles)
            elif grant["kind"] == "role" and grant["value"] in ROLES:
                unlocks, roles = bits.get(0, (0, 0))
                bits[0] = (unlocks, roles | ROLES[grant["value"]][0])
            else:
                continue
            title = 0 if grant["kind"] == "role" else grant["title"]
            if grant["expires"]:
                ends[title] = min(ends.get(title) or grant["expires"], grant["expires"])
        return [(title, unlocks, roles, ends.get(title, 0)) for title, (unlocks, roles) in sorted(bits.items())]

    def has_role(self, player_id: str, role: str) -> bool:
        return any(grant["kind"] == "role" and grant["value"] == role for grant in self.open_grants(player_id))

    def plates_with_pro(self, player_id: str, plates: list) -> list:
        """a profile's nameplates (nameplates.py's of(): (title, plate,
        expires or 0)) with Pro's plate in Halo 3 when it holds Pro and has
        no other Halo 3 plate"""
        plates = list(plates)
        if any(title == PRO_PLATE[0] for title, _, _ in plates):
            return plates
        pro = [grant for grant in self.open_grants(player_id) if grant["kind"] == "role" and grant["value"] == "pro"]
        if not pro:
            return plates
        return sorted(plates + [(PRO_PLATE[0], PRO_PLATE[1], pro[0]["expires"])])

    def file_share_slots(self, player_id: str) -> int:
        return PRO_FILE_SHARE_SLOTS if self.has_role(player_id, "pro") else FILE_SHARE_SLOTS

    def why(self, grant: dict) -> str:
        """the "why do I have this" line a profile sees: the event's name, or
        that staff gave it (never the reason, which is staff's)"""
        if grant["source"].startswith("event:"):
            with self.lock:
                event = self.database.execute("SELECT name FROM events WHERE id = ?",
                                              (grant["source"][6:],)).fetchone()
            return "Prize: " + event["name"] if event else "Prize"
        return "Given by staff"

    def own(self, player_id: str) -> dict:
        """a profile's own page: its roles, every Halo 3 piece that needs
        something (owned, or what it waits for), its prize badges and plates"""
        held = self.open_grants(player_id)
        by = {(grant["kind"], grant["title"], grant["value"]): grant for grant in held}
        marked = bool(self.marks_of(player_id))
        armor = []
        for title, pieces in UNLOCKS.items():
            for key, (_, name, rule) in pieces.items():
                grant = by.get(("unlock", title, key))
                if grant:
                    state, why = "owned", self.why(grant)
                elif key == STAFF_PIECE and marked:
                    state, why = "owned", "Your flame"
                elif rule == "achievement":
                    state, why = "locked", "Unlocks with achievements, coming soon"
                else:
                    state, why = "locked", "Given by staff or as a prize"
                armor.append({"title": title, "game": TITLE_NAMES[title], "key": key, "name": name, "state": state,
                              "why": why, "ends": grant["expires"] if grant else 0})
        pro = by.get(("role", 0, "pro"))
        badge_name = (lambda badge_id: (self.badges.get(badge_id) or {}).get("name", "")) if self.badges else None
        plate_name = nameplates.plate_name
        return {
            "pro": {"on": bool(pro), "why": self.why(pro) if pro else "", "ends": pro["expires"] if pro else 0,
                    "file_share_slots": PRO_FILE_SHARE_SLOTS if pro else FILE_SHARE_SLOTS},
            "armor": armor,
            "prizes": [{"kind": grant["kind"], "game": TITLE_NAMES.get(grant["title"], "") if grant["title"] else "",
                        "name": thing_name(grant["kind"], grant["title"], grant["value"], badge_name, plate_name),
                        "why": self.why(grant), "since": grant["granted"], "ends": grant["expires"]}
                       for grant in held if grant["kind"] in ("badge", "plate")],
        }

    # ---------- giving and taking back

    def catalog(self) -> dict:
        """what staff may give, for the pickers"""
        badges = []
        if self.badges is not None:
            badges = [{"id": badge["id"], "name": badge["name"]} for badge in self.badges.definitions()
                      if badge.get("kind") == "granted" and badge["id"] not in MARK_BADGE_IDS]
        plates = {}
        if self.plates is not None:
            plates = {str(title): {str(k): v for k, v in names.items() if not (k == 0 or (title == 2 and k == 1))}
                      for title, names in nameplates.PLATES.items()}
        return {"titles": {str(k): v for k, v in TITLE_NAMES.items()},
                "unlocks": {str(title): [{"key": key, "name": name, "rule": rule} for key, (_, name, rule) in pieces.items()]
                            for title, pieces in UNLOCKS.items()},
                "roles": [{"key": key, "name": name} for key, (_, name) in ROLES.items()],
                "badges": badges, "plates": plates, "prize_kinds": list(PRIZE_KINDS),
                "days_most": DAYS_MOST}

    def check_thing(self, kind: str, title, value, caller: dict, override: bool) -> tuple:
        """(title, value) of a thing that can be given, as the caller may, or Refused"""
        if kind not in KINDS:
            raise Refused(400, "bad_kind", "Pick what to give.")
        try:
            title = int(title or 0)
        except (TypeError, ValueError):
            raise Refused(400, "bad_title", "Pick a game.") from None
        value = str(value or "").strip().lower()
        if kind == "unlock":
            found = unlock_of(title, value)
            if not found:
                raise Refused(400, "bad_value", "No such piece.")
            if found[2] == "achievement":
                if not override:
                    raise Refused(409, "locked", "That piece unlocks with achievements.", {"override": True})
                if "override" not in caller["actions"]:
                    raise Refused(403, "role", "Only an Admin can override that.")
        elif kind == "role":
            if title != 0 or value not in ROLES:
                raise Refused(400, "bad_value", "No such role.")
            if "role" not in caller["actions"]:
                raise Refused(403, "role", "Only an Admin can give a role.")
        elif kind == "badge":
            if value in MARK_BADGE_IDS:
                raise Refused(409, "flame", "Flames are given in the admin panel.")
            if title != 0 or not BADGE_ID.match(value) or self.badges is None:
                raise Refused(400, "bad_value", "No such badge.")
            badge = self.badges.get(value)
            if not badge or badge.get("kind") != "granted" or badge.get("status") != "active":
                raise Refused(400, "bad_value", "No such badge.")
        elif kind == "plate":
            plates = nameplates.PLATES if self.plates is not None else {}
            if title not in plates or not value.isdigit() or int(value) not in plates[title] or \
                    int(value) == (1 if title == 2 else 0):
                raise Refused(400, "bad_value", "No such plate.")
        return title, value

    def give(self, caller: dict, player_id: str, kind: str, title: int, value: str, reason: str, days: int,
             source: str, ticket: str = "", event_id=None) -> tuple:
        """(the grant, whether it is new): one open grant of a thing a
        profile, so giving it again is no change"""
        now = int(self.clock())
        expires = now + days * 86400 if days else 0
        with self.lock:
            kept = self.database.execute("SELECT * FROM grants WHERE player_id = ? AND title = ? AND kind = ? AND value = ? "
                                         "AND revoked = 0 AND (expires = 0 OR expires > ?)",
                                         (player_id, title, kind, value, now)).fetchone()
            if kept:
                return dict(kept), False
            self.database.execute("BEGIN IMMEDIATE")
            try:
                # (one that ran out is closed, so the new one can be open)
                self.database.execute("UPDATE grants SET revoked = ?, revoked_by = 'ended', revoke_reason = 'ran out' "
                                      "WHERE player_id = ? AND title = ? AND kind = ? AND value = ? AND revoked = 0",
                                      (now, player_id, title, kind, value))
                cursor = self.database.execute(
                    "INSERT INTO grants (player_id, title, kind, value, reason, source, granted_by, granted, expires) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (player_id, title, kind, value, reason, source, caller["account_id"], now, expires))
                grant = self.row(self.database.execute("SELECT * FROM grants WHERE id = ?", (cursor.lastrowid,)).fetchone())
                if kind == "plate":
                    # (one plate a title: an open one there is replaced)
                    for old in self.database.execute("SELECT * FROM grants WHERE player_id = ? AND title = ? AND kind = 'plate' "
                                                     "AND revoked = 0 AND id != ?", (player_id, title, grant["id"])).fetchall():
                        self.database.execute("UPDATE grants SET revoked = ?, revoked_by = ?, revoke_reason = 'replaced' "
                                              "WHERE id = ?", (now, caller["account_id"], old["id"]))
                        self.audit(caller, "revoke", "replaced", old["id"], event_id, player_id, before=dict(old))
                self.audit(caller, "grant", reason, grant["id"], event_id, player_id, after=grant, source=ticket)
                self.carry(grant, caller)
                self.database.execute("COMMIT")
            except BaseException:
                self.database.execute("ROLLBACK")
                raise
        return grant, True

    def carry(self, grant: dict, caller: dict, taking: bool = False) -> None:
        """a badge or plate given (or taken back) where it is kept"""
        if grant["kind"] == "badge" and self.badges is not None:
            if taking:
                self.badges.revoke(grant["value"], grant["player_id"])
            else:
                self.badges.grant(grant["value"], grant["player_id"], grant["source"])
        elif grant["kind"] == "plate" and self.plates is not None:
            if taking:
                if any(title == grant["title"] and str(plate) == grant["value"]
                       for title, plate, _ in self.plates.of(grant["player_id"])):
                    self.plates.revoke(grant["player_id"], grant["title"])
            else:
                self.plates.grant(grant["player_id"], grant["title"], int(grant["value"]), grant["reason"],
                                  caller["account_id"], grant["expires"])

    def take(self, caller: dict, grant_id: int, reason: str, event_id=None, action: str = "revoke") -> dict:
        now = int(self.clock())
        with self.lock:
            grant = self.row(self.database.execute("SELECT * FROM grants WHERE id = ?", (grant_id,)).fetchone())
            if not grant:
                raise Refused(404, "not_found", "No such grant.")
            if grant["revoked"]:
                raise Refused(409, "revoked", "That grant is already revoked.")
            self.database.execute("BEGIN IMMEDIATE")
            try:
                self.database.execute("UPDATE grants SET revoked = ?, revoked_by = ?, revoke_reason = ? WHERE id = ?",
                                      (now, caller["account_id"], reason, grant_id))
                after = self.row(self.database.execute("SELECT * FROM grants WHERE id = ?", (grant_id,)).fetchone())
                self.audit(caller, action, reason, grant_id, event_id, grant["player_id"], before=grant, after=after)
                self.carry(grant, caller, taking=True)
                self.database.execute("COMMIT")
            except BaseException:
                self.database.execute("ROLLBACK")
                raise
        return after

    def change(self, caller: dict, grant_id: int, days: int, reason: str) -> dict:
        """a grant's end set again: days from now, or 0 for none"""
        now = int(self.clock())
        with self.lock:
            grant = self.row(self.database.execute("SELECT * FROM grants WHERE id = ?", (grant_id,)).fetchone())
            if not grant:
                raise Refused(404, "not_found", "No such grant.")
            if grant["revoked"]:
                raise Refused(409, "revoked", "That grant is revoked.")
            self.database.execute("BEGIN IMMEDIATE")
            try:
                self.database.execute("UPDATE grants SET expires = ?, ended = 0 WHERE id = ?",
                                      (now + days * 86400 if days else 0, grant_id))
                after = self.row(self.database.execute("SELECT * FROM grants WHERE id = ?", (grant_id,)).fetchone())
                self.audit(caller, "change", reason, grant_id, None, grant["player_id"], before=grant, after=after)
                if grant["kind"] == "plate":
                    self.carry(after, caller)
                elif grant["kind"] == "badge" and grant["ended"]:
                    self.carry(after, caller)
                self.database.execute("COMMIT")
            except BaseException:
                self.database.execute("ROLLBACK")
                raise
        return after

    def sweep(self) -> int:
        """badges whose grant ran out taken back (plates end by themselves);
        how many. Each is in the audit, as the system's"""
        now = int(self.clock())
        system = {"account_id": "", "handle": "system", "role": "system"}
        done = 0
        with self.lock:
            rows = self.database.execute("SELECT * FROM grants WHERE kind = 'badge' AND revoked = 0 AND ended = 0 AND "
                                         "expires != 0 AND expires <= ?", (now,)).fetchall()
            for grant in rows:
                self.database.execute("UPDATE grants SET ended = ? WHERE id = ?", (now, grant["id"]))
                self.audit(system, "end", "ran out", grant["id"], None, grant["player_id"], before=dict(grant))
                self.carry(dict(grant), system, taking=True)
                done += 1
        return done

    # ---------- reading for staff

    def shown(self, grant: dict, now: int) -> dict:
        badge_name = (lambda badge_id: (self.badges.get(badge_id) or {}).get("name", "")) if self.badges else None
        plate_name = nameplates.plate_name
        state = ("revoked" if grant["revoked"] and grant["revoked_by"] != "ended" else
                 "ended" if grant["revoked"] or (grant["expires"] and grant["expires"] <= now) else "active")
        return {"id": grant["id"], "player": self.handle_of(grant["player_id"]), "player_id": grant["player_id"],
                "kind": grant["kind"], "title": grant["title"], "game": TITLE_NAMES.get(grant["title"], ""),
                "value": grant["value"],
                "name": thing_name(grant["kind"], grant["title"], grant["value"], badge_name, plate_name),
                "reason": grant["reason"], "source": grant["source"], "why": self.why(grant),
                "by": self.handle_of(grant["granted_by"]), "granted": grant["granted"], "expires": grant["expires"],
                "state": state, "revoked": grant["revoked"], "revoke_reason": grant["revoke_reason"]}

    def of_player(self, player_id: str, everything: bool) -> list:
        with self.lock:
            rows = self.database.execute("SELECT * FROM grants WHERE player_id = ?" + ("" if everything else " AND revoked = 0") +
                                         " ORDER BY id DESC LIMIT ?", (player_id, LIST_MOST)).fetchall()
        now = int(self.clock())
        return [self.shown(dict(row), now) for row in rows]

    def of_prize(self, kind: str, title: int, value: str) -> list:
        now = int(self.clock())
        with self.lock:
            rows = self.database.execute("SELECT * FROM grants WHERE kind = ? AND title = ? AND value = ? AND revoked = 0 "
                                         "AND (expires = 0 OR expires > ?) ORDER BY id DESC LIMIT ?",
                                         (kind, title, value, now, LIST_MOST)).fetchall()
        return [self.shown(dict(row), now) for row in rows]

    def event_view(self, event: dict, holders: bool = False) -> dict:
        badge_name = (lambda badge_id: (self.badges.get(badge_id) or {}).get("name", "")) if self.badges else None
        plate_name = nameplates.plate_name
        with self.lock:
            count = self.database.execute("SELECT COUNT(*) FROM grants WHERE source = ? AND revoked = 0",
                                          ("event:%d" % event["id"],)).fetchone()[0]
        found = {"id": event["id"], "name": event["name"], "kind": event["kind"], "title": event["title"],
                 "game": TITLE_NAMES.get(event["title"], ""), "value": event["value"],
                 "prize": thing_name(event["kind"], event["title"], event["value"], badge_name, plate_name),
                 "reason": event["reason"], "days": event["days"], "by": self.handle_of(event["created_by"]),
                 "created": event["created"], "holders": count}
        if holders:
            now = int(self.clock())
            with self.lock:
                rows = self.database.execute("SELECT * FROM grants WHERE source = ? AND revoked = 0 ORDER BY id",
                                             ("event:%d" % event["id"],)).fetchall()
            found["players"] = [self.shown(dict(row), now) for row in rows]
        return found

    def event(self, event_id: int) -> dict:
        with self.lock:
            found = self.row(self.database.execute("SELECT * FROM events WHERE id = ?", (event_id,)).fetchone())
        if not found:
            raise Refused(404, "not_found", "No such event.")
        return found

    # ---------- the API

    def handle(self, method: str, path: str, headers, body: bytes = b"", session=None, recheck=None) -> Answer:
        """one request under /v1/grants or /v1/session/grants: session is
        {"account_id", "handle", "role"} of a signed-in profile (None for
        anyone else); recheck(account_id, code) -> bool, the authenticator
        code asked again"""
        try:
            return self.route(method.upper(), path, headers, body, session, recheck)
        except Refused as refusal:
            return Answer(refusal.status, refusal.body())

    def route(self, method, path, headers, body, session, recheck) -> Answer:
        parts = urlsplit(path)
        route = parts.path.rstrip("/")
        query = {k: v[0] for k, v in parse_qs(parts.query, keep_blank_values=True).items()}
        if route != "/v1/session/grants" and not route.startswith("/v1/grants"):
            raise Refused(404, "not_found", "Not found.")
        if not session:
            raise Refused(401, "unauthorized", "Sign in.")
        writing = method == "POST"
        if method not in ("GET", "POST"):
            raise Refused(405, "method", "GET or POST.")
        if writing and headers.get("X-Halo") != "1":
            raise Refused(403, "csrf", "Send X-Halo: 1 with a session's writes.")
        caller = {"account_id": session["account_id"], "handle": session.get("handle") or session["account_id"][:8],
                  "role": session.get("role") or "player"}
        caller["actions"] = ROLE_ACTIONS.get(caller["role"], set())
        data = {}
        if writing and body:
            if len(body) > BODY_BYTES_MOST:
                raise Refused(413, "too_large", "That body is too large.")
            try:
                data = json.loads(body.decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                raise Refused(400, "bad_json", "The body is JSON.") from None
            if not isinstance(data, dict):
                raise Refused(400, "bad_json", "The body is a JSON object.")
        self.sweep()

        if route == "/v1/session/grants":
            if method != "GET":
                raise Refused(405, "method", "GET only.")
            return Answer(200, self.own(caller["account_id"]))

        if "read" not in caller["actions"]:
            # (staff paths are no one else's business: as if they weren't there)
            raise Refused(404, "not_found", "Not found.")
        route = route[len("/v1/grants"):] or "/"

        if route == "/catalog" and method == "GET":
            return Answer(200, self.catalog())
        if route == "/" and method == "GET":
            if query.get("player"):
                found = self.find(query["player"])
                return Answer(200, {"player": {"handle": found[1], "id": found[0]},
                                    "grants": self.of_player(found[0], query.get("all") == "1"),
                                    "own": self.own(found[0])})
            if query.get("kind"):
                title, value = self.check_thing(query["kind"], query.get("title", 0), query.get("value", ""),
                                                dict(caller, actions=caller["actions"] | {"override", "role"}), True)
                return Answer(200, {"prize": {"kind": query["kind"], "title": title, "value": value},
                                    "grants": self.of_prize(query["kind"], title, value)})
            raise Refused(400, "bad_query", "Ask by player, or by kind, title and value.")
        if route == "/" and writing:
            self.need(caller, "grant")
            found = self.find(data.get("player", ""))
            override = data.get("override") is True
            title, value = self.check_thing(str(data.get("kind", "")), data.get("title", 0), data.get("value", ""),
                                            caller, override)
            if str(data.get("kind")) == "role":
                self.need_recheck(caller, data, recheck)
            elif override and unlock_of(title, value) and unlock_of(title, value)[2] == "achievement":
                self.need_recheck(caller, data, recheck)
            reason, days, ticket = self.reason(data), self.days(data), self.ticket(data)
            grant, new = self.give(caller, found[0], str(data["kind"]), title, value, reason, days,
                                   "admin:" + caller["handle"], ticket)
            return Answer(201 if new else 200, {"grant": self.shown(grant, int(self.clock())), "new": new})
        if route == "/revoke" and writing:
            self.need(caller, "revoke")
            self.need_recheck(caller, data, recheck)
            grant = self.take(caller, self.number(data.get("id")), self.reason(data))
            return Answer(200, {"grant": self.shown(grant, int(self.clock()))})
        if route == "/change" and writing:
            self.need(caller, "change")
            grant = self.change(caller, self.number(data.get("id")), self.days(data), self.reason(data))
            return Answer(200, {"grant": self.shown(grant, int(self.clock()))})
        if route == "/events" and method == "GET":
            with self.lock:
                rows = self.database.execute("SELECT * FROM events ORDER BY id DESC LIMIT ?", (LIST_MOST,)).fetchall()
            return Answer(200, {"events": [self.event_view(dict(row)) for row in rows]})
        if route == "/events" and writing:
            self.need(caller, "event")
            name = clean_text(data.get("name"), NAME_MOST)
            if len(name) < 3:
                raise Refused(400, "bad_name", "Name the event.")
            kind = str(data.get("kind", ""))
            if kind not in PRIZE_KINDS:
                raise Refused(400, "bad_kind", "A prize is a look, a plate or a badge.")
            title, value = self.check_thing(kind, data.get("title", 0), data.get("value", ""), caller, False)
            reason, days = self.reason(data), self.days(data)
            with self.lock:
                self.database.execute("BEGIN IMMEDIATE")
                try:
                    cursor = self.database.execute(
                        "INSERT INTO events (name, title, kind, value, reason, days, created_by, created) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                        (name, title, kind, value, reason, days, caller["account_id"], int(self.clock())))
                    event = self.event(cursor.lastrowid)
                    self.audit(caller, "event", reason, None, event["id"], after=event)
                    self.database.execute("COMMIT")
                except BaseException:
                    self.database.execute("ROLLBACK")
                    raise
            return Answer(201, {"event": self.event_view(event)})
        match = re.fullmatch(r"/events/(\d{1,9})(/give|/revoke)?", route)
        if match:
            event = self.event(int(match.group(1)))
            if not match.group(2) and method == "GET":
                return Answer(200, {"event": self.event_view(event, holders=True)})
            if match.group(2) == "/give" and writing:
                self.need(caller, "event")
                return Answer(200, self.give_event(caller, event, data))
            if match.group(2) == "/revoke" and writing:
                self.need(caller, "event_revoke")
                self.need_recheck(caller, data, recheck)
                reason = self.reason(data)
                with self.lock:
                    ids = [row[0] for row in self.database.execute("SELECT id FROM grants WHERE source = ? AND revoked = 0",
                                                                   ("event:%d" % event["id"],))]
                for grant_id in ids:
                    self.take(caller, grant_id, reason, event_id=event["id"], action="event_revoke")
                return Answer(200, {"revoked": len(ids), "event": self.event_view(event)})
        if route == "/audit" and method == "GET":
            self.need(caller, "audit")
            where, values = [], []
            if query.get("player"):
                where.append("player_id = ?")
                values.append(self.find(query["player"])[0])
            before = query.get("before", "")
            if before.isdigit():
                where.append("id < ?")
                values.append(int(before))
            with self.lock:
                rows = self.database.execute("SELECT * FROM audit" + (" WHERE " + " AND ".join(where) if where else "") +
                                             " ORDER BY id DESC LIMIT ?", (*values, LIST_MOST)).fetchall()
            return Answer(200, {"audit": [dict(dict(row), player=self.handle_of(row["player_id"]) if row["player_id"] else "",
                                                before=json.loads(row["before"]) if row["before"] else None,
                                                after=json.loads(row["after"]) if row["after"] else None)
                                           for row in rows]})
        raise Refused(404, "not_found", "Not found.")

    def give_event(self, caller: dict, event: dict, data: dict) -> dict:
        """an event's prize given to a list of players (handles, one a line
        or comma) and, or, a clan's members: who got it, who had it, and the
        names that are no one's"""
        names = data.get("players", [])
        if isinstance(names, str):
            names = re.split(r"[\s,]+", names)
        if not isinstance(names, list):
            raise Refused(400, "bad_players", "Players are a list of names.")
        names = [str(name).strip() for name in names if str(name).strip()]
        targets, unknown = [], []
        for name in names:
            found = self.profile_of(name.lstrip("@").lower())
            if found:
                targets.append(found)
            else:
                unknown.append(name[:32])
        clan = str(data.get("clan", "") or "").strip()
        if clan:
            members = self.clan_members(clan) if self.clan_members else None
            if members is None:
                raise Refused(404, "no_clan", "No such clan.")
            targets += [(member, self.handle_of(member)) for member in members]
        seen, unique = set(), []
        for player_id, handle in targets:
            if player_id not in seen:
                seen.add(player_id)
                unique.append((player_id, handle))
        if not unique and not unknown:
            raise Refused(400, "bad_players", "Name at least one player.")
        if len(unique) > GIVE_MOST:
            raise Refused(400, "too_many", f"At most {GIVE_MOST} players at once.")
        given, had = [], []
        for player_id, handle in unique:
            _, new = self.give(caller, player_id, event["kind"], event["title"], event["value"], event["reason"],
                               event["days"], "event:%d" % event["id"], self.ticket(data), event_id=event["id"])
            (given if new else had).append(handle)
        return {"given": given, "had": had, "unknown": unknown, "event": self.event_view(event)}

    # ---------- the checks

    @staticmethod
    def need(caller: dict, action: str) -> None:
        if action not in caller["actions"]:
            raise Refused(403, "role", "Your role can't do that.")

    def need_recheck(self, caller: dict, data: dict, recheck) -> None:
        """the authenticator code again, unless it was given in the last
        RECHECK_SECONDS"""
        now = self.clock()
        if now - self.rechecked.get(caller["account_id"], -RECHECK_SECONDS) < RECHECK_SECONDS:
            return
        if recheck is None or not recheck(caller["account_id"], str(data.get("code", ""))):
            raise Refused(403, "recheck", "Enter the code from your authenticator.", {"code_needed": True})
        self.rechecked[caller["account_id"]] = now

    def find(self, text) -> tuple:
        text = str(text or "").strip().lower()
        match = HANDLE.match(text)
        found = self.profile_of(match.group(1) if match else text) if (match or PLAYER_ID.match(text)) else None
        if not found:
            raise Refused(404, "no_player", "No such player.")
        return found

    @staticmethod
    def reason(data: dict) -> str:
        reason = clean_text(data.get("reason"), REASON_MOST)
        if len(reason) < 3:
            raise Refused(400, "reason", "Say why.")
        return reason

    @staticmethod
    def days(data: dict) -> int:
        days = data.get("days", 0) or 0
        if isinstance(days, bool) or not isinstance(days, int) or not 0 <= days <= DAYS_MOST:
            raise Refused(400, "bad_days", f"A length is 0 (kept) to {DAYS_MOST} days.")
        return days

    @staticmethod
    def ticket(data: dict) -> str:
        ticket = str(data.get("source", "") or "").strip()
        if ticket and not SOURCE.match(ticket):
            raise Refused(400, "bad_source", "A ticket or report is a short reference.")
        return ticket[:SOURCE_MOST]

    @staticmethod
    def number(value) -> int:
        if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
            raise Refused(400, "bad_id", "Which grant?")
        return value


# (the badges that carry a flame: never granted here)
MARK_BADGE_IDS = ("developer", "tester")
