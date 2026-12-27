"""Nameplates: the plate behind a player's name in a title's lobby, granted
by the network (the spec's link.md, "Nameplates").

Halo 2 kept a level byte for each player, its Bungie.net account level,
and drew one of seven plates behind the player's name in the pregame lobby
and matchmaking (1 the plain one everyone had). Halo 3's Xbox 360 roster
drew one of four bars. On Delta the plate is a grant of the network's: an
admin gives a profile a plate in a title (a tester, a contributor, an event
winner, a supporter: cosmetic only), with a reason and an optional end.

The grant reaches the game signed (identity.py's CPLT), with the profile's
device certificate, and lasts no longer than it: a grant taken back stops
at the next refresh. The game's host draws it only for the account the
player proved; anything else shows the plain plate.

    nameplates(player_id, title, plate, reason, granted_by, granted, expires)

One plate a profile a title: a new grant replaces the last. expires 0: no
end. A revoked grant is deleted (grants.py's audit keeps who and when).

SPDX-FileCopyrightText: 2026 The Chupathingy contributors
SPDX-FileCopyrightText: 2026 Milenko x Horrible Dev
SPDX-License-Identifier: MIT
"""

import time

# each title's plates: Delta's title number -> the plates' names, by plate
PLATES = {
    2: {0: "Plain", 1: "Plain", 2: "bungie.net", 3: "bungie.net staff", 4: "Seventh Column", 5: "Stars", 6: "Bungie",
        7: "Stars and Bungie"},
    3: {0: "Plain", 1: "Seventh Column", 2: "Pro", 3: "Bungie"},
}
TITLE_NAMES = {2: "Halo 2", 3: "Halo 3"}
# (a reason's longest)
REASON_MOST = 120


class Refusal(Exception):
    """(status, text) for the admin panel"""


def plate_name(title: int, plate: int) -> str:
    return PLATES.get(title, {}).get(plate, "")


class Nameplates:
    def __init__(self, database, lock, clock=time.time):
        self.database = database
        self.lock = lock
        self.clock = clock
        with self.lock:
            self.database.execute(
                "CREATE TABLE IF NOT EXISTS nameplates (player_id TEXT NOT NULL, title INTEGER NOT NULL, "
                "plate INTEGER NOT NULL, reason TEXT NOT NULL DEFAULT '', granted_by TEXT NOT NULL DEFAULT '', "
                "granted INTEGER NOT NULL, expires INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (player_id, title))")
            self.database.commit()

    @staticmethod
    def _check(title, plate):
        if title not in PLATES:
            raise Refusal(400, "No such title.")
        if plate not in PLATES[title] or plate == (1 if title == 2 else 0):
            raise Refusal(400, "No such plate.")

    def grant(self, player_id: str, title: int, plate: int, reason: str, granted_by: str, expires: int = 0) -> dict:
        """a profile's plate in a title, in place of any it had"""
        self._check(title, plate)
        reason = " ".join(str(reason or "").split())[:REASON_MOST]
        now = int(self.clock())
        if expires and expires <= now:
            raise Refusal(400, "That end is past.")
        with self.lock:
            self.database.execute("INSERT OR REPLACE INTO nameplates (player_id, title, plate, reason, granted_by, granted, "
                                  "expires) VALUES (?, ?, ?, ?, ?, ?, ?)",
                                  (player_id, title, plate, reason, granted_by, now, int(expires or 0)))
            self.database.commit()
        return {"player_id": player_id, "title": title, "plate": plate, "reason": reason, "granted_by": granted_by,
                "granted": now, "expires": int(expires or 0)}

    def revoke(self, player_id: str, title: int) -> bool:
        with self.lock:
            cursor = self.database.execute("DELETE FROM nameplates WHERE player_id = ? AND title = ?", (player_id, title))
            self.database.commit()
        return cursor.rowcount > 0

    def of(self, player_id: str) -> list:
        """a profile's plates now, in title order: (title, plate, expires or 0)
        each (identity.py's plates_of)"""
        now = int(self.clock())
        with self.lock:
            rows = self.database.execute("SELECT title, plate, expires FROM nameplates WHERE player_id = ? AND "
                                         "(expires = 0 OR expires > ?) ORDER BY title", (player_id, now)).fetchall()
        return [(row[0], row[1], row[2]) for row in rows]

    def shown(self, player_id: str) -> list:
        """a profile's plates now, for its player page: the title's and the
        plate's names (never the reason or who gave it)"""
        return [{"title": title, "title_name": TITLE_NAMES.get(title, ""), "plate": plate,
                 "name": plate_name(title, plate)} for title, plate, _ in self.of(player_id)]

    def all(self) -> list:
        """every grant, newest first (the admin panel's)"""
        with self.lock:
            rows = self.database.execute("SELECT player_id, title, plate, reason, granted_by, granted, expires FROM nameplates "
                                         "ORDER BY granted DESC").fetchall()
        now = int(self.clock())
        return [{"player_id": r[0], "title": r[1], "title_name": TITLE_NAMES.get(r[1], ""), "plate": r[2],
                 "name": plate_name(r[1], r[2]), "reason": r[3], "granted_by": r[4], "granted": r[5], "expires": r[6],
                 "expired": bool(r[6] and r[6] <= now)} for r in rows]
