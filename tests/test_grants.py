# SPDX-FileCopyrightText: 2026 Milenko x Horrible Dev
# SPDX-License-Identifier: MIT
"""Grants (grants.py, identity.py's CGRT and CPLT): the signed grant record
and its vectors, giving and revoking, prizes and events, the Pro role, the
roles and the re-check, the append-only audit: python3 -m unittest
tests.test_grants"""

import json
import secrets
import sqlite3
import tempfile
import threading
import unittest
from pathlib import Path

import ed25519
import grants
import identity
import nameplates
from test_identity import ISSUER, ROOT, VECTORS, fresh_issuer

WALTER, TUCKER, CHURCH, CABOOSE = "a" * 32, "b" * 32, "c" * 32, "d" * 32
HANDLES = {WALTER: "walter", TUCKER: "tucker", CHURCH: "church", CABOOSE: "caboose"}


class Badges:
    """a badges store, as a node gives one to grants.py"""

    def __init__(self, definitions):
        self.known = definitions
        self.held = {}

    def definitions(self):
        return list(self.known.values())

    def get(self, badge_id):
        return self.known.get(badge_id)

    def grant(self, badge_id, player_id, source):
        self.held.setdefault(player_id, set()).add(badge_id)
        return True

    def revoke(self, badge_id, player_id):
        self.held.get(player_id, set()).discard(badge_id)
        return True

    def of(self, player_id):
        return [{"id": badge_id} for badge_id in sorted(self.held.get(player_id, ()))]


class Headers(dict):
    def get(self, name, default=None):
        for key, value in self.items():
            if key.lower() == name.lower():
                return value
        return default


class Record(unittest.TestCase):
    """CGRT: its bytes, the shared vectors, the checks and the signer's rules"""

    def test_bytes(self):
        body = identity.grant_body(3, 0x103, 0, 1000, 2000, b"\x01" * 8, b"\x02" * 16)
        self.assertEqual(body, b"CGRT\x01\x03\x00\x00" + (1000).to_bytes(4, "little") + (2000).to_bytes(4, "little") +
                         b"\x01" * 8 + b"\x02" * 16 + (0x103).to_bytes(4, "little") + bytes(4))
        self.assertEqual(len(body) + identity.SIGNATURE, 112)
        for bad in ((8, 1, 0), (0, 1, 0), (3, 0, 1), (3, -1, 0)):
            with self.assertRaises(ValueError):
                identity.grant_body(bad[0], bad[1], bad[2], 1000, 2000, b"\x01" * 8, b"\x02" * 16)
        with self.assertRaises(ValueError):
            identity.grant_body(3, 1, 0, 2000, 2000, b"\x01" * 8, b"\x02" * 16)
        self.assertIsNone(identity.parse_grant(body + bytes(63)))
        self.assertIsNone(identity.parse_grant(body[:6] + b"\x01" + body[7:] + bytes(64)))
        self.assertIsNone(identity.parse_grant(b"CPLT" + body[4:] + bytes(64)))

    def test_the_vectors(self):
        issuer = identity.parse_issuer(bytes.fromhex(VECTORS["issuer_certificate"]))
        self.assertEqual(identity.check_issuer(issuer, [bytes.fromhex(VECTORS["root_public"])], VECTORS["issued"]), "")
        record = identity.parse_grant(bytes.fromhex(VECTORS["grant_record"]))
        self.assertEqual((record["title"], record["unlocks"], record["roles"]), (3, 0x3, 0))
        self.assertEqual(record["account"].hex(), VECTORS["copy_id"])
        self.assertEqual(identity.check_grant(record, issuer, VECTORS["issued"] + 10), "")
        roles = identity.parse_grant(bytes.fromhex(VECTORS["grant_record_roles"]))
        self.assertEqual((roles["title"], roles["unlocks"], roles["roles"]), (0, 0, grants.ROLES["pro"][0]))
        self.assertEqual(identity.check_grant(roles, issuer, VECTORS["issued"] + 10), "")
        # (made again from the fields)
        body = identity.grant_body(3, 3, 0, VECTORS["issued"], VECTORS["expires"], issuer["key_id"],
                                   bytes.fromhex(VECTORS["copy_id"]))
        self.assertEqual((body + ed25519.sign(ISSUER, identity.GRANT_LABEL + body)).hex(), VECTORS["grant_record"])
        # (a bit changed: not its issuer's; late: expired; another label: not a nameplate's signature)
        changed = dict(record, body=record["body"][:40] + b"\x07" + record["body"][41:])
        self.assertEqual(identity.check_grant(changed, issuer, VECTORS["issued"] + 10), "not signed by its issuer")
        self.assertEqual(identity.check_grant(record, issuer, VECTORS["expires"] + identity.GRACE), "expired")
        self.assertEqual(identity.check_grant(record, issuer, VECTORS["issued"] - identity.GRACE - 1), "issued in the future")
        self.assertFalse(ed25519.verify(issuer["public"], identity.NAMEPLATE_LABEL + record["body"], record["signature"]))
        self.assertEqual(identity.check_grant(None, issuer, 0), "not a grant")

    def test_the_signers_rules(self):
        now = 1790000000
        signer = identity.LocalSigner(ISSUER, clock=lambda: now)
        key_id = identity.key_id(signer.public)
        good = identity.grant_body(3, 1, 0, now, now + 86400, key_id, b"\x02" * 16)
        self.assertEqual(identity.signable("grant", good, key_id, now, 0), "")
        self.assertEqual(identity.signable("grant", identity.grant_body(3, 1, 0, now, now + 86400, b"\x09" * 8, b"\x02" * 16),
                                           key_id, now, 0), "not a grant of this issuer")
        self.assertEqual(identity.signable("grant", identity.grant_body(3, 1, 0, now - 3600, now + 86400, key_id, b"\x02" * 16),
                                           key_id, now, 0), "not issued now")
        self.assertEqual(identity.signable("grant", identity.grant_body(3, 1, 0, now, now + 30 * 86400, key_id, b"\x02" * 16),
                                           key_id, now, 0), "too long a grant")
        self.assertTrue(ed25519.verify(signer.public, identity.GRANT_LABEL + good, signer.sign("grant", good)))


class Answer(unittest.TestCase):
    """the records ride the certificate answer only with grants_of (the flag)"""

    def setUp(self):
        self.now = [1790000000.0]
        self.database = sqlite3.connect(":memory:", check_same_thread=False)
        self.addCleanup(self.database.close)
        self.profiles = {}
        self.records = {}
        certificate = fresh_issuer(self.now[0])
        self.identity = identity.Identity(
            self.database, threading.Lock(), identity.LocalSigner(ISSUER, clock=lambda: self.now[0]), certificate,
            [ed25519.public_key(ROOT)], lambda copy: self.profiles.get(copy), platforms=("", "pc_linux"),
            clock=lambda: self.now[0], audiences=("chupathingy.test",))
        self.issuer = identity.parse_issuer(certificate)

    def device(self, copy, capabilities=identity.LEGACY_CAPABILITIES):
        public = ed25519.public_key(secrets.token_bytes(32))
        device_hex = identity.device_id(public).hex()
        self.database.execute(
            "INSERT INTO devices (device_id, account_id, copy_id, public_key, platform, flags, created, capabilities) "
            "VALUES (?, ?, ?, ?, ?, 1, 0, ?)", (device_hex, copy, copy, public.hex(), "pc_linux", capabilities))
        return self.identity.device(device_hex)

    @staticmethod
    def records_of(answer):
        data = bytes.fromhex(answer.get("grants", ""))
        size = identity.GRANT_HEADER + identity.SIGNATURE
        return [identity.parse_grant(data[k:k + size]) for k in range(0, len(data), size)]

    def test_off_without_grants_of(self):
        self.profiles["e" * 32] = (WALTER, "walter", False)
        self.assertNotIn("grants", self.identity._answer(self.device("e" * 32))[1])

    def test_on(self):
        self.profiles["e" * 32] = (WALTER, "walter", False)
        self.identity.grants_of = lambda account: self.records.get(account, [])
        self.assertNotIn("grants", self.identity._answer(self.device("e" * 32))[1])
        self.records[WALTER] = [(0, 0, 1, 0), (3, 3, 0, int(self.now[0]) + 3600), (3, 9, 0, 0), (2, 0, 0, 0)]
        status, answer = self.identity._answer(self.device("e" * 32))
        self.assertEqual(status, 200)
        found = self.records_of(answer)
        # (a title once; nothing given, no record)
        self.assertEqual([(r["title"], r["unlocks"], r["roles"]) for r in found], [(0, 0, 1), (3, 3, 0)])
        certificate = identity.parse_device(bytes.fromhex(answer["certificate"]))
        self.assertEqual(found[0]["expires"], certificate["expires"])
        self.assertEqual(found[1]["expires"], int(self.now[0]) + 3600)
        for record in found:
            self.assertEqual(identity.check_grant(record, self.issuer, int(self.now[0])), "")
            self.assertEqual(record["account"], bytes.fromhex(WALTER))

    def test_none_without_play_a_profile_or_unlocked(self):
        self.identity.grants_of = lambda account: [(3, 1, 0, 0)]
        self.profiles["e" * 32] = (WALTER, "walter", False)
        self.assertNotIn("grants", self.identity._answer(self.device("e" * 32, identity.LEGACY_CAPABILITIES & ~1))[1])
        self.profiles["f" * 32] = (WALTER, "walter", True)
        self.assertNotIn("grants", self.identity._answer(self.device("f" * 32))[1])
        self.assertNotIn("grants", self.identity._answer(self.device("9" * 32))[1])
        self.identity.grants_of = lambda account: 1 / 0
        status, answer = self.identity._answer(self.device("e" * 32))
        self.assertEqual((status, "grants" in answer), (200, False))


class Base(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.now = [1790000000.0]
        self.site = sqlite3.connect(":memory:", check_same_thread=False)
        self.addCleanup(self.site.close)
        lock = threading.Lock()
        self.badges = Badges({"game_night": {"id": "game_night", "name": "Game Night", "kind": "granted", "status": "active"}})
        self.plates = nameplates.Nameplates(self.site, lock, clock=lambda: self.now[0])
        self.marked = set()
        self.clans = {"blu": [TUCKER, CABOOSE]}
        self.grants = grants.Grants(Path(self.folder.name) / "grants.db", clock=lambda: self.now[0],
                                    profile_of=self.profile_of, handle_of=lambda pid: HANDLES.get(pid, ""),
                                    marks_of=lambda pid: pid in self.marked, badges=self.badges, plates=self.plates,
                                    clan_members=lambda tag: self.clans.get(tag.lower()))
        self.addCleanup(self.grants.close)
        self.codes = []

    @staticmethod
    def profile_of(text):
        for player_id, handle in HANDLES.items():
            if text in (player_id, handle):
                return player_id, handle
        return None

    def call(self, method, path, body=None, role="admin", who=CHURCH, headers=None, recheck=True):
        sent = Headers({"X-Halo": "1"} if method == "POST" else {})
        sent.update(headers or {})
        session = {"account_id": who, "handle": HANDLES[who], "role": role} if role else None

        def check(player_id, code):
            self.codes.append(code)
            return recheck and code == "123456"
        answer = self.grants.handle(method, path, sent, json.dumps(body).encode() if body is not None else b"",
                                    session=session, recheck=check)
        return answer.status, answer.body

    def give(self, player="walter", kind="unlock", title=3, value="recon", reason="Game night winner", **more):
        return self.call("POST", "/v1/grants", dict(player=player, kind=kind, title=title, value=value, reason=reason, **more),
                         **{k: more.pop(k) for k in ("role", "who") if k in more})


class Giving(Base):
    def test_grant_and_revoke_a_piece(self):
        status, body = self.give()
        self.assertEqual(status, 201)
        grant = body["grant"]
        self.assertEqual((grant["name"], grant["state"], grant["by"], grant["source"]), ("Recon", "active", "church", "admin:church"))
        # (again: no change)
        self.assertEqual(self.give()[0], 200)
        self.assertEqual(self.grants.proof_of(WALTER), [(3, grants.UNLOCKS[3]["recon"][0], 0, 0)])
        status, body = self.call("POST", "/v1/grants/revoke", {"id": grant["id"], "reason": "Given by mistake", "code": "123456"})
        self.assertEqual((status, body["grant"]["state"]), (200, "revoked"))
        self.assertEqual(self.grants.proof_of(WALTER), [])
        self.assertEqual(self.call("POST", "/v1/grants/revoke", {"id": grant["id"], "reason": "again"})[0], 409)
        # (kept in the table, marked; the player's list shows it with all=1)
        self.assertEqual(self.call("GET", "/v1/grants?player=walter")[1]["grants"], [])
        self.assertEqual(self.call("GET", "/v1/grants?player=@walter&all=1")[1]["grants"][0]["state"], "revoked")
        actions = [row["action"] for row in self.call("GET", "/v1/grants/audit?player=walter")[1]["audit"]]
        self.assertEqual(actions, ["revoke", "grant"])

    def test_the_staff_chest_and_a_length(self):
        status, body = self.give(value="bungie", days=7)
        self.assertEqual(status, 201)
        self.assertEqual(self.grants.proof_of(WALTER), [(3, 1, 0, int(self.now[0]) + 7 * 86400)])
        self.now[0] += 7 * 86400
        self.assertEqual(self.grants.proof_of(WALTER), [])
        self.assertEqual(self.call("GET", "/v1/grants?player=walter&all=1")[1]["grants"][0]["state"], "ended")
        # (given again after it ran out: a new one)
        self.assertEqual(self.give(value="bungie")[0], 201)

    def test_change_an_end(self):
        grant = self.give(days=3)[1]["grant"]
        status, body = self.call("POST", "/v1/grants/change", {"id": grant["id"], "days": 0, "reason": "Kept for good"})
        self.assertEqual((status, body["grant"]["expires"]), (200, 0))
        audit = self.call("GET", "/v1/grants/audit")[1]["audit"][0]
        self.assertEqual((audit["action"], audit["before"]["expires"], audit["after"]["expires"]),
                         ("change", int(self.now[0]) + 3 * 86400, 0))

    def test_achievement_pieces_stay_locked(self):
        status, body = self.give(value="katana")
        self.assertEqual((status, body["error"]["code"]), (409, "locked"))
        status, body = self.give(value="katana", override=True, role="mod")
        self.assertEqual((status, body["error"]["code"]), (403, "role"))
        # (an Admin's override, with the code)
        status, body = self.give(value="katana", override=True)
        self.assertEqual((status, body["error"]["code"]), (403, "recheck"))
        self.assertEqual(self.give(value="katana", override=True, code="123456")[0], 201)
        self.assertEqual(self.grants.proof_of(WALTER), [(3, grants.UNLOCKS[3]["katana"][0], 0, 0)])

    def test_what_is_refused(self):
        for body, code in ((dict(value="nope"), "bad_value"), (dict(kind="nope"), "bad_kind"), (dict(player="nobody"), "no_player"),
                           (dict(reason=""), "reason"), (dict(days=-1), "bad_days"), (dict(days=4000), "bad_days"),
                           (dict(kind="badge", title=0, value="developer"), "flame"), (dict(kind="badge", title=0, value="nope"), "bad_value"),
                           (dict(kind="plate", title=2, value="1"), "bad_value"), (dict(kind="plate", title=2, value="9"), "bad_value"),
                           (dict(kind="role", title=0, value="nope"), "bad_value"), (dict(source="bad<ref>"), "bad_source")):
            status, answer = self.give(**body)
            self.assertEqual(answer["error"]["code"], code, body)
            self.assertGreaterEqual(status, 400)
        self.assertEqual(self.call("GET", "/v1/grants/audit")[1]["audit"], [])

    def test_a_ticket_or_report_in_the_audit(self):
        self.give(source="report:42")
        self.assertEqual(self.call("GET", "/v1/grants/audit")[1]["audit"][0]["source"], "report:42")

    def test_badges_and_plates_where_they_are_kept(self):
        grant = self.give(kind="badge", title=0, value="game_night", days=1)[1]["grant"]
        self.assertEqual([b["id"] for b in self.badges.of(WALTER)], ["game_night"])
        self.now[0] += 86400
        self.assertEqual(self.call("GET", "/v1/grants/catalog")[0], 200)  # (each request sweeps)
        self.assertEqual(self.badges.of(WALTER), [])
        self.assertEqual(self.call("GET", "/v1/grants/audit")[1]["audit"][0]["action"], "end")
        self.assertEqual(self.call("POST", "/v1/grants/revoke", {"id": grant["id"], "reason": "tidy", "code": "123456"})[0], 200)
        # (plates: one a title, the last replaces)
        first = self.give(kind="plate", title=3, value="1")[1]["grant"]
        self.assertEqual(self.plates.of(WALTER), [(3, 1, 0)])
        self.give(kind="plate", title=3, value="3")
        self.assertEqual(self.plates.of(WALTER), [(3, 3, 0)])
        held = self.call("GET", "/v1/grants?player=walter&all=1")[1]["grants"]
        self.assertEqual({g["id"]: g["state"] for g in held}[first["id"]], "revoked")
        plate = [g for g in held if g["state"] == "active"][0]
        self.call("POST", "/v1/grants/revoke", {"id": plate["id"], "reason": "tidy", "code": "123456"})
        self.assertEqual(self.plates.of(WALTER), [])

    def test_the_pro_role(self):
        self.assertEqual(self.grants.file_share_slots(WALTER), grants.FILE_SHARE_SLOTS)
        status, body = self.give(kind="role", title=0, value="pro", role="mod")
        self.assertEqual((status, body["error"]["code"]), (403, "role"))
        self.assertEqual(self.give(kind="role", title=0, value="pro", reason="Tester", code="123456")[0], 201)
        self.assertEqual(self.grants.proof_of(WALTER), [(0, 0, 1, 0)])
        self.assertEqual(self.grants.file_share_slots(WALTER), grants.PRO_FILE_SHARE_SLOTS)
        # (Pro's plate in Halo 3, unless another is granted there)
        self.assertEqual(self.grants.plates_with_pro(WALTER, [(2, 5, 0)]), [(2, 5, 0), (3, 2, 0)])
        self.assertEqual(self.grants.plates_with_pro(WALTER, [(3, 3, 0)]), [(3, 3, 0)])
        self.assertEqual(self.grants.plates_with_pro(TUCKER, []), [])
        own = self.call("GET", "/v1/session/grants", role="player", who=WALTER)[1]
        self.assertEqual((own["pro"]["on"], own["pro"]["file_share_slots"], own["pro"]["why"]),
                         (True, grants.PRO_FILE_SHARE_SLOTS, "Given by staff"))

    def test_forget(self):
        self.give()
        self.grants.forget(WALTER)
        self.assertEqual(self.grants.proof_of(WALTER), [])
        self.assertEqual(len(self.call("GET", "/v1/grants/audit")[1]["audit"]), 1)


class Roles(Base):
    def test_who_may_do_what(self):
        # (a player: their own page only; staff paths are not there for them)
        self.assertEqual(self.call("GET", "/v1/session/grants", role="player", who=WALTER)[0], 200)
        for method, path in (("GET", "/v1/grants/catalog"), ("GET", "/v1/grants?player=walter"), ("POST", "/v1/grants"),
                             ("GET", "/v1/grants/events"), ("GET", "/v1/grants/audit")):
            self.assertEqual(self.call(method, path, {}, role="player", who=WALTER)[0], 404, path)
        # (Support reads; Mod gives; only Admin sees the audit and overrides)
        self.assertEqual(self.call("GET", "/v1/grants?player=walter", role="support")[0], 200)
        self.assertEqual(self.give(role="support")[0], 403)
        self.assertEqual(self.give(role="mod")[0], 201)
        self.assertEqual(self.call("GET", "/v1/grants/audit", role="mod")[0], 403)
        self.assertEqual(self.call("GET", "/v1/grants/audit", role="admin")[0], 200)
        # (no session; a write without X-Halo; an unknown role is a player)
        self.assertEqual(self.call("GET", "/v1/session/grants", role=None)[0], 401)
        self.assertEqual(self.call("POST", "/v1/grants", {}, headers={"X-Halo": ""})[0], 403)
        self.assertEqual(self.call("GET", "/v1/grants/catalog", role="lead")[0], 404)

    def test_the_recheck_once_in_a_while(self):
        grant = self.give()[1]["grant"]
        status, body = self.call("POST", "/v1/grants/revoke", {"id": grant["id"], "reason": "mistake"})
        self.assertEqual((status, body["error"]["details"]), (403, {"code_needed": True}))
        self.assertEqual(self.call("POST", "/v1/grants/revoke", {"id": grant["id"], "reason": "mistake", "code": "000000"})[0], 403)
        self.assertEqual(self.call("POST", "/v1/grants/revoke", {"id": grant["id"], "reason": "mistake", "code": "123456"})[0], 200)
        # (within 15 minutes: not asked again)
        grant = self.give(value="bungie")[1]["grant"]
        self.now[0] += grants.RECHECK_SECONDS - 1
        self.assertEqual(self.call("POST", "/v1/grants/revoke", {"id": grant["id"], "reason": "mistake"})[0], 200)
        grant = self.give()[1]["grant"]
        self.now[0] += 2
        self.assertEqual(self.call("POST", "/v1/grants/revoke", {"id": grant["id"], "reason": "mistake"})[0], 403)

    def test_every_path_is_routed(self):
        for path in grants.PATHS:
            for method in ("GET", "POST"):
                status, body = self.call(method, path, {})
                self.assertLess(status, 500, (method, path))
        unrouted = [path for path in grants.PATHS
                    if all(self.call(m, path, {})[1].get("error", {}).get("message") == "Not found." for m in ("GET", "POST"))]
        self.assertEqual(unrouted, [])
        self.assertEqual(self.call("GET", "/v1/grants/events/1")[1]["error"]["message"], "No such event.")


class Events(Base):
    def make(self, role="admin", **more):
        return self.call("POST", "/v1/grants/events", dict(dict(name="Saturday Game Night", kind="unlock", title=3, value="recon",
                                                                reason="Saturday Game Night 12-26"), **more), role=role)

    def test_an_event_prize_to_a_list(self):
        status, body = self.make()
        self.assertEqual((status, body["event"]["prize"], body["event"]["days"]), (201, "Recon", 0))
        event = body["event"]["id"]
        self.give(player="tucker")
        status, body = self.call("POST", f"/v1/grants/events/{event}/give", {"players": "walter, @tucker\nnobody walter"})
        self.assertEqual((status, body["given"], body["had"], body["unknown"]), (200, ["walter"], ["tucker"], ["nobody"]))
        self.assertEqual(body["event"]["holders"], 1)
        # (a clan's members)
        status, body = self.call("POST", f"/v1/grants/events/{event}/give", {"clan": "BLU"})
        self.assertEqual((body["given"], body["had"]), (["caboose"], ["tucker"]))
        self.assertEqual(self.call("POST", f"/v1/grants/events/{event}/give", {"clan": "red"})[0], 404)
        self.assertEqual(self.call("POST", f"/v1/grants/events/{event}/give", {"players": []})[0], 400)
        # (the player's page: why they have it)
        own = self.call("GET", "/v1/session/grants", role="player", who=WALTER)[1]
        recon = [piece for piece in own["armor"] if piece["key"] == "recon"][0]
        self.assertEqual((recon["state"], recon["why"]), ("owned", "Prize: Saturday Game Night"))
        held = self.call("GET", "/v1/grants?kind=unlock&title=3&value=recon")[1]["grants"]
        self.assertEqual(sorted(g["player"] for g in held), ["caboose", "tucker", "walter"])
        view = self.call("GET", f"/v1/grants/events/{event}")[1]["event"]
        self.assertEqual(sorted(p["player"] for p in view["players"]), ["caboose", "walter"])
        # (taken back in bulk: an Admin, with the code; the hand grant stays)
        self.assertEqual(self.call("POST", f"/v1/grants/events/{event}/revoke", {"reason": "Wrong event"}, role="mod")[0], 403)
        self.assertEqual(self.call("POST", f"/v1/grants/events/{event}/revoke", {"reason": "Wrong event"})[0], 403)
        status, body = self.call("POST", f"/v1/grants/events/{event}/revoke", {"reason": "Wrong event", "code": "123456"})
        self.assertEqual((status, body["revoked"], body["event"]["holders"]), (200, 2, 0))
        self.assertEqual(self.grants.proof_of(WALTER), [])
        self.assertEqual(self.grants.proof_of(TUCKER), [(3, 2, 0, 0)])
        actions = [row["action"] for row in self.call("GET", "/v1/grants/audit")[1]["audit"]]
        self.assertEqual(actions.count("event_revoke"), 2)
        self.assertEqual(actions[-1], "event")

    def test_a_badge_prize_and_what_a_prize_is(self):
        event = self.make(kind="badge", title=0, value="game_night", name="Game Night")[1]["event"]["id"]
        self.call("POST", f"/v1/grants/events/{event}/give", {"players": ["walter"]})
        self.assertEqual([b["id"] for b in self.badges.of(WALTER)], ["game_night"])
        own = self.call("GET", "/v1/session/grants", role="player", who=WALTER)[1]
        self.assertEqual([(p["name"], p["why"]) for p in own["prizes"]], [("Game Night", "Prize: Game Night")])
        self.assertEqual(self.make(kind="role", title=0, value="pro")[1]["error"]["code"], "bad_kind")
        self.assertEqual(self.make(value="katana")[1]["error"]["code"], "locked")
        self.assertEqual(self.make(name="x")[1]["error"]["code"], "bad_name")
        self.assertEqual(self.make(role="support")[0], 403)
        self.assertEqual(len(self.call("GET", "/v1/grants/events")[1]["events"]), 1)


class Own(Base):
    def test_what_a_player_owns(self):
        own = self.call("GET", "/v1/session/grants", role="player", who=WALTER)[1]
        states = {piece["key"]: (piece["state"], piece["why"]) for piece in own["armor"]}
        self.assertEqual(states["bungie"], ("locked", "Given by staff or as a prize"))
        self.assertEqual(states["katana"], ("locked", "Unlocks with achievements, coming soon"))
        self.assertFalse(own["pro"]["on"])
        # (a flame opens the staff chest)
        self.marked.add(WALTER)
        own = self.call("GET", "/v1/session/grants", role="player", who=WALTER)[1]
        self.assertEqual([p["why"] for p in own["armor"] if p["key"] == "bungie"], ["Your flame"])
        # (the reason is staff's, never the player's)
        self.give(reason="secret staff note")
        self.assertNotIn("secret", json.dumps(self.call("GET", "/v1/session/grants", role="player", who=WALTER)[1]))


class Audit(Base):
    def test_append_only_and_kept_two_years(self):
        self.give()
        with self.assertRaises(sqlite3.DatabaseError):
            self.grants.database.execute("UPDATE audit SET reason = 'changed'")
        with self.assertRaises(sqlite3.DatabaseError):
            self.grants.database.execute("DELETE FROM audit")
        line = self.call("GET", "/v1/grants/audit")[1]["audit"][0]
        self.assertEqual((line["actor_handle"], line["role"], line["action"], line["player"], line["reason"]),
                         ("church", "admin", "grant", "walter", "Game night winner"))
        self.assertEqual(line["after"]["value"], "recon")
        # (a line from more than two years ago may go)
        self.grants.database.execute("INSERT INTO audit (at, actor, actor_handle, role, action, reason) "
                                     "VALUES (1000, '', 'x', 'admin', 'grant', 'old')")
        self.assertEqual(self.grants.purge(), 1)
        self.assertEqual(len(self.call("GET", "/v1/grants/audit")[1]["audit"]), 1)

    def test_every_write_leaves_a_line(self):
        writes = 0
        for step in (lambda: self.give(), lambda: self.give(value="bungie"),
                     lambda: self.call("POST", "/v1/grants/change", {"id": 1, "days": 5, "reason": "a while"}),
                     lambda: self.call("POST", "/v1/grants/revoke", {"id": 1, "reason": "done", "code": "123456"}),
                     lambda: self.call("POST", "/v1/grants/events", {"name": "Night", "kind": "unlock", "title": 3,
                                                                     "value": "recon", "reason": "night"})):
            self.assertLess(step()[0], 300)
            writes += 1
            self.assertEqual(len(self.call("GET", "/v1/grants/audit")[1]["audit"]), writes)

    def test_migrations_once_and_numbered(self):
        self.assertEqual(self.grants.migrate(), 0)
        numbers = [row[0] for row in self.grants.database.execute("SELECT number FROM schema_version")]
        self.assertTrue(numbers and all(n in grants.MIGRATION_NUMBERS for n in numbers))


if __name__ == "__main__":
    unittest.main()
