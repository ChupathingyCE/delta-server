# SPDX-FileCopyrightText: 2026 Milenko x Horrible Dev
# SPDX-License-Identifier: MIT
"""Matchmaking (matchmaking.py): the queue, grouping, parties, the pool's
reservations, the failure paths, the tickets and the rows kept:
python3 -m unittest tests.test_matchmaking"""

import json
import secrets
import sqlite3
import tempfile
import threading
import unittest
from pathlib import Path

import ed25519
import matchmaking

SEED = bytes(range(32))


class Clock:
    def __init__(self):
        self.now = 1_800_000_000.0

    def __call__(self):
        return self.now


class Queue(unittest.TestCase):
    """the queue and the pool, without the site around them"""

    def setUp(self):
        self.database = sqlite3.connect(":memory:", check_same_thread=False)
        self.clock = Clock()
        self.parties = {}  # member key -> party
        self.mm = matchmaking.Matchmaking(self.database, threading.RLock(), SEED, clock=self.clock,
                                          party_of=lambda key: self.parties.get(key))
        self.mm.random.seed(1)

    def key(self, guest=False):
        return ("c:" if guest else "p:") + secrets.token_hex(16)

    def party(self, size):
        keys = [self.key() for _ in range(size)]
        party = {"id": secrets.token_hex(8), "leader": keys[0], "members": keys}
        for key in keys:
            self.parties[key] = party
        return keys

    def ask(self, key, **body):
        return self.mm.request(key, body)

    def search(self, key, playlist="team_slayer", **body):
        return self.ask(key, action="search", playlist=playlist, **body)

    def poll_all(self, keys):
        for key in keys:
            self.ask(key)

    def later(self, seconds, keep=()):
        """time passes, the leaders in keep asking every few seconds"""
        while seconds > 0:
            step = min(3, seconds)
            self.clock.now += step
            seconds -= step
            self.poll_all(keep)
            self.mm.tick()

    def pool(self, server_id="s" + "1" * 16, playlists=("team_slayer", "rumble"), state="idle", **extra):
        # (the admins put it in the pool: test_only_the_site_puts_servers_in_the_pool)
        self.mm.set_pool(server_id, True, "admin")
        status = dict({"state": state, "playlists": list(playlists)}, **extra)
        self.mm.server_polled(server_id, matchmaking.clean_match(status))
        return self.mm.answer_for(server_id)

    def only_match(self):
        self.assertEqual(len(self.mm.matches), 1)
        return next(iter(self.mm.matches.values()))

    # ---------- grouping

    def test_eight_solos_make_a_full_four_on_four(self):
        keys = [self.key(guest=i % 2 == 0) for i in range(8)]
        for key in keys:
            self.assertEqual(self.search(key)["state"], "searching")
        self.assertEqual(self.ask(keys[0])["search"]["searching"], 8)
        self.mm.tick()
        match = self.only_match()
        teams = [s["team"] for s in match["slots"]]
        self.assertEqual(sorted(teams), [0, 0, 0, 0, 1, 1, 1, 1])
        self.assertEqual(self.ask(keys[0])["search"]["server"], "looking")
        self.assertIn(match["map"], [e["map"] for e in self.mm.by_id["team_slayer"]["entries"]])
        # (kept only once a server takes it)
        self.assertIsNone(self.mm.rows(match["id"])["game"])
        sid = "s" + "1" * 16
        self.pool(sid)
        self.mm.tick()
        offered = self.pool(sid)["match"]
        self.assertEqual(sorted(p["kind"] for p in offered["players"]), ["guest"] * 4 + ["profile"] * 4)
        self.assertEqual(offered["now"], int(self.clock.now))
        self.assertIsNone(self.mm.rows(match["id"])["game"])
        self.pool(sid, state="reserved", id=match["id"])
        rows = self.mm.rows(match["id"])
        self.assertEqual((rows["game"]["state"], rows["game"]["server_id"]), ("forming", sid))
        self.assertEqual(sorted(p["kind"] for p in rows["players"]), ["guest"] * 4 + ["profile"] * 4)
        self.assertEqual({p["account"] for p in rows["players"]}, {k[2:] for k in keys})

    def test_a_party_is_never_split(self):
        party = self.party(3)
        self.search(party[0])
        solos = [self.key() for _ in range(5)]
        for key in solos:
            self.search(key)
        self.mm.tick()
        match = self.only_match()
        team_of = {s["key"]: s["team"] for s in match["slots"]}
        self.assertEqual(len({team_of[k] for k in party}), 1)
        self.assertEqual(sorted(team_of.values()), [0] * 4 + [1] * 4)
        # (members see what the leader sees, and get their own place)
        self.assertEqual(self.ask(party[2])["state"], "searching")

    def test_only_the_leader_searches_and_parties_fit_the_playlist(self):
        party = self.party(5)
        with self.assertRaises(matchmaking.Refused) as refused:
            self.search(party[1])
        self.assertEqual(refused.exception.reason, "leader")
        with self.assertRaises(matchmaking.Refused) as refused:
            self.search(party[0])
        self.assertEqual(refused.exception.reason, "party_size")
        # (Free for All takes the party: its members play each other)
        self.assertEqual(self.search(party[0], "rumble")["state"], "searching")
        self.assertEqual(self.ask(party[3])["state"], "searching")
        self.assertFalse(self.ask(party[3])["search"]["leader"])
        with self.assertRaises(matchmaking.Refused) as refused:
            self.ask(party[3], action="cancel")
        self.assertEqual(refused.exception.reason, "leader")
        with self.assertRaises(matchmaking.Refused):
            self.search(self.key(), "nope")

    def test_split_screen_players_count(self):
        key = self.key()
        others = [self.key() for _ in range(4)]
        self.search(key, players=4)
        for other in others:
            self.search(other)
        self.mm.tick()
        match = self.only_match()
        self.assertEqual(len(match["slots"]), 5)
        self.assertEqual(sum(s["players"] for s in match["slots"]), 8)

    def test_the_least_after_a_minute(self):
        keys = [self.key() for _ in range(4)]
        for key in keys:
            self.search(key)
        self.later(57, keys)
        self.assertEqual(self.mm.matches, {})
        self.later(6, keys)
        match = self.only_match()
        self.assertEqual(sorted(s["team"] for s in match["slots"]), [0, 0, 1, 1])

    def test_teams_within_one_player(self):
        party = self.party(3)
        self.search(party[0])
        solo = self.key()
        self.search(solo)
        self.later(90, [party[0], solo])
        # (3 against 1 is no game)
        self.assertEqual(self.mm.matches, {})
        other = self.key()
        self.search(other)
        self.later(3, [party[0], solo, other])
        match = self.only_match()
        self.assertEqual(sorted(s["team"] for s in match["slots"]), [0, 0, 0, 1, 1])

    def test_free_for_all_starts_at_two(self):
        keys = [self.key(), self.key()]
        for key in keys:
            self.search(key, "rumble")
        self.later(63, keys)
        match = self.only_match()
        self.assertEqual([s["team"] for s in match["slots"]], [None, None])
        self.assertFalse(match["teams"])

    def test_regions_widen_with_time(self):
        near = self.key()
        far = self.key()
        self.search(near, "rumble", regions={"na": 30, "eu": 140})
        self.search(far, "rumble", regions={"na": 200, "eu": 20})
        self.later(63, [near, far])
        self.assertEqual(self.mm.matches, {})
        self.later(60, [near, far])
        self.only_match()

    # ---------- map sets: an entry played only when every player has its maps

    def mixed(self, ce_only=False):
        """a Matchmaking whose "mixed" playlist has an Xbox entry and a
        Custom Edition one (Custom Edition's alone with ce_only), 2 to 4
        players, free for all"""
        entries = [{"map": "deathisland@ce", "game_type": "mm_ce_ts", "weight": 1, "needs": "ce"}]
        if not ce_only:
            entries.append({"map": "bloodgulch", "game_type": "mm_btb_ts", "weight": 1, "needs": ""})
        playlist = {"id": "mixed", "name": "Mixed", "teams": 0, "min_players": 2, "max_players": 4,
                    "largest_party": 4, "entries": entries}
        self.mm = matchmaking.Matchmaking(self.database, threading.RLock(), SEED, playlists=[playlist], clock=self.clock,
                                          party_of=lambda key: self.parties.get(key))

    def maps_of_matches(self, keys_of_each, rounds=30):
        """the maps of rounds matches, each made by keys_of_each() searching
        "mixed" (then cancelled)"""
        maps = set()
        for _ in range(rounds):
            keys = keys_of_each()
            for key in keys:
                if not self.parties.get(key) or self.parties[key]["leader"] == key:
                    self.search(key, "mixed")
            self.mm.tick()
            match = self.only_match()
            maps.add(match["map"])
            self.mm.end_match(match, "cancelled", "test", requeue=[])
        return maps

    def test_entries_are_filtered_per_member(self):
        self.mixed()
        self.mm.random.seed(1)

        def everyone_has():
            keys = [self.key() for _ in range(4)]
            for key in keys:
                self.ask(key, has=["xbox", "ce"])
            return keys

        def one_lacks():
            keys = everyone_has()
            self.ask(keys[2], has=["xbox"])
            return keys
        self.assertEqual(self.maps_of_matches(everyone_has), {"deathisland@ce", "bloodgulch"})
        self.assertEqual(self.maps_of_matches(one_lacks), {"bloodgulch"})

    def test_a_party_plays_what_all_its_members_have(self):
        self.mixed()
        self.mm.random.seed(2)

        def party_mix():
            party = self.party(2)
            solos = [self.key(), self.key()]
            for key in [party[0]] + solos:
                self.ask(key, has=["xbox", "ce"])
            self.ask(party[1], has=["xbox"])
            return [party[0]] + solos
        self.assertEqual(self.maps_of_matches(party_mix), {"bloodgulch"})
        # (a playlist of Custom Edition maps alone: the party can't search it)
        self.mixed(ce_only=True)
        party = self.party(2)
        self.ask(party[0], has=["xbox", "ce"])
        self.ask(party[1], has=["xbox"])
        with self.assertRaises(matchmaking.Refused) as refused:
            self.search(party[0], "mixed")
        self.assertEqual(refused.exception.reason, "needs_maps")
        self.assertIn("party", refused.exception.message)
        self.ask(party[1], has=["xbox", "ce"])
        self.assertEqual(self.search(party[0], "mixed")["state"], "searching")

    def test_an_older_game_has_the_xbox_maps_alone(self):
        self.mixed()
        self.mm.random.seed(3)

        def one_older():
            keys = [self.key() for _ in range(4)]
            for key in keys[1:]:
                self.ask(key, has=["xbox", "ce"])
            # (keys[0] never says "has": an older build)
            return keys
        self.assertEqual(self.maps_of_matches(one_older), {"bloodgulch"})
        self.mixed(ce_only=True)
        with self.assertRaises(matchmaking.Refused) as refused:
            self.search(self.key(), "mixed")
        self.assertEqual(refused.exception.reason, "needs_maps")
        # (a poll without "has" forgets nothing the copy said before)
        key = self.key()
        self.ask(key, has=["ce"])
        self.ask(key)
        self.assertEqual(self.search(key, "mixed")["state"], "searching")

    def test_no_match_without_an_entry_everyone_can_play(self):
        self.mixed(ce_only=True)
        keys = [self.key() for _ in range(4)]
        for key in keys:
            self.search(key, "mixed", has=["xbox", "ce"])
        # (one's maps gone since: never put with the others, never holding
        # them up)
        self.ask(keys[0], has=["xbox"])
        self.later(63, keys)
        match = self.only_match()
        self.assertEqual(sorted(s["key"] for s in match["slots"]), sorted(keys[1:]))
        self.assertEqual(match["map"], "deathisland@ce")
        self.assertEqual(self.ask(keys[0])["state"], "searching")
        # (two who can't play together: no match at all)
        self.mixed(ce_only=True)
        alone = [self.key(), self.key()]
        for key in alone:
            self.search(key, "mixed", has=["ce"])
        self.ask(alone[1], has=[])
        self.later(63, alone)
        self.assertEqual(self.mm.matches, {})

    def test_a_playlist_that_needs_a_set_as_a_whole(self):
        # (its Xbox entry too: a copy without the set can't search it)
        self.mixed()
        self.mm.playlists[0]["needs"] = "ce"
        self.assertEqual(self.mm.playlists_view()[0]["needs"], ["ce"])
        with self.assertRaises(matchmaking.Refused) as refused:
            self.search(self.key(), "mixed", has=["xbox"])
        self.assertEqual(refused.exception.reason, "needs_maps")
        self.assertEqual(self.search(self.key(), "mixed", has=["xbox", "ce"])["state"], "searching")

    def test_the_sets_a_playlist_needs_and_what_a_copy_says(self):
        self.mixed(ce_only=True)
        self.assertEqual(self.mm.playlists_view()[0]["needs"], ["ce"])
        self.mixed()
        self.assertNotIn("needs", self.mm.playlists_view()[0])
        self.assertEqual(matchmaking.clean_has(["xbox", "ce", "CE", "a b", 7, "x" * 17]), {"xbox", "ce"})
        self.assertEqual(matchmaking.clean_has("ce"), set())
        self.assertEqual(matchmaking.clean_has(None), set())
        self.assertEqual(len(matchmaking.clean_has([f"s{i}" for i in range(50)])), matchmaking.MOST_SETS)
        # (what a copy says is kept in memory only, and forgotten with it)
        key = self.key()
        self.ask(key, has=["ce"])
        self.clock.now += matchmaking.FORGET_AFTER + 1
        self.mm.tick()
        self.assertNotIn(key, self.mm.has)

    # ---------- dropping out of the queue

    # ---------- titles: each its own list

    def titled(self):
        self.mm = matchmaking.Matchmaking(self.database, threading.RLock(), SEED, clock=self.clock,
                                          party_of=lambda key: self.parties.get(key),
                                          playlists=matchmaking.load_playlists())
        self.mm.random.seed(1)

    def test_each_title_has_its_own_list(self):
        self.titled()
        halo1, halo2, halo3 = self.key(), self.key(), self.key()
        # (a copy that says no title is Halo 1's, as every build before titles)
        self.assertEqual([p["id"] for p in self.ask(halo1)["playlists"]], ["rumble", "team_slayer", "objective", "big_team"])
        shown = self.ask(halo2, title="halo2", has=["mcc"])["playlists"]
        self.assertEqual([p["id"] for p in shown], ["h2_rumble_pit", "h2_team_slayer", "h2_team_skirmish", "h2_big_team"])
        self.assertEqual({p["title"] for p in shown}, {"halo2"})
        self.assertEqual({p["title"] for p in self.ask(halo3, title="halo3")["playlists"]}, {"halo3"})
        # (the GET's, by ?title=; the site's own pages every one)
        self.assertEqual(len(self.mm.public_view("halo2")["playlists"]), 4)
        self.assertEqual(len(self.mm.public_view()["playlists"]), 12)
        # (a title it doesn't know: Halo 1's)
        self.assertEqual(self.ask(halo1, title="halo9")["playlists"][0]["id"], "rumble")

    def test_a_copy_searches_only_its_own_titles_playlists(self):
        self.titled()
        halo1, halo2, xbox = self.key(), self.key(), self.key()
        with self.assertRaises(matchmaking.Refused) as refused:
            self.search(halo1, "h2_rumble_pit", has=["xbox"])
        self.assertEqual(refused.exception.reason, "title")
        with self.assertRaises(matchmaking.Refused) as refused:
            self.search(halo2, "rumble", title="halo2", has=["mcc"])
        self.assertEqual(refused.exception.reason, "title")
        # (Halo 2's files of another set: not the [C] servers')
        with self.assertRaises(matchmaking.Refused) as refused:
            self.search(xbox, "h2_rumble_pit", title="halo2", has=["xbox"])
        self.assertEqual(refused.exception.reason, "needs_maps")
        self.assertEqual(self.search(halo2, "h2_rumble_pit", title="halo2", has=["mcc"])["state"], "searching")
        self.assertEqual(self.search(halo1, "rumble", has=["xbox"])["state"], "searching")

    def test_a_party_queues_as_one_in_one_title(self):
        self.titled()
        leader, member = self.party(2)
        self.ask(member, title="halo2", has=["mcc"])
        # (Rumble Pit is for one player alone)
        with self.assertRaises(matchmaking.Refused) as refused:
            self.search(leader, "h2_rumble_pit", title="halo2", has=["mcc"])
        self.assertEqual(refused.exception.reason, "party_size")
        with self.assertRaises(matchmaking.Refused) as refused:
            self.search(member, "h2_team_slayer", title="halo2", has=["mcc"])
        self.assertEqual(refused.exception.reason, "leader")
        self.assertEqual(self.search(leader, "h2_team_slayer", title="halo2", has=["mcc"])["state"], "searching")
        # (the member sees the same search, and is in its ticket)
        seen = self.ask(member, title="halo2", has=["mcc"])
        self.assertEqual((seen["state"], seen["search"]["playlist"], seen["search"]["leader"]),
                         ("searching", "h2_team_slayer", False))
        self.assertEqual(self.mm.searching("h2_team_slayer"), 2)
        self.assertEqual(self.ask(leader, action="cancel", title="halo2")["state"], "idle")
        # (a member on another title: the party can't search)
        self.ask(member)
        with self.assertRaises(matchmaking.Refused) as refused:
            self.search(leader, "h2_team_slayer", title="halo2", has=["mcc"])
        self.assertEqual(refused.exception.reason, "title")

    def test_a_halo_2_match_goes_to_a_halo_2_server(self):
        self.titled()
        church, tucker = self.key(), self.key()
        halo1 = "s" + "1" * 16
        halo2 = "s" + "2" * 16
        self.pool(halo1, playlists=("rumble",))
        self.pool(halo2, playlists=("h2_rumble_pit", "h2_team_slayer"))
        for key in (church, tucker):
            self.search(key, "h2_rumble_pit", title="halo2", has=["mcc"])
        self.later(61, keep=(church, tucker))
        match = self.only_match()
        self.assertEqual((match["title"], match["playlist"]), ("halo2", "h2_rumble_pit"))
        for server_id in (halo1, halo2):
            self.pool(server_id, playlists=("rumble",) if server_id == halo1 else ("h2_rumble_pit", "h2_team_slayer"))
        self.mm.tick()
        self.assertEqual(match["server_id"], halo2)
        offer = self.mm.answer_for(halo2)["match"]
        self.assertIn(offer["map"], {e["map"] for e in self.mm.by_id["h2_rumble_pit"]["entries"]})
        self.pool(halo2, playlists=("h2_rumble_pit",), state="waiting", id=offer["id"], invite="ab" * 32)
        found = [self.ask(key, title="halo2")["found"] for key in (church, tucker)]
        # (one game, one match: each its own ticket for the same match and server)
        self.assertEqual({f["match"] for f in found}, {offer["id"]})
        self.assertEqual({f["join"] for f in found}, {"halo://join/" + "ab" * 32})
        tickets = [matchmaking.read_ticket(bytes.fromhex(f["ticket"]), self.mm.public_key) for f in found]
        self.assertEqual({t["server_id"] for t in tickets}, {halo2})
        self.assertEqual(len({t["slot"] for t in tickets}), 2)
        with self.database:
            self.assertEqual(self.database.execute("SELECT title FROM match_games").fetchall(), [("halo2",)])

    # ---------- Halo 2's and Halo 3's other sets of files: their own playlists and pools

    def file_sets(self):
        self.mm = matchmaking.Matchmaking(self.database, threading.RLock(), SEED, clock=self.clock,
                                          party_of=lambda key: self.parties.get(key),
                                          playlists=matchmaking.load_playlists(gates={"file_sets"}))
        self.mm.random.seed(1)

    def test_the_xbox_sets_playlists_are_behind_their_gate(self):
        shut = matchmaking.load_playlists()
        self.assertFalse([p for p in shut if p["id"].startswith(("h2x_", "h3x_"))])
        everything = matchmaking.load_playlists(gates={"file_sets"})
        self.assertEqual(len({p["id"] for p in everything}), len(everything))
        self.assertEqual(len(everything), len(shut) + 14)
        # (each set's playlists are MCC's, with only the maps that set has)
        discs = {"xbox": {"ascension", "beavercreek", "burial_mounds", "coagulation", "colossus", "cyclotron",
                          "foundation", "headlong", "lockout", "midship", "waterworks", "zanzibar"},
                 "xbox360": {"chill", "construct", "cyberdyne", "deadlock", "guardian", "isolation", "riverworld",
                             "salvation", "shrine", "snowbound", "zanzibar"}}
        by_id = {p["id"]: p for p in everything}
        for title, prefix, files in (("halo2", "h2x_", "xbox"), ("halo3", "h3x_", "xbox360")):
            mine = [p for p in everything if p["id"].startswith(prefix)]
            self.assertEqual(len(mine), 7)
            for playlist in mine:
                self.assertEqual((playlist["title"], matchmaking.needs_of(playlist)), (title, [files]))
                self.assertTrue(playlist["entries"])
                self.assertLessEqual({e["map"] for e in playlist["entries"]}, discs[files])
                # (every match size the playlist makes has an entry: a short one is 4, its own least)
                self.assertTrue(any(e["min_players"] <= min(4, playlist["min_players"]) for e in playlist["entries"]))
                # (the ranked ones first, then the social ones)
                self.assertEqual([p["category"] for p in mine], ["ranked"] * (7 - 2 - (title == "halo3")) +
                                 ["social"] * (2 + (title == "halo3")))
        # (Xbox Rumble Pit: the MCC list's five disc maps, with Colossus and Foundation for the map packs' four)
        self.assertEqual([e["map"] for e in by_id["h2x_rumble_pit"]["entries"]],
                         ["lockout", "midship", "ascension", "beavercreek", "cyclotron", "colossus", "foundation"])
        # (Halo 2's in the Xbox's shape: its built-in hoppers' sizes and parties, ranked as it ranked them)
        self.assertEqual([(p["id"], p["ranked"], p["teams"], p["min_players"], p["max_players"], p["largest_party"])
                          for p in everything if p["id"].startswith("h2x_")],
                         [("h2x_rumble_pit", True, 0, 4, 8, 1),
                          ("h2x_head_to_head", True, 0, 2, 2, 1),
                          ("h2x_team_slayer", True, 2, 6, 8, 4),
                          ("h2x_team_skirmish", True, 2, 6, 8, 2),
                          ("h2x_big_team", True, 2, 10, 16, 5),
                          ("h2x_social_slayer", False, 2, 4, 8, 4),
                          ("h2x_social_rumble", False, 0, 2, 8, 4)])
        # (the big maps only for a big enough match)
        for playlist in (p for p in everything if p["id"].startswith("h2x_")):
            for entry in playlist["entries"]:
                if entry["map"] in ("coagulation", "headlong", "waterworks", "zanzibar"):
                    self.assertGreaterEqual(entry["min_players"], 8)
        # (Halo 3's in the 360's shape: ranked and social, their sizes and parties)
        self.assertEqual([(p["id"], p["category"], p["ranked"], p["teams"], p["min_players"], p["max_players"],
                           p["largest_party"]) for p in everything if p["id"].startswith("h3x_")],
                         [("h3x_lone_wolves", "ranked", True, 0, 2, 8, 1),
                          ("h3x_team_doubles", "ranked", True, 2, 4, 4, 2),
                          ("h3x_team_slayer", "ranked", True, 2, 4, 8, 4),
                          ("h3x_team_objective", "ranked", True, 2, 4, 8, 4),
                          ("h3x_rumble_pit", "social", False, 0, 2, 8, 2),
                          ("h3x_social_slayer", "social", False, 2, 4, 8, 4),
                          ("h3x_big_team", "social", False, 2, 8, 16, 8)])
        self.assertTrue(by_id["h3x_lone_wolves"]["entries"][-1]["skip_after_veto"])
        # (a category or an entry's least that isn't one: the file refused)
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        path = Path(folder.name) / "playlists.json"
        for bad in ({"category": "casual"}, {"entries": [{"map": "lockout", "game_type": "slayer", "min_players": 9}]}):
            playlist = dict({"id": "x", "name": "X", "teams": 0, "min_players": 2, "max_players": 8, "largest_party": 1,
                             "entries": [{"map": "lockout", "game_type": "slayer"}]}, **bad)
            path.write_text(json.dumps({"playlists": [playlist]}))
            with self.assertRaises(ValueError):
                matchmaking.load_playlists(path)
        # (a gate that isn't a word: the file refused)
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        path = Path(folder.name) / "playlists.json"
        playlist = {"id": "x", "name": "X", "teams": 0, "min_players": 2, "max_players": 4, "largest_party": 4,
                    "gate": "File Sets", "entries": [{"map": "lockout", "game_type": "slayer"}]}
        path.write_text(json.dumps({"playlists": [playlist]}))
        with self.assertRaises(ValueError):
            matchmaking.load_playlists(path)

    def test_each_set_of_files_sees_its_own_playlists(self):
        self.file_sets()
        mcc, xbox, halo3, x360 = self.key(), self.key(), self.key(), self.key()
        # (a copy that says its set is shown only that set's: the game keeps 8 at most)
        self.assertEqual([p["needs"] for p in self.ask(xbox, title="halo2", has=["xbox"])["playlists"]], [["xbox"]] * 7)
        self.assertEqual(len(self.ask(halo3, title="halo3")["playlists"]), 11)
        with self.assertRaises(matchmaking.Refused) as refused:
            self.search(mcc, "h2x_rumble_pit", title="halo2", has=["mcc"])
        self.assertEqual(refused.exception.reason, "needs_maps")
        with self.assertRaises(matchmaking.Refused) as refused:
            self.search(xbox, "h2_rumble_pit", title="halo2", has=["xbox"])
        self.assertEqual(refused.exception.reason, "needs_maps")
        # (another title's: never)
        with self.assertRaises(matchmaking.Refused) as refused:
            self.search(x360, "h2x_rumble_pit", title="halo3", has=["xbox360"])
        self.assertEqual(refused.exception.reason, "title")
        # (a copy that never said its set: none)
        with self.assertRaises(matchmaking.Refused) as refused:
            self.search(halo3, "h3x_lone_wolves", title="halo3")
        self.assertEqual(refused.exception.reason, "needs_maps")
        self.assertEqual(self.search(xbox, "h2x_rumble_pit", title="halo2", has=["xbox"])["state"], "searching")
        self.assertEqual(self.search(x360, "h3x_lone_wolves", title="halo3", has=["xbox360"])["state"], "searching")

    def test_an_xbox_files_match_never_goes_to_an_mcc_files_server(self):
        self.file_sets()
        # (two players: the social FFA starts at two, Rumble Pit at four)
        church, tucker = self.key(), self.key()
        mcc, liar, xbox = "s" + "1" * 16, "s" + "2" * 16, "s" + "3" * 16
        # (an MCC-files server that names the Xbox set's playlist too, and says its files: left out)
        servers = {mcc: {"state": "idle", "playlists": ["h2_rumble_pit"], "bots": True, "files": "mcc"},
                   liar: {"state": "idle", "playlists": ["h2_rumble_pit", "h2x_social_rumble"], "bots": True,
                          "files": "mcc"}}
        for server_id in servers:
            self.mm.set_pool(server_id, True, "admin")
        for key in (church, tucker):
            self.search(key, "h2x_social_rumble", title="halo2", has=["xbox"])
        self.wait_with_servers(64, [church, tucker], servers)
        match = self.only_match()
        self.assertEqual((match["playlist"], match["server_id"]), ("h2x_social_rumble", ""))
        self.assertFalse(any("match" in self.mm.answer_for(s) for s in servers))
        # (the Xbox's server: given it, a map of the Xbox disc's)
        servers[xbox] = {"state": "idle", "playlists": ["h2x_social_rumble", "h2x_team_slayer"], "bots": True,
                         "files": "xbox"}
        self.mm.set_pool(xbox, True, "admin")
        self.wait_with_servers(3, [church, tucker], servers)
        self.assertEqual(match["server_id"], xbox)
        self.assertIn(self.mm.answer_for(xbox)["match"]["map"],
                      {e["map"] for e in self.mm.by_id["h2x_social_rumble"]["entries"]})

    def test_an_entry_for_more_players_is_not_picked_for_a_short_match(self):
        self.file_sets()
        servers = {"s" + "2" * 16: {"state": "idle", "playlists": ["h3x_big_team"], "bots": True, "files": "xbox360"}}
        self.mm.set_pool("s" + "2" * 16, True, "admin")
        maps = set()
        for _ in range(12):
            key = self.key()
            self.search(key, "h3x_big_team", title="halo3", has=["xbox360"])
            self.wait_with_servers(27, [key], servers)
            match = self.only_match()
            # (one player and three bots: never Valhalla or Sandtrap, which need ten)
            self.assertEqual(match["bots"], 3)
            maps.add(match["map"])
            self.mm.matches.clear()
            self.mm.of_member.clear()
        self.assertLessEqual(maps, {"snowbound", "deadlock"})

    def test_no_entry_fits_those_needing_the_fewest(self):
        playlists = [{"id": "x", "name": "X", "teams": 0, "min_players": 2, "max_players": 8, "largest_party": 1,
                      "needs": "", "title": "halo1", "bots_after": 25, "ranked": False, "category": "",
                      "entries": [{"map": "a", "game_type": "slayer", "weight": 1, "needs": "", "min_players": 6,
                                   "skip_after_veto": False},
                                  {"map": "b", "game_type": "slayer", "weight": 1, "needs": "", "min_players": 8,
                                   "skip_after_veto": False}]}]
        self.mm = matchmaking.Matchmaking(self.database, threading.RLock(), SEED, clock=self.clock, playlists=playlists)
        servers = {"s" + "4" * 16: {"state": "idle", "playlists": ["x"], "bots": True}}
        self.mm.set_pool("s" + "4" * 16, True, "admin")
        key = self.key()
        self.search(key, "x", has=["xbox"])
        self.wait_with_servers(27, [key], servers)
        self.assertEqual(self.only_match()["map"], "a")

    def test_a_copy_is_shown_only_the_playlists_it_can_play(self):
        self.file_sets()
        x360, said_nothing = self.key(), self.key()
        shown = self.ask(x360, title="halo3", has=["xbox360"])["playlists"]
        self.assertEqual([p["id"] for p in shown], ["h3x_lone_wolves", "h3x_team_doubles", "h3x_team_slayer",
                                                    "h3x_team_objective", "h3x_rumble_pit", "h3x_social_slayer",
                                                    "h3x_big_team"])
        self.assertEqual([p["category"] for p in shown], ["ranked"] * 4 + ["social"] * 3)
        # (a copy that never said its sets: every one of its title's, as before)
        self.assertEqual(len(self.ask(said_nothing, title="halo3")["playlists"]), 11)
        self.assertEqual(len(self.mm.public_view("halo3", frozenset({"mcc"}))["playlists"]), 4)

    def test_one_xbox_360_player_gets_bots_only_from_an_xbox_360_server(self):
        self.file_sets()
        key = self.key()
        mcc, x360 = "s" + "1" * 16, "s" + "2" * 16
        servers = {mcc: {"state": "idle", "playlists": ["h3x_lone_wolves"], "bots": True, "files": "mcc"}}
        self.mm.set_pool(mcc, True, "admin")
        self.search(key, "h3x_lone_wolves", title="halo3", has=["xbox360"])
        # (no server of its set: no short match)
        self.wait_with_servers(30, [key], servers)
        self.assertEqual(self.mm.matches, {})
        servers[x360] = {"state": "idle", "playlists": ["h3x_lone_wolves"], "bots": True, "files": "xbox360"}
        self.mm.set_pool(x360, True, "admin")
        self.wait_with_servers(6, [key], servers)
        match = self.only_match()
        self.assertEqual((match["bots"], match["server_id"]), (3, x360))
        # (a server that says no set: as the IDs it names, as before)
        self.assertTrue(matchmaking.server_plays({"playlists": ["h3x_lone_wolves"]}, self.mm.by_id["h3x_lone_wolves"]))
        self.assertEqual(matchmaking.clean_match({"state": "idle", "playlists": [], "files": "Xbox 360"}).get("files"),
                         None)

    def test_a_quiet_leader_is_dropped(self):
        key = self.key()
        self.search(key)
        self.later(21)
        self.assertEqual(self.ask(key)["state"], "idle")

    def test_ten_minutes_is_no_game(self):
        key = self.key()
        self.search(key)
        self.later(matchmaking.SEARCH_LIMIT + 3, [key])
        self.assertEqual(self.ask(key)["state"], "no_game")
        self.assertEqual(self.search(key)["state"], "searching")

    def test_a_cancel_and_a_party_that_changes(self):
        party = self.party(2)
        self.search(party[0])
        # (a member leaves: the ticket follows the party)
        party_left = {"id": "x", "leader": party[0], "members": [party[0]]}
        self.parties = {party[0]: party_left}
        self.mm.tick()
        self.assertEqual(self.ask(party[1])["state"], "idle")
        self.assertEqual(self.ask(party[0])["state"], "searching")
        self.ask(party[0], action="cancel")
        self.assertEqual(self.ask(party[0])["state"], "idle")

    # ---------- bots: a match starts after bots_after with whoever searches

    BOTS = "s" + "b" * 16
    OLD = "s" + "0" * 16

    def wait_with_servers(self, seconds, keys, servers):
        """time passes: the leaders in keys ask, and each pool server in
        servers (server ID -> its status) polls, every few seconds"""
        while seconds > 0:
            step = min(3, seconds)
            self.clock.now += step
            seconds -= step
            self.poll_all(keys)
            for server_id, status in servers.items():
                self.mm.server_polled(server_id, matchmaking.clean_match(status))
            self.mm.tick()

    def bot_pool(self, playlists, old=False):
        """a pool server that adds bots (and, with old, one that doesn't: an
        older build, its status has no "bots")"""
        servers = {self.BOTS: {"state": "idle", "playlists": list(playlists), "bots": True}}
        if old:
            servers[self.OLD] = {"state": "idle", "playlists": list(playlists)}
        for server_id in servers:
            self.mm.set_pool(server_id, True, "admin")
        return servers

    def test_one_player_alone_gets_three_bots_after_25_seconds(self):
        self.titled()
        servers = self.bot_pool(["h2_rumble_pit"], old=True)
        key = self.key()
        self.assertEqual(self.search(key, "h2_rumble_pit", title="halo2", has=["mcc"])["state"], "searching")
        self.wait_with_servers(22, [key], servers)
        self.assertEqual(self.mm.matches, {})
        self.wait_with_servers(4, [key], servers)
        match = self.only_match()
        self.assertEqual((len(match["slots"]), match["bots"], match["min_players"]), (1, 3, 1))
        # (offered only to the server that adds bots: an older one would
        # start a game of one)
        self.wait_with_servers(1, [key], servers)
        self.assertEqual(match["server_id"], self.BOTS)
        offered = self.mm.answer_for(self.BOTS)["match"]
        self.assertEqual((offered["bots"], offered["min_players"], len(offered["players"])), (3, 1, 1))
        self.assertNotIn("match", self.mm.answer_for(self.OLD))

    def test_two_players_get_six_bots_within_the_playlist(self):
        self.titled()
        servers = self.bot_pool(["h2_team_slayer", "h2_big_team"])
        keys = [self.key(), self.key()]
        for key in keys:
            self.search(key, "h2_team_slayer", title="halo2", has=["mcc"])
        self.wait_with_servers(27, keys, servers)
        match = self.only_match()
        self.assertEqual((len(match["slots"]), match["bots"]), (2, 6))
        self.assertEqual(sorted(s["team"] for s in match["slots"]), [0, 1])
        self.mm.matches.clear()
        # (Big Team, 16 at most: five players get eleven, not fifteen)
        keys = [self.key() for _ in range(5)]
        for key in keys:
            self.search(key, "h2_big_team", title="halo2", has=["mcc"])
        self.wait_with_servers(27, keys, servers)
        match = self.only_match()
        self.assertEqual((sum(s["players"] for s in match["slots"]), match["bots"]), (5, 11))

    def test_a_party_alone_gets_bots_on_one_team(self):
        servers = self.bot_pool(["team_slayer"])
        party = self.party(2)
        self.search(party[0])
        self.wait_with_servers(27, [party[0]], servers)
        match = self.only_match()
        self.assertEqual(([s["team"] for s in match["slots"]], match["bots"]), ([0, 0], 6))

    def test_enough_players_start_at_25_seconds_without_bots(self):
        servers = self.bot_pool(["rumble"], old=True)
        keys = [self.key() for _ in range(3)]
        for key in keys:
            self.search(key, "rumble")
        self.wait_with_servers(27, keys, servers)
        match = self.only_match()
        self.assertEqual((len(match["slots"]), match["bots"], match["min_players"]), (3, 0, 2))
        # (it may go to any server: the older one too, with no "bots")
        self.wait_with_servers(1, keys, servers)
        self.assertIn(match["server_id"], (self.BOTS, self.OLD))
        self.assertNotIn("bots", self.mm.answer_for(match["server_id"])["match"])

    def test_no_bots_without_a_server_that_adds_them(self):
        servers = {self.OLD: {"state": "idle", "playlists": ["rumble"]}}
        self.mm.set_pool(self.OLD, True, "admin")
        key = self.key()
        self.search(key, "rumble")
        self.wait_with_servers(120, [key], servers)
        self.assertEqual(self.mm.matches, {})

    def test_a_playlist_may_wait_longer_or_never(self):
        playlist = {"id": "duel", "name": "Duel", "teams": 0, "min_players": 2, "max_players": 2,
                    "largest_party": 1, "needs": "",
                    "entries": [{"map": "chillout", "game_type": "mm_rumble", "weight": 1, "needs": ""}],
                    "bots_after": 40}
        never = dict(playlist, id="never", bots_after=0)
        self.mm = matchmaking.Matchmaking(self.database, threading.RLock(), SEED, playlists=[playlist, never],
                                          clock=self.clock)
        servers = self.bot_pool(["duel", "never"])
        one, two = self.key(), self.key()
        self.search(one, "duel")
        self.search(two, "never")
        self.wait_with_servers(36, [one, two], servers)
        self.assertEqual(self.mm.matches, {})
        self.wait_with_servers(6, [one, two], servers)
        match = self.only_match()
        self.assertEqual((match["playlist"], match["bots"]), ("duel", 1))
        self.wait_with_servers(200, [one, two], servers)
        self.assertNotIn("never", [m["playlist"] for m in self.mm.matches.values()])
        self.assertEqual(self.ask(two)["state"], "searching")

    def test_bots_after_in_the_playlists_file(self):
        self.assertTrue(all(p["bots_after"] == matchmaking.BOTS_AFTER == 25 for p in matchmaking.load_playlists()))
        with tempfile.TemporaryDirectory() as folder:
            data = json.loads(matchmaking.PLAYLISTS_FILE.read_text(encoding="utf-8"))
            data["playlists"][0]["bots_after"] = matchmaking.SEARCH_LIMIT + 1
            path = Path(folder) / "playlists.json"
            path.write_text(json.dumps(data), encoding="utf-8")
            with self.assertRaises(ValueError):
                matchmaking.load_playlists(path)
            data["playlists"][0]["bots_after"] = 0
            path.write_text(json.dumps(data), encoding="utf-8")
            self.assertEqual(matchmaking.load_playlists(path)[0]["bots_after"], 0)

    def test_the_bots_status_is_read(self):
        self.assertTrue(matchmaking.clean_match({"state": "idle", "playlists": [], "bots": True})["bots"])
        self.assertFalse(matchmaking.clean_match({"state": "idle", "playlists": [], "bots": "yes"})["bots"])
        self.assertFalse(matchmaking.clean_match({"state": "idle", "playlists": []})["bots"])

    # ---------- the pool

    def formed(self):
        keys = [self.key() for _ in range(8)]
        for key in keys:
            self.search(key)
        self.mm.tick()
        return keys, self.only_match()

    def test_reservation_tickets_and_result(self):
        keys, match = self.formed()
        sid = "s" + "1" * 16
        answer = self.pool(sid)
        self.assertEqual(answer, {})
        self.mm.tick()
        answer = self.pool(sid)
        offered = answer["match"]
        self.assertEqual(offered["id"], match["id"])
        self.assertEqual(offered["ticket_key"], ed25519.public_key(SEED).hex())
        self.assertEqual(len(offered["players"]), 8)
        self.assertEqual({p["account"] for p in offered["players"]}, {k[2:] for k in keys})
        # (taken: sent no more)
        self.assertEqual(self.pool(sid, state="reserved", id=match["id"]), {})
        self.assertEqual(self.ask(keys[0])["state"], "searching")
        invite = "ab" * 22
        self.pool(sid, state="waiting", id=match["id"], invite=invite, arrived=[keys[0][2:]])
        found = self.ask(keys[3])
        self.assertEqual(found["state"], "found")
        self.assertEqual(found["found"]["join"], "halo://join/" + invite)
        ticket = matchmaking.read_ticket(bytes.fromhex(found["found"]["ticket"]), ed25519.public_key(SEED))
        self.assertEqual((ticket["match"], ticket["server_id"], ticket["account"], ticket["slot"]),
                         (match["id"], sid, keys[3][2:], 3))
        self.assertEqual(ticket["team"], found["found"]["team"])
        self.assertEqual(ticket["expires"] - ticket["issued"], matchmaking.TICKET_LIFETIME)
        self.assertEqual(len(bytes.fromhex(found["found"]["ticket"])), matchmaking.TICKET_SIZE)
        # (another key's signature, or a changed byte: no ticket)
        raw = bytearray(bytes.fromhex(found["found"]["ticket"]))
        self.assertIsNone(matchmaking.read_ticket(bytes(raw), ed25519.public_key(bytes(32))))
        raw[7] ^= 1
        self.assertIsNone(matchmaking.read_ticket(bytes(raw), ed25519.public_key(SEED)))
        self.assertEqual(self.mm.rows(match["id"])["players"][0]["arrived"], 1)
        self.pool(sid, state="playing", id=match["id"])
        self.assertIsNotNone(self.mm.rows(match["id"])["game"]["started"])
        result = {"id": match["id"], "completed": True, "seconds": 600, "team_scores": [50, 47],
                  "players": [{"account": k[2:], "team": i % 2, "score": i, "kills": i, "deaths": 1, "quit": i == 5}
                              for i, k in enumerate(keys[:7])] +
                  # (the server waited the whole 45 s for the eighth)
                  [{"account": keys[7][2:], "team": 1, "arrived": False, "no_show": True, "quit": False}]}
        answer = self.pool(sid, state="done", id=match["id"], result=result)
        self.assertEqual(answer, {"match_done": match["id"]})
        rows = self.mm.rows(match["id"])
        self.assertEqual((rows["game"]["state"], json.loads(rows["game"]["team_scores"])), ("completed", [50, 47]))
        quit_rows = [p for p in rows["players"] if p["quit"]]
        self.assertEqual([p["account"] for p in quit_rows], [keys[5][2:]])
        self.assertEqual([p["account"] for p in rows["players"] if p["no_show"]], [keys[7][2:]])
        self.assertEqual(self.ask(keys[0])["state"], "idle")
        # (the receipt sent again while it still says done; idle again: free)
        self.assertEqual(self.pool(sid, state="done", id=match["id"], result=result), {"match_done": match["id"]})
        self.assertEqual(self.pool(sid), {})
        self.assertEqual(self.mm.free_servers({"playlist": "team_slayer", "tried": set()}, self.clock.now), [sid])

    def test_an_offer_not_taken_goes_to_the_next_server(self):
        _, match = self.formed()
        first, second = "s" + "1" * 16, "s" + "2" * 16
        self.pool(first)
        self.mm.tick()
        self.assertIn("match", self.mm.answer_for(first))
        self.pool(second)
        self.clock.now += matchmaking.OFFER_WAIT + 1
        self.pool(first)
        self.pool(second)
        self.poll_all([s["key"] for s in match["slots"]])
        self.mm.tick()
        self.assertEqual(match["server_id"], second)
        self.assertIn("match", self.pool(second))
        # (the first took it after all: let go)
        self.assertEqual(self.pool(first, state="reserved", id=match["id"]), {"match_cancel": match["id"]})

    def test_a_refusal_goes_to_the_next_server(self):
        _, match = self.formed()
        first, second = "s" + "1" * 16, "s" + "2" * 16
        self.pool(first, playlists=["team_slayer"])
        self.mm.tick()
        self.pool(second)
        self.pool(first, refused={"id": match["id"], "reason": "no_map"})
        self.assertEqual(match["state"], "looking")
        self.mm.tick()
        self.assertEqual(match["server_id"], second)

    def test_no_server_for_the_playlist_keeps_looking(self):
        keys, match = self.formed()
        self.pool(playlists=["rumble"])
        self.mm.tick()
        self.assertEqual(match["state"], "looking")
        self.assertEqual(self.ask(keys[0])["search"]["server"], "looking")

    def test_a_server_gone_puts_everyone_back_in_front(self):
        keys, match = self.formed()
        sid = "s" + "1" * 16
        self.pool(sid)
        self.mm.tick()
        self.pool(sid, state="reserved", id=match["id"])
        newcomer = self.key()
        self.search(newcomer)
        self.later(matchmaking.SERVER_SILENT + 3, keys + [newcomer])
        self.assertNotIn(match["id"], self.mm.matches)
        self.assertEqual(self.mm.rows(match["id"])["game"]["state"], "cancelled")
        self.assertEqual(self.mm.rows(match["id"])["game"]["reason"], "server_gone")
        # (the eight formed again at once, ahead of the newcomer)
        again = self.only_match()
        self.assertEqual({s["key"] for s in again["slots"]}, set(keys))
        self.assertEqual(self.ask(newcomer)["state"], "searching")

    def test_a_dodge_is_recorded_and_the_rest_go_back_in_front(self):
        keys, match = self.formed()
        sid = "s" + "1" * 16
        self.pool(sid)
        self.mm.tick()
        self.pool(sid, state="waiting", id=match["id"], invite="cd" * 22)
        self.assertEqual(self.ask(keys[2])["state"], "found")
        self.ask(keys[2], action="cancel")
        self.assertEqual(self.ask(keys[2])["state"], "idle")
        self.assertEqual(self.ask(keys[0])["state"], "searching")
        rows = self.mm.rows(match["id"])
        self.assertEqual(rows["game"]["state"], "cancelled")
        self.assertEqual([p["account"] for p in rows["players"] if p["dodged"]], [keys[2][2:]])
        self.assertEqual(self.pool(sid, state="waiting", id=match["id"], invite="cd" * 22), {"match_cancel": match["id"]})
        ticket = self.mm.ticket_of(keys[0])
        self.assertTrue(ticket["front"])

    def test_a_player_who_cant_reach_the_server(self):
        keys, match = self.formed()
        sid = "s" + "1" * 16
        self.pool(sid)
        self.mm.tick()
        self.pool(sid, state="waiting", id=match["id"], invite="cd" * 22)
        # (said before they were shown the game: nothing)
        self.ask(keys[1], action="failed", match=match["id"])
        self.assertIn(match["id"], self.mm.matches)
        self.assertEqual(self.ask(keys[1])["state"], "found")
        self.ask(keys[1], action="failed", match=match["id"])
        self.assertEqual({self.ask(k)["state"] for k in keys}, {"searching"})
        rows = self.mm.rows(match["id"])
        self.assertEqual(rows["game"]["reason"], "unreachable")
        self.assertEqual([p["account"] for p in rows["players"] if p["failed"]], [keys[1][2:]])
        # (no one is a no-show or a dodger for it)
        self.assertEqual(sum(p["no_show"] + p["dodged"] for p in rows["players"]), 0)

    def test_too_few_arrived_is_no_game_and_the_arrivals_go_back(self):
        keys, match = self.formed()
        sid = "s" + "1" * 16
        self.pool(sid)
        self.mm.tick()
        self.pool(sid, state="waiting", id=match["id"], invite="cd" * 22)
        # (the server lists every reserved player; the ones it never had,
        # after waiting the whole time for them, are no-shows)
        result = {"id": match["id"], "completed": False, "reason": "no_players",
                  "players": [{"account": k[2:], "team": 0} for k in keys[:2]] +
                  [{"account": k[2:], "team": 1, "arrived": False, "no_show": True} for k in keys[2:]]}
        self.assertEqual(self.pool(sid, state="done", id=match["id"], result=result), {"match_done": match["id"]})
        self.assertEqual([self.ask(k)["state"] for k in keys[:3]], ["searching", "searching", "idle"])
        rows = self.mm.rows(match["id"])
        self.assertEqual(rows["game"]["state"], "failed")
        self.assertEqual(sum(p["no_show"] for p in rows["players"]), 6)

    # ---------- the review's findings

    def found_match(self, keys, sid="s" + "1" * 16, invite="cd" * 22):
        """the keys searched Team Slayer, a match made on sid, its game
        found (each key shown it)"""
        for key in keys:
            self.search(key)
        self.mm.tick()
        match = self.only_match()
        self.pool(sid)
        self.pool(sid)
        self.mm.tick()
        self.pool(sid, state="waiting", id=match["id"], invite=invite)
        for key in keys:
            self.assertEqual(self.ask(key)["state"], "found")
        return match

    def test_only_the_site_puts_servers_in_the_pool(self):
        _, match = self.formed()
        sid = "s" + "3" * 16
        # (a linked server saying it is in matchmaking mode: left alone)
        self.mm.server_polled(sid, matchmaking.clean_match({"state": "idle", "playlists": ["team_slayer"]}))
        self.mm.tick()
        self.assertEqual((match["state"], self.mm.answer_for(sid)), ("looking", {}))
        self.assertNotIn(sid, self.mm.servers)
        self.assertTrue(self.mm.set_pool(sid, True, "admin"))
        self.assertFalse(self.mm.set_pool(sid, True, "admin"))
        self.mm.server_polled(sid, matchmaking.clean_match({"state": "idle", "playlists": ["team_slayer"]}))
        self.mm.tick()
        self.assertIn("match", self.mm.answer_for(sid))
        # (kept: a site started again knows its pool)
        again = matchmaking.Matchmaking(self.database, threading.RLock(), SEED, clock=self.clock)
        self.assertEqual(again.pool, {sid})
        # (taken out: its match goes back in the queue, the server is left alone)
        self.assertTrue(self.mm.set_pool(sid, False, "admin"))
        self.assertNotIn(match["id"], self.mm.matches)
        self.assertEqual({self.ask(s["key"])["state"] for s in match["slots"]}, {"searching"})
        self.mm.server_polled(sid, matchmaking.clean_match({"state": "idle", "playlists": ["team_slayer"]}))
        self.assertEqual(self.mm.free_servers({"playlist": "team_slayer", "tried": set()}, self.clock.now), [])
        with self.assertRaises(ValueError):
            self.mm.set_pool("192.0.2.8", True, "admin")
        # (a row an admin adds by hand counts at the next read)
        self.mm.write("INSERT INTO match_pool (server_id, added_by, added) VALUES (?, 'admin', 0)", (sid,))
        self.later(matchmaking.POOL_READ, [s["key"] for s in match["slots"]])
        self.mm.server_polled(sid, matchmaking.clean_match({"state": "idle", "playlists": ["team_slayer"]}))
        self.assertIn(sid, self.mm.servers)
        self.mm.write("DELETE FROM match_pool WHERE server_id = ?", (sid,))
        self.later(matchmaking.POOL_READ, [s["key"] for s in match["slots"]])
        self.assertNotIn(sid, self.mm.servers)

    def test_limits_by_address(self):
        here, there = "192.0.2.1", "198.51.100.7"
        keys = [self.key(guest=True) for _ in range(matchmaking.MEMBERS_PER_ADDRESS)]
        for key in keys:
            self.assertTrue(self.mm.allow(key, here))
        # (no more new keys from there this hour; the ones it has go on)
        self.assertFalse(self.mm.allow(self.key(guest=True), here))
        self.assertTrue(self.mm.allow(keys[0], here))
        self.assertTrue(self.mm.allow(self.key(guest=True), there))
        # (searching at once from one address)
        for key in keys[:matchmaking.TICKETS_PER_ADDRESS]:
            self.assertEqual(self.search(key, "rumble")["state"], "searching")
        with self.assertRaises(matchmaking.Refused) as refused:
            self.search(keys[matchmaking.TICKETS_PER_ADDRESS], "rumble")
        self.assertEqual((refused.exception.status, refused.exception.reason), (429, "busy"))
        # (requests an hour)
        self.clock.now += 3601
        busy = self.key()
        self.mm.address_requests[self.mm.address_tag(there)] = [self.clock.now] * matchmaking.REQUESTS_PER_ADDRESS
        self.assertFalse(self.mm.allow(busy, there))
        # (no address kept: a salted tag only)
        self.assertNotIn(here, json.dumps([list(self.mm.address_requests), list(self.mm.address_members),
                                           list(self.mm.address_of.values())]))

    def test_members_who_went_away_are_forgotten(self):
        gone, staying = self.key(), self.key()
        self.mm.allow(gone, "192.0.2.1")
        self.ask(gone, players=2)
        self.search(staying, "rumble")
        self.later(matchmaking.FORGET_AFTER + 3, [staying])
        for table in (self.mm.seen, self.mm.players, self.mm.address_of, self.mm.requests):
            self.assertNotIn(gone, table)
        self.assertIn(self.ask(staying)["state"], ("searching", "no_game"))
        self.assertIn(staying, self.mm.seen)
        # (the address's count of new keys goes with its hour)
        self.later(3600, [staying])
        self.assertEqual(self.mm.address_members, {})

    def test_players_who_stopped_asking_hold_no_server(self):
        keys, match = self.formed()
        sid = "s" + "1" * 16
        self.clock.now += matchmaking.MEMBER_FRESH + 1
        self.pool(sid)
        self.poll_all(keys[:7])
        self.mm.tick()
        # (one machine silent: no server for it)
        self.assertEqual((match["state"], self.pool(sid)), ("looking", {}))
        self.clock.now += matchmaking.LEADER_SILENT
        self.poll_all(keys[:7])
        self.mm.tick()
        # (the silent one's ticket out, the rest back in at the front, no rows)
        self.assertNotIn(match["id"], self.mm.matches)
        self.assertEqual(self.ask(keys[7])["state"], "idle")
        self.assertEqual({self.ask(k)["state"] for k in keys[:7]}, {"searching"})
        self.assertTrue(all(self.mm.ticket_of(k)["front"] for k in keys[:7]))
        self.assertIsNone(self.mm.rows(match["id"])["game"])

    def test_no_server_in_time_puts_the_match_back_in_the_queue(self):
        keys, match = self.formed()
        self.later(matchmaking.LOOKING_LIMIT + 3, keys)
        self.assertNotIn(match["id"], self.mm.matches)
        # (formed again at once with the same players, still nothing kept)
        again = self.only_match()
        self.assertEqual({s["key"] for s in again["slots"]}, set(keys))
        self.assertIsNone(self.mm.rows(match["id"])["game"])
        # (and the search ends as any other at the limit)
        self.later(matchmaking.SEARCH_LIMIT, keys)
        self.assertEqual({self.ask(k)["state"] for k in keys}, {"no_game"})

    def test_a_dodge_is_only_a_cancel_after_the_game_was_shown(self):
        party = self.party(2)
        self.search(party[0])
        solos = [self.key() for _ in range(6)]
        for key in solos:
            self.search(key)
        self.mm.tick()
        match = self.only_match()
        sid = "s" + "1" * 16
        self.pool(sid)
        self.mm.tick()
        # (the member never asked: no server for them yet)
        self.assertEqual(match["state"], "looking")
        self.ask(party[1])
        self.mm.tick()
        self.pool(sid, state="reserved", id=match["id"])
        self.assertEqual(match["state"], "reserved")
        # (a member's cancel before anything was shown: refused)
        with self.assertRaises(matchmaking.Refused) as refused:
            self.ask(party[1], action="cancel")
        self.assertEqual(refused.exception.reason, "leader")
        # (a leader's cancel before the game was shown: a plain cancel)
        self.ask(solos[0], action="cancel")
        rows = self.mm.rows(match["id"])
        self.assertEqual((rows["game"]["state"], rows["game"]["reason"]), ("cancelled", "cancel"))
        self.assertEqual(sum(p["dodged"] + p["no_show"] for p in rows["players"]), 0)
        self.assertEqual(self.ask(solos[0])["state"], "idle")
        self.assertEqual({self.ask(k)["state"] for k in party + solos[1:]}, {"searching"})
        # (shown the game, then cancelled: a dodge, on that player alone)
        late = self.key()
        self.search(late)
        self.pool(sid)
        self.pool(sid)
        self.mm.tick()
        match = self.only_match()
        self.pool(sid, state="waiting", id=match["id"], invite="cd" * 22)
        self.assertEqual(self.ask(party[1])["state"], "found")
        self.ask(party[1], action="cancel")
        rows = self.mm.rows(match["id"])
        self.assertEqual([p["account"] for p in rows["players"] if p["dodged"]], [party[1][2:]])
        self.assertEqual(sum(p["no_show"] for p in rows["players"]), 0)
        self.assertEqual([self.ask(k)["state"] for k in party], ["idle", "idle"])
        self.assertEqual({self.ask(k)["state"] for k in solos[1:] + [late]}, {"searching"})

    def test_failed_is_kept_and_limited(self):
        keys = [self.key() for _ in range(8)]
        for round_ in range(matchmaking.FAILED_MOST + 1):
            match = self.found_match(keys) if round_ == 0 else None
            if match is None:
                self.mm.tick()
                match = self.only_match()
                self.pool()
                self.pool()
                self.mm.tick()
                self.pool(state="waiting", id=match["id"], invite="cd" * 22)
                self.poll_all(keys)
            self.ask(keys[0], action="failed", match=match["id"])
            rows = self.mm.rows(match["id"])
            self.assertEqual([p["account"] for p in rows["players"] if p["failed"]], [keys[0][2:]])
            if round_ < matchmaking.FAILED_MOST:
                self.assertEqual(rows["game"]["reason"], "unreachable")
                self.pool(state="waiting", id=match["id"], invite="cd" * 22)
            else:
                # (said once too often this hour: the match goes on)
                self.assertIn(match["id"], self.mm.matches)
                self.assertEqual(self.ask(keys[1])["state"], "found")

    def test_a_server_gone_marks_no_one(self):
        keys = [self.key() for _ in range(8)]
        match = self.found_match(keys)
        self.later(matchmaking.SERVER_SILENT + 3, keys)
        rows = self.mm.rows(match["id"])
        self.assertEqual(rows["game"]["reason"], "server_gone")
        self.assertEqual(sum(p["no_show"] + p["dodged"] + p["failed"] for p in rows["players"]), 0)

    def test_parties_of_two_three_and_four(self):
        # (each machine says its own local players, 1, as the game does; the
        # site counts the party)
        for size in (2, 3, 4):
            party = self.party(size)
            for key in party:
                self.ask(key, players=1)
            self.assertEqual(self.search(party[0], players=1)["state"], "searching")
            self.assertEqual(self.mm.ticket_of(party[0])["size"], size)
            self.assertEqual(self.ask(party[-1])["search"]["searching"], self.mm.searching("team_slayer"))
            self.ask(party[0], action="cancel")
        # (a party of four and four solos: four on four, the party on one team)
        party = self.party(4)
        self.search(party[0], players=1)
        for _ in range(4):
            self.search(self.key(), players=1)
        self.mm.tick()
        match = self.only_match()
        teams = {s["team"] for s in match["slots"] if s["key"] in party}
        self.assertEqual(len(teams), 1)
        self.assertEqual(sum(s["players"] for s in match["slots"]), 8)
        # (a leader that sent the party's size as its own players: refused,
        # the reason the game sends its local players only)
        party = self.party(4)
        with self.assertRaises(matchmaking.Refused) as refused:
            self.search(party[0], players=4)
        self.assertEqual(refused.exception.reason, "party_size")

    def test_a_ticket_is_made_again_while_the_match_is_on(self):
        keys = [self.key() for _ in range(8)]
        match = self.found_match(keys)
        first = matchmaking.read_ticket(bytes.fromhex(self.ask(keys[4])["found"]["ticket"]), ed25519.public_key(SEED))
        self.pool(state="playing", id=match["id"])
        for _ in range((matchmaking.TICKET_LIFETIME - matchmaking.TICKET_RENEW) // 5):
            self.clock.now += 5
            self.pool(state="playing", id=match["id"])
            self.mm.tick()
        self.assertEqual(self.mm.match_of(keys[4]), match)
        found = self.ask(keys[4])["found"]
        second = matchmaking.read_ticket(bytes.fromhex(found["ticket"]), ed25519.public_key(SEED))
        self.assertGreater(second["issued"], first["issued"])
        self.assertEqual((second["match"], second["slot"], second["account"]),
                         (first["match"], first["slot"], first["account"]))
        self.assertEqual(found["expires"], second["expires"])
        self.assertGreater(second["expires"], self.clock.now + matchmaking.TICKET_RENEW)

    def test_a_leaders_search_never_pulls_a_member_out_of_a_match(self):
        keys = [self.key() for _ in range(8)]
        match = self.found_match(keys)
        leader = self.key()
        party = {"id": "p", "leader": leader, "members": [leader, keys[3]]}
        self.parties[leader] = self.parties[keys[3]] = party
        with self.assertRaises(matchmaking.Refused) as refused:
            self.search(leader, "rumble")
        self.assertEqual(refused.exception.reason, "busy")
        self.assertEqual(self.mm.match_of(keys[3]), match)
        self.assertEqual(self.ask(keys[3])["state"], "found")

    def test_a_match_played_on_a_server_taken_out_of_the_pool_ends_as_played(self):
        keys = [self.key() for _ in range(8)]
        match = self.found_match(keys)
        sid = "s" + "1" * 16
        self.pool(sid, state="playing", id=match["id"])
        self.assertTrue(self.mm.set_pool(sid, False, "admin"))
        # (it keeps polling while the game goes on, and isn't given another)
        for _ in range(6):
            self.clock.now += 5
            self.mm.server_polled(sid, matchmaking.clean_match({"state": "playing", "playlists": ["team_slayer"],
                                                                "id": match["id"]}))
            self.poll_all(keys)
            self.mm.tick()
        self.assertIn(match["id"], self.mm.matches)
        self.assertEqual(self.ask(keys[0])["state"], "found")
        result = {"id": match["id"], "completed": True, "seconds": 30, "team_scores": [5, 3],
                  "players": [{"account": k[2:], "team": 0, "score": 1, "kills": 1, "deaths": 0} for k in keys]}
        self.mm.server_polled(sid, matchmaking.clean_match({"state": "done", "playlists": ["team_slayer"],
                                                            "id": match["id"], "result": result}))
        self.assertEqual(self.mm.rows(match["id"])["game"]["state"], "completed")
        # (then it is out: idle and left alone)
        self.mm.server_polled(sid, matchmaking.clean_match({"state": "idle", "playlists": ["team_slayer"]}))
        self.assertNotIn(sid, self.mm.servers)

    def test_an_older_database_gets_the_failed_column(self):
        old = sqlite3.connect(":memory:", check_same_thread=False)
        old.executescript("""
            CREATE TABLE match_players (
                match_id TEXT NOT NULL, account TEXT NOT NULL, kind TEXT NOT NULL, party TEXT NOT NULL DEFAULT '',
                slot INTEGER NOT NULL, team INTEGER, players INTEGER NOT NULL DEFAULT 1,
                arrived INTEGER NOT NULL DEFAULT 0, score INTEGER, kills INTEGER, deaths INTEGER,
                quit INTEGER NOT NULL DEFAULT 0, dodged INTEGER NOT NULL DEFAULT 0, no_show INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (match_id, account));
            INSERT INTO match_players (match_id, account, kind, slot) VALUES ('m', 'a', 'guest', 0);""")
        matchmaking.Matchmaking(old, threading.RLock(), SEED, clock=self.clock)
        self.assertEqual(old.execute("SELECT failed FROM match_players").fetchall(), [(0,)])
        # (and again: nothing to add)
        matchmaking.Matchmaking(old, threading.RLock(), SEED, clock=self.clock)

    def test_status_cleaning(self):
        self.assertIsNone(matchmaking.clean_match(None))
        self.assertIsNone(matchmaking.clean_match({"state": "dancing"}))
        clean = matchmaking.clean_match({"state": "waiting", "id": "zz", "invite": "192.0.2.8", "playlists": ["ok", "No!"],
                                         "arrived": ["a" * 32, "192.0.2.8"], "result": {"id": "b" * 32, "players": [
                                             {"account": "c" * 32, "score": "x", "kills": -1, "address": "192.0.2.8"}]}})
        self.assertEqual(clean["playlists"], ["ok"])
        self.assertNotIn("id", clean)
        self.assertNotIn("invite", clean)
        self.assertEqual(clean["arrived"], ["a" * 32])
        self.assertNotIn("192.0.2.8", json.dumps(clean))
        self.assertEqual(clean["result"]["players"][0]["kills"], None)
        self.assertEqual((clean["result"]["players"][0]["arrived"], clean["result"]["players"][0]["no_show"]),
                         (True, False))
        players = matchmaking.clean_match({"state": "done", "result": {"id": "b" * 32, "players": [
            {"account": "c" * 32, "arrived": False, "no_show": True}, {"account": "d" * 32, "no_show": True}]}})
        self.assertEqual([(p["arrived"], p["no_show"]) for p in players["result"]["players"]],
                         [(False, True), (True, False)])

    def test_the_playlists_file(self):
        playlists = {p["id"]: p for p in matchmaking.load_playlists() if p["title"] == "halo1"}
        self.assertEqual(list(playlists), ["rumble", "team_slayer", "objective", "big_team"])
        self.assertEqual((playlists["team_slayer"]["min_players"], playlists["team_slayer"]["max_players"],
                          playlists["team_slayer"]["largest_party"], playlists["team_slayer"]["teams"]), (4, 8, 4, 2))
        self.assertEqual((playlists["rumble"]["min_players"], playlists["rumble"]["max_players"],
                          playlists["rumble"]["teams"]), (2, 8, 0))
        self.assertEqual((playlists["big_team"]["min_players"], playlists["big_team"]["max_players"],
                          playlists["big_team"]["teams"]), (8, 16, 2))
        stock = {"bloodgulch", "prisoner", "damnation", "hangemhigh", "sidewinder", "chillout", "boardingaction",
                 "wizard", "ratrace", "longest", "beavercreek", "carousel", "putput"}
        # (Custom Edition's stock maps only in a playlist that needs them as a
        # whole; the name stays plain, the game hides the playlist from players
        # without them)
        custom_edition = {"deathisland@ce", "infinity@ce", "dangercanyon@ce"}
        for playlist in playlists.values():
            maps = {e["map"] for e in playlist["entries"]}
            self.assertNotIn("Custom Edition", playlist["name"])
            if maps - stock:
                self.assertEqual(playlist["needs"], "ce")
            self.assertLessEqual(maps, stock | custom_edition)
            # (each Custom Edition map's entry needs the "ce" set; an Xbox
            # map's none)
            for entry in playlist["entries"]:
                self.assertEqual(entry["needs"], "ce" if entry["map"] in custom_edition else "")
        # (Big Team needs Custom Edition's maps as a whole, Xbox maps and all:
        # a copy without them doesn't list it)
        self.assertEqual(matchmaking.needs_of(playlists["big_team"]), ["ce"])

    def test_halo_2_and_halo_3_playlists_in_the_file(self):
        everything = matchmaking.load_playlists()
        self.assertEqual(len({p["id"] for p in everything}), len(everything))
        for title, prefix, names in (("halo2", "h2_", ["Rumble Pit", "Team Slayer", "Team Skirmish", "Big Team Battle"]),
                                     ("halo3", "h3_", ["Lone Wolves", "Team Slayer", "Team Objective", "Big Team Battle"])):
            playlists = [p for p in everything if p["title"] == title]
            self.assertEqual([p["name"] for p in playlists], names)
            for playlist in playlists:
                self.assertTrue(playlist["id"].startswith(prefix))
                # (the [C] servers' files: MCC's, as a whole)
                self.assertEqual(matchmaking.needs_of(playlist), ["mcc"])
                for entry in playlist["entries"]:
                    self.assertIn(entry["game_type"], {"slayer", "team_slayer", "ctf", "king", "oddball", "assault",
                                                       "juggernaut", "territories", "bomb"})
                    # (Halo 1's map names never: a Halo 2 server plays its own)
                    self.assertNotIn("@", entry["map"])
            # (free for all alone, as Halo 2's and Halo 3's own were)
            self.assertEqual(playlists[0]["largest_party"], 1)
        # (one ID twice: the file refused)
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        path = Path(folder.name) / "playlists.json"
        playlist = {"id": "x", "name": "X", "teams": 0, "min_players": 2, "max_players": 4, "largest_party": 4,
                    "entries": [{"map": "lockout", "game_type": "slayer"}]}
        path.write_text(json.dumps({"playlists": [playlist, dict(playlist, title="halo2")]}))
        with self.assertRaises(ValueError):
            matchmaking.load_playlists(path)

    def test_a_bad_map_set_in_the_playlists_file(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        path = Path(folder.name) / "playlists.json"
        playlist = {"id": "x", "name": "X", "teams": 0, "min_players": 2, "max_players": 4, "largest_party": 4,
                    "entries": [{"map": "bloodgulch", "game_type": "slayer", "needs": "Custom Edition"}]}
        path.write_text(json.dumps({"playlists": [playlist]}))
        with self.assertRaises(ValueError):
            matchmaking.load_playlists(path)
        playlist["entries"][0]["needs"] = "ce"
        path.write_text(json.dumps({"playlists": [playlist]}))
        self.assertEqual(matchmaking.load_playlists(path)[0]["entries"][0]["needs"], "ce")

    def test_ticket_layout(self):
        ticket = matchmaking.make_ticket(SEED, "11" * 16, "s" + "22" * 8, "33" * 16, 5, None, 2, 1000)
        self.assertEqual(ticket[:4], b"CMTK")
        self.assertEqual(list(ticket[4:8]), [1, 2, 255, 5])
        self.assertEqual(int.from_bytes(ticket[8:12], "little"), 1000)
        self.assertEqual(int.from_bytes(ticket[12:16], "little"), 1000 + matchmaking.TICKET_LIFETIME)
        self.assertEqual(ticket[16:32], bytes([0x11] * 16))
        self.assertEqual(ticket[32:40], bytes([0x22] * 8))
        self.assertEqual(ticket[40:56], bytes([0x33] * 16))
        self.assertTrue(ed25519.verify(ed25519.public_key(SEED), b"delta match ticket v1\n" + ticket[:64], ticket[64:]))


if __name__ == "__main__":
    unittest.main()
