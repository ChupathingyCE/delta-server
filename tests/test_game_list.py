# SPDX-FileCopyrightText: 2026 Milenko x Horrible Dev
# SPDX-License-Identifier: MIT
"""The game list's announcements: whose listing an invite's is, and the
part of the list kept for games signed by their hosts:
python3 -m unittest tests.test_game_list"""

import secrets
import time
import unittest

import ed25519
import game_list

NOW = 1_800_000_000


class Host:
    """a host's key, and its invite (the key's slot, then 32 hex digits)"""

    def __init__(self):
        self.seed = secrets.token_bytes(32)
        self.key = ed25519.public_key(self.seed)
        self.invite = game_list.key_slot(self.key) + secrets.token_hex(16)

    def form(self, stamp: int = NOW, invite: str = None, **fields) -> dict:
        invite = invite or self.invite
        message = game_list.ANNOUNCE_SIGNATURE_LABEL + f"\n{invite}\n{stamp}".encode()
        form = dict(invite=invite, name="Blood Gulch CTF", map="bloodgulch", engine="1", players="3",
                    maximum_players="16", host_key=self.key.hex(), host_time=str(stamp),
                    host_signature=ed25519.sign(self.seed, message).hex())
        form.update(fields)
        return form


def unsigned(invite: str, **fields) -> dict:
    return dict(dict(invite=invite, name="Halo", map="bloodgulch"), **fields)


class Signature(unittest.TestCase):
    def test_signed(self):
        host = Host()
        self.assertTrue(game_list.host_signed(host.form(), host.invite, NOW))
        self.assertTrue(game_list.host_signed(host.form(NOW - 200), host.invite, NOW))

    def test_not_signed(self):
        host, other = Host(), Host()
        # (no signature fields, an old time, another host's key, another
        # invite's signature, a changed signature)
        self.assertFalse(game_list.host_signed(unsigned(host.invite), host.invite, NOW))
        self.assertFalse(game_list.host_signed(host.form(NOW - 301), host.invite, NOW))
        self.assertFalse(game_list.host_signed(host.form(NOW + 301), host.invite, NOW))
        self.assertFalse(game_list.host_signed(other.form(invite=host.invite), host.invite, NOW))
        self.assertFalse(game_list.host_signed(host.form(), host.invite[:32] + "0" * 32, NOW))
        form = host.form()
        form["host_signature"] = "00" * 64
        self.assertFalse(game_list.host_signed(form, host.invite, NOW))
        form = host.form()
        form["host_key"] = "zz"
        self.assertFalse(game_list.host_signed(form, host.invite, NOW))

    def test_parse_announce(self):
        host = Host()
        stamp = int(time.time())
        self.assertEqual(game_list.parse_announce(host.form(stamp))["host_signed"], stamp)
        self.assertEqual(game_list.parse_announce(unsigned(host.invite))["host_signed"], 0)
        # (a signature that does not check: taken as an unsigned announcement)
        form = host.form(stamp)
        form["host_signature"] = "00" * 64
        self.assertEqual(game_list.parse_announce(form)["host_signed"], 0)


class Announce(unittest.TestCase):
    def setUp(self):
        self.now = 1000.0
        self.games = game_list.GameList(clock=lambda: self.now)

    def announce(self, address: str, invite: str, signed: int = 0, **fields) -> str:
        parsed = game_list.parse_announce(unsigned(invite, **fields))
        parsed["host_signed"] = signed
        return self.games.announce(address, parsed)

    def test_unsigned_as_before(self):
        invite = secrets.token_hex(32)
        self.assertEqual(self.announce("192.0.2.1", invite), "")
        self.assertEqual(self.announce("192.0.2.1", invite, name="Again"), "")
        self.assertEqual(self.announce("192.0.2.2", invite), "the invite is listed from another address")
        self.assertEqual(self.games.games[invite]["name"], "Again")

    def test_signed_takes_an_unsigned_listing(self):
        invite = secrets.token_hex(32)
        self.assertEqual(self.announce("192.0.2.2", invite, name="Elsewhere"), "")
        self.assertEqual(self.announce("192.0.2.1", invite, signed=NOW, name="Host"), "")
        self.assertEqual(self.games.games[invite]["name"], "Host")
        self.assertEqual(self.games.games[invite]["address"], "192.0.2.1")
        # (and keeps it: unsigned from elsewhere is refused, and so is from
        # there a copy of its signature, or an older one)
        self.assertNotEqual(self.announce("192.0.2.2", invite, name="Elsewhere"), "")
        self.assertNotEqual(self.announce("192.0.2.2", invite, signed=NOW, name="Elsewhere"), "")
        self.assertNotEqual(self.announce("192.0.2.2", invite, signed=NOW - 5, name="Elsewhere"), "")
        self.assertEqual(self.games.games[invite]["name"], "Host")

    def test_signed_host_moves_address(self):
        invite = secrets.token_hex(32)
        self.assertEqual(self.announce("192.0.2.1", invite, signed=NOW), "")
        # (its own unsigned announcement keeps the signature's time)
        self.assertEqual(self.announce("192.0.2.1", invite), "")
        self.assertEqual(self.games.games[invite]["signed_time"], NOW)
        self.assertEqual(self.announce("192.0.2.9", invite, signed=NOW + 20), "")
        self.assertEqual(self.games.games[invite]["address"], "192.0.2.9")

    def test_withdraw_is_the_listing_address_only(self):
        invite = secrets.token_hex(32)
        self.assertEqual(self.announce("192.0.2.1", invite, signed=NOW), "")
        self.games.withdraw("192.0.2.2", invite)
        self.assertIn(invite, self.games.games)
        self.games.withdraw("192.0.2.1", invite)
        self.assertNotIn(invite, self.games.games)

    def test_part_of_the_list_is_kept_for_signed_games(self):
        self.games.unsigned_games = 3
        for number in range(3):
            self.assertEqual(self.announce(f"192.0.2.{number}", secrets.token_hex(32)), "")
        self.assertEqual(self.announce("192.0.2.50", secrets.token_hex(32)), "the list is full")
        self.assertEqual(self.announce("192.0.2.50", secrets.token_hex(32), signed=NOW), "")
        # (a listed game's own next announcement is still taken)
        listed = next(iter(self.games.games))
        self.assertEqual(self.announce("192.0.2.0", listed), "")

    def test_signed_time_is_not_shown(self):
        invite = secrets.token_hex(32)
        self.assertEqual(self.announce("192.0.2.1", invite, signed=NOW), "")
        self.assertNotIn("signed_time", self.games.snapshot()[0])


if __name__ == "__main__":
    unittest.main()
