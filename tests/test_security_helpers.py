"""Unit tests for NUKE GUARD's pure helpers (no Discord connection needed).

Run: python -m unittest discover -s tests
"""
import os
import sys
import unittest
from collections import deque
from types import SimpleNamespace

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.chdir(os.path.join(os.path.dirname(__file__), ".."))

import discord  # noqa: E402

import antiraid_bot as bot_mod  # noqa: E402


def fake_message(content, mentions=(), role_mentions=()):
    return SimpleNamespace(content=content, mentions=list(mentions),
                           role_mentions=list(role_mentions))


class CountMentions(unittest.TestCase):
    def test_repeated_mentions_count_each_time(self):
        self.assertEqual(bot_mod.count_mentions(fake_message("<@1><@1><@1>")), 3)

    def test_everyone_is_a_mass_mention(self):
        self.assertGreaterEqual(bot_mod.count_mentions(fake_message("@everyone hi")),
                                bot_mod.MENTION_LIMIT)

    def test_here_is_a_mass_mention(self):
        self.assertGreaterEqual(bot_mod.count_mentions(fake_message("@here hi")),
                                bot_mod.MENTION_LIMIT)

    def test_plain_text(self):
        self.assertEqual(bot_mod.count_mentions(fake_message("hello everyone")), 0)


class RecordEvent(unittest.TestCase):
    def setUp(self):
        bot_mod._events.clear()

    def test_burst_trips_at_threshold(self):
        key = "g:u:channelDelete"
        self.assertEqual(bot_mod._record_event(key, 100.0, 10, 3), (1, False))
        self.assertEqual(bot_mod._record_event(key, 101.0, 10, 3), (2, False))
        self.assertEqual(bot_mod._record_event(key, 102.0, 10, 3), (3, True))

    def test_slow_drip_trips_long_window(self):
        # 2 bans every 31s never trips "3 in 30s", but 9 inside 5 minutes must trip.
        key = "g:u:memberBan"
        tripped = False
        for i in range(9):
            _, tripped = bot_mod._record_event(key, 1000.0 + i * 31, 30, 3)
        self.assertTrue(tripped)

    def test_old_events_expire(self):
        key = "g:u:memberBan"
        bot_mod._record_event(key, 0.0, 30, 3)
        count, tripped = bot_mod._record_event(key, 10000.0, 30, 3)
        self.assertEqual((count, tripped), (1, False))


class RoleEscalation(unittest.TestCase):
    def entry(self, before, after):
        return SimpleNamespace(before=SimpleNamespace(permissions=before),
                               after=SimpleNamespace(permissions=after))

    def test_admin_grant_detected(self):
        e = self.entry(discord.Permissions.none(), discord.Permissions(administrator=True))
        self.assertEqual(bot_mod._role_escalation(e), {"administrator"})

    def test_raw_bitfield(self):
        e = self.entry(0, discord.Permissions(manage_roles=True).value)
        self.assertEqual(bot_mod._role_escalation(e), {"manage_roles"})

    def test_harmless_change_ignored(self):
        e = self.entry(discord.Permissions.none(), discord.Permissions(send_messages=True))
        self.assertEqual(bot_mod._role_escalation(e), set())

    def test_removal_ignored(self):
        e = self.entry(discord.Permissions(administrator=True), discord.Permissions.none())
        self.assertEqual(bot_mod._role_escalation(e), set())


class Serialization(unittest.TestCase):
    def test_round_trip(self):
        data = {"123": {"enabled": True, "trusted": [3, 1], "name": "x"}}
        # set-like lists (trusted) are stored sorted
        self.assertEqual(bot_mod.from_py(bot_mod.to_py(data)),
                         {"123": {"enabled": True, "trusted": [1, 3], "name": "x"}})

    def test_from_py_never_executes(self):
        with self.assertRaises(ValueError):
            bot_mod.from_py("__import__('os').system('echo pwned')")

    def test_legacy_json_still_reads(self):
        self.assertEqual(bot_mod.from_py('{"a": true, "b": null}'), {"a": True, "b": None})


class Durations(unittest.TestCase):
    def test_parse(self):
        self.assertEqual(bot_mod.parse_duration("for 10 seconds spam"), (10, "spam"))
        self.assertEqual(bot_mod.parse_duration("2h"), (7200, ""))
        self.assertEqual(bot_mod.parse_duration("no number"), (None, "no number"))


if __name__ == "__main__":
    unittest.main()
