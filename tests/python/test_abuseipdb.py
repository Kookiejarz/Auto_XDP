"""Tests for auto_xdp.abuseipdb: fetch, map management, syncer lifecycle."""
from __future__ import annotations

import http.client
import re
import threading
import time
import unittest
from pathlib import Path
from unittest import mock
from urllib.error import URLError

REPO = Path(__file__).resolve().parents[2]


class FakeLpmMap:
    fd = -1

    def __init__(self):
        self._entries: dict[str, int] = {}
        self.closed = False
        # Where the kernel starts refusing entries, whatever size the map
        # reports: a map another writer filled, or one out of memory.
        self.capacity: int | None = None
        self.operations = 0

    def active_keys(self) -> set[str]:
        return set(self._entries)

    def set(self, cidr: str, val: int, dry_run: bool = False) -> bool:
        self.operations += 1
        if self.capacity is not None and cidr not in self._entries and len(self._entries) >= self.capacity:
            return False
        self._entries[cidr] = val
        return True

    def delete(self, cidr: str, dry_run: bool = False) -> bool:
        self.operations += 1
        self._entries.pop(cidr, None)
        return True

    def close(self) -> None:
        self.closed = True


def make_risk_maps(max_entries: int = 1 << 20):
    """BpfRiskMaps over a FakeLpmMap that the kernel reports as holding *max_entries*."""
    from auto_xdp import abuseipdb as mod
    map4 = FakeLpmMap()
    with mock.patch.object(mod, "BpfLpmMap", return_value=map4), \
         mock.patch.object(mod, "map_max_entries", return_value=max_entries) as asked:
        risk_maps = mod.BpfRiskMaps("/fake/v4")
    asked.assert_called_once_with(map4.fd)
    return risk_maps, map4


# ---------------------------------------------------------------------------
# fetch_blocklist
# ---------------------------------------------------------------------------

class TestFetchBlocklist(unittest.TestCase):
    def _import(self):
        from auto_xdp.abuseipdb import fetch_blocklist
        return fetch_blocklist

    def test_returns_ips_skipping_comments_and_blanks(self):
        fetch_blocklist = self._import()
        body = "# comment\n1.2.3.4\n\n5.6.7.8\n# another\n9.10.11.12\n"
        with mock.patch("urllib.request.urlopen") as m:
            m.return_value.__enter__ = lambda s: s
            m.return_value.__exit__ = mock.Mock(return_value=False)
            m.return_value.read.return_value = body.encode()
            result = fetch_blocklist("s10030d", "https://example.com")
        self.assertEqual(result, ["1.2.3.4", "5.6.7.8", "9.10.11.12"])

    def test_a_network_error_is_a_failed_fetch_that_names_the_file_and_the_reason(self):
        from auto_xdp.abuseipdb import FetchFailed
        fetch_blocklist = self._import()
        with mock.patch("urllib.request.urlopen", side_effect=URLError("timeout")), \
             self.assertRaises(FetchFailed) as failed:
            fetch_blocklist("s10030d", "https://example.com")
        self.assertIn("https://example.com/abuseipdb-s100-30d.ipv4", str(failed.exception))
        self.assertIn("timeout", str(failed.exception))

    def test_a_response_that_ends_before_its_announced_length_is_a_failed_fetch(self):
        from auto_xdp.abuseipdb import FetchFailed
        fetch_blocklist = self._import()
        with mock.patch("urllib.request.urlopen") as m, self.assertRaises(FetchFailed):
            m.return_value.__enter__ = lambda s: s
            m.return_value.__exit__ = mock.Mock(return_value=False)
            # What read() raises when the server closes mid-body; not an OSError.
            m.return_value.read.side_effect = http.client.IncompleteRead(b"1.2.3.4\n", 992)
            fetch_blocklist("s10030d", "https://example.com")

    def test_a_base_url_without_a_scheme_is_a_failed_fetch(self):
        from auto_xdp.abuseipdb import FetchFailed
        fetch_blocklist = self._import()
        # How urlopen refuses such a URL, before it connects anywhere.
        refusal = ValueError("unknown url type: 'lists.example.com/abuseipdb-s100-30d.ipv4'")
        with mock.patch("urllib.request.urlopen", side_effect=refusal), self.assertRaises(FetchFailed):
            fetch_blocklist("s10030d", "lists.example.com")

    def test_every_source_the_configuration_accepts_names_its_own_file(self):
        import auto_xdp.config as cfg_mod
        fetch_blocklist = self._import()
        asked = []

        def urlopen(url, timeout):
            asked.append(url)
            return mock.MagicMock(**{"__enter__.return_value.read.return_value": b"192.0.2.1\n"})

        with mock.patch("urllib.request.urlopen", urlopen):
            for source, _filename in cfg_mod.ABUSEIPDB_SOURCE_FILES:
                cfg_mod.parse_toml_config({"abuseipdb": {"sources": [source]}})
                self.assertEqual(fetch_blocklist(source, "https://example.com/"), ["192.0.2.1"])
        self.assertEqual(asked, [
            f"https://example.com/abuseipdb-s100-{window}.ipv4"
            for window in ("1d", "3d", "7d", "14d", "30d", "60d", "90d", "120d")])

    def test_uses_correct_filename(self):
        fetch_blocklist = self._import()
        with mock.patch("urllib.request.urlopen") as m:
            m.return_value.__enter__ = lambda s: s
            m.return_value.__exit__ = mock.Mock(return_value=False)
            m.return_value.read.return_value = b""
            fetch_blocklist("s10030d", "https://base.example.com")
            called_url = m.call_args[0][0]
        self.assertIn("abuseipdb-s100-30d.ipv4", called_url)
        self.assertTrue(called_url.startswith("https://base.example.com"))

    def test_strips_inline_comments_after_ips(self):
        # borestad lists annotate each IP: "1.0.164.165      # TH  AS23969   TOT ..."
        fetch_blocklist = self._import()
        body = (
            "1.0.164.165      # TH  AS23969   TOT Public Company Limited\n"
            "# full-line comment\n"
            "2.3.4.5\t# inline tab\n"
            "\n"
            "6.7.8.9\n"
        )
        with mock.patch("urllib.request.urlopen") as m:
            m.return_value.__enter__ = lambda s: s
            m.return_value.__exit__ = mock.Mock(return_value=False)
            m.return_value.read.return_value = body.encode()
            result = fetch_blocklist("s10030d", "https://example.com")
        self.assertEqual(result, ["1.0.164.165", "2.3.4.5", "6.7.8.9"])

    def test_strips_whitespace_from_lines(self):
        fetch_blocklist = self._import()
        body = "  1.2.3.4  \n\t5.6.7.8\t\n"
        with mock.patch("urllib.request.urlopen") as m:
            m.return_value.__enter__ = lambda s: s
            m.return_value.__exit__ = mock.Mock(return_value=False)
            m.return_value.read.return_value = body.encode()
            result = fetch_blocklist("s10030d", "https://example.com")
        self.assertEqual(result, ["1.2.3.4", "5.6.7.8"])


# ---------------------------------------------------------------------------
# BpfRiskMaps
# ---------------------------------------------------------------------------

class TestBpfRiskMaps(unittest.TestCase):
    def _make(self, max_entries: int = 1 << 20):
        return make_risk_maps(max_entries)

    def test_replace_all_writes_v4_with_slash32(self):
        rm, map4 = self._make()
        rm.replace_all(["1.2.3.4"])
        self.assertIn("1.2.3.4/32", map4._entries)

    def test_replace_all_skips_v6_addresses(self):
        rm, map4 = self._make()
        v4 = rm.replace_all(["1.2.3.4", "2001:db8::1", "5.6.7.8"])
        self.assertEqual(v4, 2)
        self.assertEqual(set(map4._entries), {"1.2.3.4/32", "5.6.7.8/32"})

    def test_replace_all_preserves_existing_cidr_notation(self):
        rm, map4 = self._make()
        rm.replace_all(["10.0.0.0/8"])
        self.assertIn("10.0.0.0/8", map4._entries)

    def test_replace_all_clears_previous_entries(self):
        rm, map4 = self._make()
        rm.replace_all(["1.2.3.4"])
        rm.replace_all(["5.6.7.8"])
        self.assertNotIn("1.2.3.4/32", map4._entries)
        self.assertIn("5.6.7.8/32", map4._entries)

    def test_replace_all_with_an_empty_list_empties_the_map(self):
        rm, map4 = self._make()
        rm.replace_all(["1.2.3.4"])
        self.assertEqual(rm.replace_all([]), 0)
        self.assertEqual(map4._entries, {})

    def test_replace_all_skips_comments_and_blanks(self):
        rm, _ = self._make()
        v4 = rm.replace_all(["# comment", "", "1.2.3.4"])
        self.assertEqual(v4, 1)

    def test_replace_all_dedupes_repeated_v4(self):
        rm, map4 = self._make()
        v4 = rm.replace_all(["1.2.3.4", "1.2.3.4", "5.6.7.8"])
        self.assertEqual(v4, 2)
        self.assertEqual(set(map4._entries), {"1.2.3.4/32", "5.6.7.8/32"})

    def test_replace_all_logs_warning_when_v4_overflows(self):
        rm, map4 = self._make()
        map4.capacity = 2
        with self.assertRaises(RuntimeError):
            rm.replace_all(["1.1.1.1", "2.2.2.2", "3.3.3.3", "4.4.4.4"])
        self.assertEqual(map4._entries, {})

    def test_replace_all_rejects_invalid_input_before_mutating(self):
        rm, map4 = self._make()
        rm.replace_all(["1.2.3.4"])
        with self.assertRaises(ValueError):
            rm.replace_all(["5.6.7.8", "not-an-ip"])
        self.assertEqual(map4._entries, {"1.2.3.4/32": 1})
        self.assertEqual(map4.operations, 1)

    def test_replace_all_keeps_previous_entries_when_update_fails(self):
        rm, map4 = self._make()
        rm.replace_all(["1.2.3.4"])
        map4.capacity = 1
        with self.assertRaises(RuntimeError):
            rm.replace_all(["5.6.7.8"])
        self.assertEqual(map4._entries, {"1.2.3.4/32": 1})

    def test_a_list_larger_than_the_map_is_refused_before_any_map_operation(self):
        rm, map4 = self._make(max_entries=3)
        rm.replace_all(["9.9.9.9"])
        with self.assertRaises(RuntimeError) as refused, self.assertNoLogs("auto_xdp", level="WARNING"):
            rm.replace_all(["1.0.0.1", "1.0.0.2", "1.0.0.3", "1.0.0.4"])
        self.assertEqual(str(refused.exception), "the sources list 4 addresses and the map holds 3")
        self.assertEqual(map4._entries, {"9.9.9.9/32": 1})
        self.assertEqual(map4.operations, 1)

    def test_a_list_that_fits_only_without_the_old_one_is_refused_and_says_so(self):
        # Staging writes the new list before it removes the old one.
        rm, map4 = self._make(max_entries=4)
        rm.replace_all(["9.9.9.1", "9.9.9.2", "9.9.9.3"])
        with self.assertRaises(RuntimeError) as refused:
            rm.replace_all(["1.0.0.1", "1.0.0.2", "9.9.9.3"])
        self.assertEqual(
            str(refused.exception),
            "old and new entries together need room for 5 addresses and the map holds 4")
        self.assertEqual(set(map4._entries), {"9.9.9.1/32", "9.9.9.2/32", "9.9.9.3/32"})
        self.assertEqual(map4.operations, 3)

    def test_a_list_that_fills_the_map_exactly_is_loaded(self):
        rm, map4 = self._make(max_entries=4)
        rm.replace_all(["9.9.9.1", "9.9.9.2"])
        self.assertEqual(rm.replace_all(["1.0.0.1", "1.0.0.2", "9.9.9.2"]), 3)
        self.assertEqual(set(map4._entries), {"1.0.0.1/32", "1.0.0.2/32", "9.9.9.2/32"})

    def test_add_all_counts_what_the_map_already_holds(self):
        rm, map4 = self._make(max_entries=3)
        rm.replace_all(["9.9.9.1", "9.9.9.2"])
        with self.assertRaises(RuntimeError) as refused:
            rm.add_all(["1.0.0.1", "1.0.0.2"])
        self.assertEqual(
            str(refused.exception),
            "old and new entries together need room for 4 addresses and the map holds 3")
        self.assertEqual(map4.operations, 2)
        self.assertEqual(rm.add_all(["1.0.0.1", "9.9.9.2"]), 2)

    def test_the_size_is_that_of_the_map_that_was_opened(self):
        # A generation loaded before an upgrade keeps its smaller map.
        old, _ = self._make(max_entries=2)
        new, _ = self._make(max_entries=3)
        ips = ["1.0.0.1", "1.0.0.2", "1.0.0.3"]
        with self.assertRaises(RuntimeError):
            old.replace_all(ips)
        self.assertEqual(new.replace_all(ips), 3)

    def test_replace_all_no_warning_when_no_overflow(self):
        rm, _ = self._make()
        with self.assertNoLogs("auto_xdp.abuseipdb", level="WARNING"):
            rm.replace_all(["1.1.1.1", "5.6.7.8"])

    def test_add_all_adds_and_removes_nothing(self):
        rm, map4 = self._make()
        rm.replace_all(["1.2.3.4", "9.9.9.9"])
        self.assertEqual(rm.add_all(["5.6.7.8", "1.2.3.4", "2001:db8::1"]), 2)
        self.assertEqual(set(map4._entries), {"1.2.3.4/32", "9.9.9.9/32", "5.6.7.8/32"})
        # Only the entry the map did not hold was written.
        self.assertEqual(map4.operations, 2 + 1)

    def test_add_all_rejects_invalid_input_before_mutating(self):
        rm, map4 = self._make()
        with self.assertRaises(ValueError):
            rm.add_all(["5.6.7.8", "not-an-ip"])
        self.assertEqual(map4.operations, 0)

    def test_add_all_takes_back_what_it_added_when_the_map_fills_up(self):
        rm, map4 = self._make()
        rm.replace_all(["9.9.9.9"])
        map4.capacity = 3
        with self.assertRaises(RuntimeError):
            rm.add_all(["1.0.0.1", "1.0.0.2", "1.0.0.3"])
        self.assertEqual(map4._entries, {"9.9.9.9/32": 1})

    def test_a_cancelled_add_all_stops_at_once(self):
        rm, map4 = self._make()
        ips = [f"1.0.0.{n}" for n in range(1, 9)]
        self.assertIsNone(rm.add_all(ips, lambda: map4.operations >= 3))
        self.assertEqual(map4.operations, 3)

    def test_close_closes_inner_maps(self):
        rm, map4 = self._make()
        rm.close()
        self.assertTrue(map4.closed)

    def _cancel_after(self, map4, operations):
        return lambda: map4.operations >= operations

    def test_a_cancelled_update_stops_at_once_and_undoes_nothing(self):
        rm, map4 = self._make()
        rm.replace_all(["9.9.9.9"])
        ips = [f"1.0.0.{n}" for n in range(1, 9)]
        self.assertIsNone(rm.replace_all(ips, self._cancel_after(map4, 1 + 3)))
        # The old entry and the part of the new list written so far: only ever more blocking.
        self.assertEqual(set(map4._entries), {"9.9.9.9/32", "1.0.0.1/32", "1.0.0.2/32", "1.0.0.3/32"})
        self.assertEqual(map4.operations, 4)

    def test_cancelling_while_stale_entries_are_removed_keeps_the_new_list(self):
        rm, map4 = self._make()
        rm.replace_all(["9.9.9.1", "9.9.9.2", "9.9.9.3"])
        self.assertIsNone(rm.replace_all(["1.0.0.1"], self._cancel_after(map4, 3 + 2)))
        self.assertEqual(set(map4._entries), {"1.0.0.1/32", "9.9.9.2/32", "9.9.9.3/32"})

    def test_cancelling_before_the_first_entry_touches_nothing(self):
        rm, map4 = self._make()
        self.assertIsNone(rm.replace_all(["1.0.0.1", "not-an-ip"], lambda: True))
        self.assertEqual(map4.operations, 0)

    def test_cancelling_during_a_rollback_stops_that_too(self):
        rm, map4 = self._make()
        map4.capacity = 3
        cancel = {"now": False}
        original_set = map4.set

        def failing_set(cidr, val, dry_run=False):
            done = original_set(cidr, val, dry_run)
            cancel["now"] = not done
            return done

        map4.set = failing_set
        with self.assertRaises(RuntimeError):
            rm.replace_all([f"1.0.0.{n}" for n in range(1, 6)], lambda: cancel["now"])
        self.assertEqual(len(map4._entries), 3)

    def _source(self, entries):
        source = FakeLpmMap()
        source._entries = dict.fromkeys(entries, 1)
        return source

    def test_carry_over_copies_another_generations_entries(self):
        from auto_xdp import abuseipdb as mod
        rm, map4 = self._make()
        source = self._source(["1.2.3.4/32", "10.0.0.0/8"])
        with mock.patch.object(mod, "BpfLpmMap", return_value=source) as opened:
            self.assertEqual(rm.carry_over("/live/abuseipdb_v4"), 2)
        opened.assert_called_once_with("/live/abuseipdb_v4", mod.socket.AF_INET)
        self.assertEqual(map4._entries, {"1.2.3.4/32": 1, "10.0.0.0/8": 1})
        self.assertTrue(source.closed)
        self.assertEqual(source.operations, 0)

    def test_carry_over_writes_only_what_is_missing(self):
        from auto_xdp import abuseipdb as mod
        rm, map4 = self._make()
        rm.replace_all(["1.2.3.4"])
        with mock.patch.object(mod, "BpfLpmMap", return_value=self._source(["1.2.3.4/32", "5.6.7.8/32"])):
            self.assertEqual(rm.carry_over("/live/abuseipdb_v4"), 2)
        self.assertEqual(map4.operations, 2)

    def test_carry_over_reports_a_failed_write_and_closes_the_source(self):
        from auto_xdp import abuseipdb as mod
        rm, map4 = self._make()
        map4.capacity = 1
        source = self._source(["1.2.3.4/32", "5.6.7.8/32"])
        with mock.patch.object(mod, "BpfLpmMap", return_value=source), self.assertRaises(OSError):
            rm.carry_over("/live/abuseipdb_v4")
        self.assertTrue(source.closed)

    def test_carry_over_reports_an_unreadable_source(self):
        from auto_xdp import abuseipdb as mod
        rm, map4 = self._make()
        with mock.patch.object(mod, "BpfLpmMap", side_effect=OSError(2, "No such file")), \
             self.assertRaises(OSError):
            rm.carry_over("/live/abuseipdb_v4")
        self.assertEqual(map4.operations, 0)


# ---------------------------------------------------------------------------
# AbuseIPDBSyncer
# ---------------------------------------------------------------------------

class TestAbuseIPDBSyncer(unittest.TestCase):
    def _make_syncer(self, sources=None, refresh_seconds=3600.0):
        from auto_xdp import abuseipdb as mod
        risk_maps, map4 = make_risk_maps()
        syncer = mod.AbuseIPDBSyncer(
            risk_maps,
            base_url="https://example.com",
            sources=sources or ["s10030d"],
            refresh_seconds=refresh_seconds,
        )
        return syncer, risk_maps, map4

    def test_refresh_calls_fetch_once_per_source(self):
        syncer, _, _ = self._make_syncer(sources=["s1003d", "s10030d"])
        with mock.patch("auto_xdp.abuseipdb.fetch_blocklist", return_value=["1.2.3.4"]) as m:
            syncer._refresh()
        self.assertEqual([call.args for call in m.call_args_list],
                         [("s1003d", "https://example.com"), ("s10030d", "https://example.com")])

    def test_refresh_deduplicates_ips_across_sources(self):
        syncer, _, map4 = self._make_syncer(sources=["s1003d", "s10030d"])
        with mock.patch("auto_xdp.abuseipdb.fetch_blocklist", return_value=["1.2.3.4"]):
            syncer._refresh()
        self.assertEqual(len([k for k in map4._entries if "1.2.3.4" in k]), 1)

    def test_refresh_retains_previous_state_when_no_ips_fetched(self):
        from auto_xdp import abuseipdb as mod
        syncer, _, map4 = self._make_syncer()
        map4._entries["1.2.3.4/32"] = 1
        with mock.patch("auto_xdp.abuseipdb.fetch_blocklist", return_value=[]), \
             self.assertRaisesRegex(mod.RefreshIncomplete, "list no addresses; blocklist left as it was"):
            syncer._refresh()
        self.assertEqual(map4._entries, {"1.2.3.4/32": 1})
        self.assertEqual(map4.operations, 0)

    def test_refresh_retains_previous_state_when_blocklist_is_invalid(self):
        from auto_xdp import abuseipdb as mod
        syncer, _, map4 = self._make_syncer()
        map4._entries["1.2.3.4/32"] = 1
        with mock.patch("auto_xdp.abuseipdb.fetch_blocklist", return_value=["invalid"]), \
             self.assertRaisesRegex(mod.MapUpdateFailed, "map update failed .*'invalid'.*; blocklist left as it was"):
            syncer._refresh()
        self.assertEqual(map4._entries, {"1.2.3.4/32": 1})

    def test_start_and_stop_thread(self):
        syncer, _, _ = self._make_syncer(refresh_seconds=3600.0)
        with mock.patch.object(syncer, "_refresh"):
            syncer.start()
            thread = syncer._thread
            self.assertIsNotNone(thread)
            self.assertTrue(thread.is_alive())
            syncer.stop()
            self.assertFalse(thread.is_alive())

    def test_start_is_idempotent(self):
        syncer, _, _ = self._make_syncer(refresh_seconds=3600.0)
        with mock.patch.object(syncer, "_refresh"):
            syncer.start()
            t1 = syncer._thread
            syncer.start()
            t2 = syncer._thread
            self.assertIs(t1, t2)
            syncer.stop()

    def test_a_stopped_syncer_is_not_started_again(self):
        syncer, _, _ = self._make_syncer()
        with mock.patch.object(syncer, "_refresh") as refresh:
            syncer.start()
            syncer.stop()
            refreshes = refresh.call_count
            syncer.start()
            self.assertIsNone(syncer._thread)
            self.assertEqual(refresh.call_count, refreshes)

    def test_a_download_cut_short_does_not_end_the_refresh_thread(self):
        syncer, _, map4 = self._make_syncer()
        syncer._refresh_seconds = 0.01
        cut_short = [http.client.IncompleteRead(b"1.2.3.4\n", 992)]

        def read():
            # The first download ends mid-body; every later one is whole.
            if cut_short:
                raise cut_short.pop()
            return b"1.2.3.4\n5.6.7.8\n"

        with mock.patch("urllib.request.urlopen") as m, \
             self.assertLogs("auto_xdp.abuseipdb", level="WARNING") as logs:
            m.return_value.__enter__ = lambda s: s
            m.return_value.__exit__ = mock.Mock(return_value=False)
            m.return_value.read.side_effect = read
            syncer.start()
            thread = syncer._thread
            deadline = time.monotonic() + 5
            while len(map4._entries) < 2 and thread.is_alive() and time.monotonic() < deadline:
                time.sleep(0.005)
            syncer.stop()
        # The refresh after the failed one loaded the list: the thread lived on.
        self.assertEqual(set(map4._entries), {"1.2.3.4/32", "5.6.7.8/32"})
        self.assertTrue(any("download failed" in line for line in logs.output))
        self.assertFalse(any("Traceback" in line for line in logs.output))

    def test_a_refresh_that_fails_unexpectedly_is_not_the_last(self):
        syncer, _, _ = self._make_syncer()
        syncer._refresh_seconds = 0.01
        refreshed_again = threading.Event()
        refreshes = []

        def refresh():
            refreshes.append(None)
            if len(refreshes) == 1:
                raise KeyError("unforeseen")
            refreshed_again.set()

        with mock.patch.object(syncer, "_refresh", refresh), \
             self.assertLogs("auto_xdp.abuseipdb", level="ERROR") as logs:
            syncer.start()
            self.assertTrue(refreshed_again.wait(5))
            syncer.stop()
        self.assertTrue(any("AbuseIPDB refresh failed" in line for line in logs.output))

    def test_refresh_seconds_clamped_to_minimum_60(self):
        from auto_xdp.abuseipdb import AbuseIPDBSyncer
        from unittest.mock import MagicMock
        syncer = AbuseIPDBSyncer(MagicMock(), refresh_seconds=10.0)
        self.assertEqual(syncer._refresh_seconds, 60.0)

    def test_stop_during_the_download_never_reaches_the_map(self):
        from auto_xdp import abuseipdb as mod
        syncer, risk_maps, map4 = self._make_syncer(sources=["s1003d", "s10030d"])
        downloading, release = threading.Event(), threading.Event()
        fetched = []

        def fetch(source, base_url):
            fetched.append(source)
            downloading.set()
            release.wait(10)
            return ["1.2.3.4", "5.6.7.8"]

        with mock.patch.object(mod, "fetch_blocklist", fetch), \
             mock.patch.object(mod, "STOP_JOIN_SECONDS", 0.05), \
             self.assertNoLogs("auto_xdp.abuseipdb", level="WARNING"):
            syncer.start()
            thread = syncer._thread
            self.assertTrue(downloading.wait(5))
            started = time.monotonic()
            syncer.stop()
            self.assertLess(time.monotonic() - started, 2.0)
            # The download cannot be interrupted, so the thread outlives stop();
            # the map is the caller's to close all the same.
            self.assertTrue(thread.is_alive())
            risk_maps.close()
            release.set()
            thread.join(5)
            self.assertFalse(thread.is_alive())
        self.assertEqual(map4.operations, 0)
        self.assertEqual(fetched, ["s1003d"])

    def test_stop_during_staging_ends_the_update_at_its_next_entry(self):
        from auto_xdp import abuseipdb as mod
        syncer, risk_maps, map4 = self._make_syncer()
        staging = threading.Event()
        original_set = map4.set

        def slow_set(cidr, val, dry_run=False):
            done = original_set(cidr, val, dry_run)
            if map4.operations == 50:
                staging.set()
                syncer._stop.wait(10)
            return done

        map4.set = slow_set
        ips = [f"198.51.{n // 250}.{n % 250 + 1}" for n in range(400)]
        with mock.patch.object(mod, "fetch_blocklist", return_value=ips), \
             self.assertNoLogs("auto_xdp.abuseipdb", level="WARNING"):
            syncer.start()
            thread = syncer._thread
            self.assertTrue(staging.wait(5))
            syncer.stop()
            self.assertFalse(thread.is_alive())
            operations = map4.operations
            risk_maps.close()
        self.assertEqual(operations, 50)
        self.assertEqual(map4.operations, 50)
        self.assertEqual(len(map4._entries), 50)

    def test_stop_waits_for_the_map_operation_in_flight(self):
        from auto_xdp import abuseipdb as mod
        syncer, _, map4 = self._make_syncer()
        inside, release, stopped = threading.Event(), threading.Event(), threading.Event()
        original_set = map4.set

        def blocking_set(cidr, val, dry_run=False):
            inside.set()
            release.wait(10)
            return original_set(cidr, val, dry_run)

        map4.set = blocking_set
        with mock.patch.object(mod, "fetch_blocklist", return_value=["1.2.3.4", "5.6.7.8"]):
            syncer.start()
            self.assertTrue(inside.wait(5))
            stopper = threading.Thread(target=lambda: (syncer.stop(), stopped.set()))
            stopper.start()
            # The request is in the kernel: the map must not be handed back yet.
            self.assertFalse(stopped.wait(0.3))
            release.set()
            self.assertTrue(stopped.wait(5))
            stopper.join(5)
        self.assertEqual(map4.operations, 1)


# ---------------------------------------------------------------------------
# Refreshes that fail: when the next one comes, and what the map keeps
# ---------------------------------------------------------------------------

class CountedWaits:
    """Stands in for the stop flag: records every wait and stops the loop after the last."""

    def __init__(self, rounds: int) -> None:
        self.waits: list[float] = []
        self._rounds = rounds

    def is_set(self) -> bool:
        return len(self.waits) >= self._rounds

    def wait(self, timeout: float) -> bool:
        self.waits.append(timeout)
        return self.is_set()


class TestFailedRefreshes(unittest.TestCase):
    A, B = "s1003d", "s10030d"

    def _make_syncer(self, sources=None, refresh_seconds=3600.0, max_entries=1 << 20):
        from auto_xdp import abuseipdb as mod
        risk_maps, map4 = make_risk_maps(max_entries)
        syncer = mod.AbuseIPDBSyncer(
            risk_maps, base_url="https://example.com", sources=sources or [self.A],
            refresh_seconds=refresh_seconds)
        return syncer, map4

    def _run(self, syncer, rounds):
        """Run the thread's loop here, one list of per-source answers per round.

        An answer is the addresses a source returns, or None for a download
        that fails. Returns the waits between the rounds and the log records.
        """
        from auto_xdp import abuseipdb as mod
        answers = [dict(round_) for round_ in rounds]
        waits = CountedWaits(len(rounds))
        syncer._stop = waits

        def fetch(source, base_url):
            answer = answers[len(waits.waits)][source]
            if answer is None:
                raise mod.FetchFailed(f"{base_url}/{source}: timed out")
            return list(answer)

        with mock.patch.object(mod, "fetch_blocklist", fetch), \
             self.assertLogs("auto_xdp.abuseipdb", level="INFO") as logs:
            syncer._run()
        return waits.waits, logs.records

    def _problems(self, records):
        return [record.getMessage() for record in records if record.levelname != "INFO"]

    def test_a_failed_download_is_retried_after_a_minute_then_ever_later(self):
        syncer, _ = self._make_syncer(refresh_seconds=3600.0)
        waits, _ = self._run(syncer, [{self.A: None}] * 8)
        self.assertEqual(waits, [60.0, 120.0, 240.0, 480.0, 960.0, 1920.0, 3600.0, 3600.0])

    def test_the_retry_never_waits_longer_than_the_refresh_interval(self):
        syncer, _ = self._make_syncer(refresh_seconds=100.0)
        waits, _ = self._run(syncer, [{self.A: None}] * 3)
        self.assertEqual(waits, [60.0, 100.0, 100.0])

    def test_a_success_returns_to_the_normal_interval_and_the_next_failure_starts_over(self):
        syncer, map4 = self._make_syncer(refresh_seconds=3600.0)
        loaded = {self.A: ["1.2.3.4"]}
        waits, _ = self._run(syncer, [{self.A: None}, {self.A: None}, loaded, {self.A: None}, loaded])
        self.assertEqual(waits, [60.0, 120.0, 3600.0, 60.0, 3600.0])
        self.assertEqual(set(map4._entries), {"1.2.3.4/32"})

    def test_every_failed_attempt_logs_one_line_that_says_when_the_next_one_is(self):
        syncer, _ = self._make_syncer(refresh_seconds=3600.0)
        _, records = self._run(syncer, [{self.A: None}, {self.A: None}, {self.A: ["1.2.3.4"]}])
        self.assertEqual(self._problems(records), [
            "AbuseIPDB: download failed (https://example.com/s1003d: timed out); "
            "blocklist left as it was; next attempt in 60s",
            "AbuseIPDB: download failed (https://example.com/s1003d: timed out); "
            "blocklist left as it was; next attempt in 120s",
        ])
        self.assertEqual({record.levelname for record in records}, {"WARNING", "INFO"})

    def test_a_failed_single_source_keeps_the_previous_map(self):
        syncer, map4 = self._make_syncer()
        waits, _ = self._run(syncer, [{self.A: ["1.2.3.4", "5.6.7.8"]}, {self.A: None}])
        self.assertEqual(waits, [3600.0, 60.0])
        self.assertEqual(set(map4._entries), {"1.2.3.4/32", "5.6.7.8/32"})
        self.assertEqual(map4.operations, 2)

    def test_lists_without_any_address_count_as_a_failed_refresh(self):
        syncer, map4 = self._make_syncer()
        map4._entries["1.2.3.4/32"] = 1
        waits, records = self._run(syncer, [{self.A: []}])
        self.assertEqual(waits, [60.0])
        self.assertEqual(self._problems(records), [
            "AbuseIPDB: the sources list no addresses; blocklist left as it was; next attempt in 60s"])
        self.assertEqual(set(map4._entries), {"1.2.3.4/32"})

    def test_a_map_that_cannot_take_the_list_is_an_error_and_is_retried_too(self):
        syncer, map4 = self._make_syncer()
        map4._entries["9.9.9.9/32"] = 1
        map4.capacity = 2
        waits, records = self._run(syncer, [{self.A: ["1.0.0.1", "1.0.0.2", "1.0.0.3"]}])
        self.assertEqual(waits, [60.0])
        self.assertEqual([(record.levelname, record.getMessage()) for record in records], [(
            "ERROR",
            "AbuseIPDB: map update failed (failed to stage AbuseIPDB entry 1.0.0.2/32); "
            "blocklist left as it was; next attempt in 60s",
        )])
        self.assertEqual(set(map4._entries), {"9.9.9.9/32"})

    def test_sources_that_together_exceed_the_map_log_both_numbers_and_load_nothing(self):
        syncer, map4 = self._make_syncer(sources=[self.A, self.B], max_entries=3)
        map4._entries["9.9.9.9/32"] = 1
        waits, records = self._run(syncer, [
            {self.A: ["1.0.0.1", "1.0.0.2"], self.B: ["1.0.0.2", "2.0.0.1", "2.0.0.2"]}])
        self.assertEqual(waits, [60.0])
        self.assertEqual([(record.levelname, record.getMessage()) for record in records], [(
            "ERROR",
            "AbuseIPDB: map update failed (the sources list 4 addresses and the map holds 3); "
            "blocklist left as it was; next attempt in 60s",
        )])
        self.assertEqual(set(map4._entries), {"9.9.9.9/32"})
        self.assertEqual(map4.operations, 0)

    def test_one_failed_source_of_several_adds_the_others_and_removes_nothing(self):
        syncer, map4 = self._make_syncer(sources=[self.A, self.B])
        waits, records = self._run(syncer, [
            {self.A: ["1.0.0.1", "1.0.0.2"], self.B: ["2.0.0.1", "2.0.0.2"]},
            {self.A: None, self.B: ["2.0.0.2", "2.0.0.3"]},
        ])
        # What only the failed source listed stays, and so does what the
        # other one no longer lists: without both lists nothing is known stale.
        self.assertEqual(set(map4._entries),
                         {"1.0.0.1/32", "1.0.0.2/32", "2.0.0.1/32", "2.0.0.2/32", "2.0.0.3/32"})
        self.assertEqual(map4.operations, 4 + 1)
        self.assertEqual(waits, [3600.0, 60.0])
        self.assertEqual(self._problems(records), [
            "AbuseIPDB: download failed (https://example.com/s1003d: timed out); nothing removed, "
            "the 2 addresses of the other sources are loaded; next attempt in 60s"])

    def test_the_first_refresh_with_every_source_removes_what_went_stale_meanwhile(self):
        syncer, map4 = self._make_syncer(sources=[self.A, self.B])
        waits, records = self._run(syncer, [
            {self.A: ["1.0.0.1", "1.0.0.2"], self.B: ["2.0.0.1"]},
            {self.A: None, self.B: ["2.0.0.2"]},
            {self.A: ["1.0.0.1"], self.B: ["2.0.0.2"]},
        ])
        self.assertEqual(set(map4._entries), {"1.0.0.1/32", "2.0.0.2/32"})
        self.assertEqual(waits, [3600.0, 60.0, 3600.0])
        self.assertEqual(len(self._problems(records)), 1)

    def test_every_source_failing_keeps_the_previous_map(self):
        syncer, map4 = self._make_syncer(sources=[self.A, self.B])
        waits, records = self._run(syncer, [
            {self.A: ["1.0.0.1"], self.B: ["2.0.0.1"]},
            {self.A: None, self.B: None},
        ])
        self.assertEqual(set(map4._entries), {"1.0.0.1/32", "2.0.0.1/32"})
        self.assertEqual(map4.operations, 2)
        self.assertEqual(self._problems(records), [
            "AbuseIPDB: download failed (https://example.com/s1003d: timed out, "
            "https://example.com/s10030d: timed out); blocklist left as it was; next attempt in 60s"])

    def test_a_partial_refresh_the_map_cannot_take_leaves_it_as_it_was(self):
        syncer, map4 = self._make_syncer(sources=[self.A, self.B])
        map4._entries.update({"1.0.0.1/32": 1, "2.0.0.1/32": 1})
        map4.capacity = 3
        _, records = self._run(syncer, [{self.A: None, self.B: ["2.0.0.2", "2.0.0.3"]}])
        self.assertEqual(set(map4._entries), {"1.0.0.1/32", "2.0.0.1/32"})
        self.assertEqual([(record.levelname, record.getMessage()) for record in records], [(
            "ERROR",
            "AbuseIPDB: download failed (https://example.com/s1003d: timed out); map update failed "
            "(failed to stage AbuseIPDB entry 2.0.0.3/32); blocklist left as it was; next attempt in 60s",
        )])

    def test_stop_ends_the_wait_for_a_retry_at_once(self):
        from auto_xdp import abuseipdb as mod
        syncer, _ = self._make_syncer()
        attempted = threading.Event()

        def fetch(source, base_url):
            attempted.set()
            raise mod.FetchFailed("https://example.com/list: timed out")

        with mock.patch.object(mod, "fetch_blocklist", fetch), \
             self.assertLogs("auto_xdp.abuseipdb", level="WARNING") as logs:
            syncer.start()
            thread = syncer._thread
            self.assertTrue(attempted.wait(5))
            # Once the attempt is logged the thread goes to wait a minute for its retry.
            deadline = time.monotonic() + 5
            while not logs.records and time.monotonic() < deadline:
                time.sleep(0.002)
            started = time.monotonic()
            syncer.stop()
            self.assertLess(time.monotonic() - started, 2.0)
            self.assertFalse(thread.is_alive())
        self.assertEqual(len(logs.output), 1)

    def test_a_download_that_fails_while_stopping_announces_no_next_attempt(self):
        from auto_xdp import abuseipdb as mod
        syncer, _ = self._make_syncer()
        downloading, release = threading.Event(), threading.Event()

        def fetch(source, base_url):
            downloading.set()
            release.wait(10)
            raise mod.FetchFailed("https://example.com/list: connection reset")

        with mock.patch.object(mod, "fetch_blocklist", fetch), \
             mock.patch.object(mod, "STOP_JOIN_SECONDS", 0.05), \
             self.assertNoLogs("auto_xdp.abuseipdb", level="WARNING"):
            syncer.start()
            thread = syncer._thread
            self.assertTrue(downloading.wait(5))
            syncer.stop()
            release.set()
            thread.join(5)
            self.assertFalse(thread.is_alive())


# ---------------------------------------------------------------------------
# Config parsing
# ---------------------------------------------------------------------------

class TestAbuseIPDBConfig(unittest.TestCase):
    def test_apply_toml_config_sets_enabled(self):
        import auto_xdp.config as cfg_mod
        cfg_mod.apply_toml_config({"abuseipdb": {"enabled": True}})
        self.assertTrue(cfg_mod.ABUSEIPDB_ENABLED)
        cfg_mod.apply_toml_config({})
        self.assertFalse(cfg_mod.ABUSEIPDB_ENABLED)

    def test_apply_toml_config_sets_sources(self):
        import auto_xdp.config as cfg_mod
        cfg_mod.apply_toml_config({"abuseipdb": {"sources": ["s1001d", "s10030d"]}})
        self.assertEqual(cfg_mod.ABUSEIPDB_SOURCES, ["s1001d", "s10030d"])

    def test_an_unknown_source_is_a_configuration_error_in_one_line(self):
        import auto_xdp.config as cfg_mod
        with self.assertRaises(ValueError) as refused:
            cfg_mod.parse_toml_config({"abuseipdb": {"sources": ["s1003d", "s1002d", "s100-7d"]}})
        self.assertEqual(
            str(refused.exception),
            "abuseipdb.sources names unknown source 's1002d', 's100-7d'; use one of "
            "s1001d, s1003d, s1007d, s10014d, s10030d, s10060d, s10090d, s100120d")

    def test_an_unknown_source_is_refused_while_the_blocklist_is_disabled_too(self):
        import auto_xdp.config as cfg_mod
        with self.assertRaises(ValueError):
            cfg_mod.parse_toml_config({"abuseipdb": {"enabled": False, "sources": ["30d"]}})

    def test_sources_that_are_not_a_list_of_names_are_a_configuration_error(self):
        import auto_xdp.config as cfg_mod
        for value in ("s10030d", 30, {"s10030d": True}):
            with self.assertRaises(ValueError) as refused:
                cfg_mod.parse_toml_config({"abuseipdb": {"sources": value}})
            self.assertEqual(
                str(refused.exception),
                "abuseipdb.sources must be a list of sources "
                "(s1001d, s1003d, s1007d, s10014d, s10030d, s10060d, s10090d, s100120d)")
        with self.assertRaises(ValueError) as refused:
            cfg_mod.parse_toml_config({"abuseipdb": {"sources": [30, ["s1003d"]]}})
        self.assertIn("names unknown source 30, ['s1003d']", str(refused.exception))

    def test_an_enabled_blocklist_needs_a_source(self):
        import auto_xdp.config as cfg_mod
        with self.assertRaises(ValueError) as refused:
            cfg_mod.parse_toml_config({"abuseipdb": {"enabled": True, "sources": []}})
        self.assertEqual(
            str(refused.exception), "abuseipdb.enabled requires at least one source in abuseipdb.sources")
        self.assertEqual(cfg_mod.parse_toml_config({"abuseipdb": {"sources": []}}).ABUSEIPDB_SOURCES, ())

    def test_a_refused_configuration_leaves_the_published_sources_alone(self):
        import auto_xdp.config as cfg_mod
        cfg_mod.apply_toml_config({"abuseipdb": {"enabled": True, "sources": ["s1007d"], "refresh_seconds": 3600}})
        try:
            with self.assertRaises(ValueError):
                cfg_mod.apply_toml_config({"abuseipdb": {"enabled": True, "sources": ["s1007"]}})
            self.assertEqual(cfg_mod.ABUSEIPDB_SOURCES, ["s1007d"])
            self.assertTrue(cfg_mod.ABUSEIPDB_ENABLED)
        finally:
            cfg_mod.apply_toml_config({})

    def test_the_shipped_configurations_name_known_sources(self):
        import auto_xdp.config as cfg_mod
        for name in ("config.toml", "auto_xdp/default_config.toml"):
            shipped = cfg_mod.load_toml_config(str(REPO / name), strict=True)
            self.assertEqual(cfg_mod.parse_toml_config(shipped).ABUSEIPDB_SOURCES, ("s1003d",), name)

    def test_apply_toml_config_defaults_sources(self):
        import auto_xdp.config as cfg_mod
        cfg_mod.apply_toml_config({})
        self.assertEqual(cfg_mod.ABUSEIPDB_SOURCES, ["s1003d"])

    def test_apply_toml_config_sets_refresh_seconds(self):
        import auto_xdp.config as cfg_mod
        cfg_mod.apply_toml_config({"abuseipdb": {"refresh_seconds": 7200}})
        self.assertEqual(cfg_mod.ABUSEIPDB_REFRESH_SECONDS, 7200.0)

    def test_apply_toml_config_rolls_back_on_invalid_value(self):
        import auto_xdp.config as cfg_mod
        trusted_alias = cfg_mod.TRUSTED_SRC_IPS
        cfg_mod.apply_toml_config({
            "trusted_ips": {"198.51.100.8/32": "old"},
        })
        try:
            with self.assertRaises(ValueError):
                cfg_mod.apply_toml_config({
                    "trusted_ips": {"203.0.113.8/32": "new"},
                    "policy": {"mode": "invalid"},
                })
            self.assertIs(cfg_mod.TRUSTED_SRC_IPS, trusted_alias)
            self.assertEqual(trusted_alias, {"198.51.100.8/32": "old"})
        finally:
            cfg_mod.apply_toml_config({})

    def test_map_paths_derived_from_bpf_pin_dir(self):
        import auto_xdp.config as cfg_mod
        pin_dir = cfg_mod.BPF_PIN_DIR
        self.assertEqual(cfg_mod.ABUSEIPDB_RISK_MAP_PATH4, f"{pin_dir}/abuseipdb_v4")


# ---------------------------------------------------------------------------
# The kernel map against the lists the configuration accepts
# ---------------------------------------------------------------------------

class TestMapSize(unittest.TestCase):
    # s100-120d, the largest list and the union of all eight (each contains
    # the shorter ones), at its larger count of 2026-12-02.
    LARGEST_LIST = 360_230

    def _max_entries(self) -> int:
        header = (REPO / "bpf/include/maps.h").read_text()
        (definition,) = re.findall(r"struct \{[^}]*\} abuseipdb_v4 SEC", header)
        self.assertIn("BPF_MAP_TYPE_LPM_TRIE", definition)
        # Without it the kernel would refuse the map: an LPM trie cannot be preallocated.
        self.assertIn("__uint(map_flags, BPF_F_NO_PREALLOC)", definition)
        (max_entries,) = re.findall(r"__uint\(max_entries, (\d+)\)", definition)
        return int(max_entries)

    def test_the_map_holds_the_largest_list_twice_over(self):
        # An update writes the new list before it removes the old one, and
        # after a long outage the two may share no address.
        self.assertGreaterEqual(self._max_entries(), 2 * self.LARGEST_LIST)

    def test_the_launcher_reloads_a_generation_whose_map_has_another_size(self):
        manifest = (REPO / "auto_xdp/xdp_map_abi.txt").read_text().splitlines()
        self.assertIn(f"abuseipdb_v4 lpm_trie 8 4 {self._max_entries()}", manifest)

    def test_the_configuration_comments_state_the_size_of_the_map(self):
        stated = f"The kernel map holds {self._max_entries():,} addresses"
        for name in ("config.toml", "auto_xdp/default_config.toml"):
            self.assertIn(stated, (REPO / name).read_text(), name)


if __name__ == "__main__":
    unittest.main()
