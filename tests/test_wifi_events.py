"""Offline tests for the fixed, non-sensitive vocabulary of iw event output."""
from io import BytesIO
from pathlib import Path
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
from wifi_events import parse_event


WLAN = b'wlan0 (phy #0): '
PEERS = b'00:11:22:33:44:55 -> aa:bb:cc:dd:ee:ff'


class WifiEvents(unittest.TestCase):
    def test_numeric_events_and_timeout(self):
        events = [
            (b'1781051271.123456: '+WLAN+b'auth '+PEERS+b' status: 0: Successful\n', 'auth status=0'),
            (WLAN+b'assoc: timed out', 'assoc timed out'),
            (WLAN+b'assoc '+PEERS+b', status: 17: Association denied', 'assoc status=17'),
            (WLAN+b'deauth '+PEERS+b' reason: 3: Leaving', 'deauth reason=3'),
            (WLAN+b'disconnected (by AP) reason 4: Inactivity', 'disconnected reason=4'),
            (WLAN+b'disconnected (local request) reason 65535: Unknown', 'disconnected reason=65535'),
        ]
        for line, expected in events:
            with self.subTest(line=line):
                self.assertEqual(parse_event(line),expected)

    def test_stream_redacts_addresses_names_and_untrusted_tail(self):
        stream = BytesIO(b'\n'.join([
            b'wlan1 (phy #0): connected to aa:bb:cc:dd:ee:ff',
            WLAN+b'scan finished: 2412 5180, "private-ssid"',
            WLAN+b'auth '+PEERS+b' status: 0: password=private-value',
            WLAN+b'connected to aa:bb:cc:dd:ee:ff',
            WLAN+b'unknown event with private-value',
        ]))
        events = [event for line in stream if (event := parse_event(line)) is not None]
        self.assertEqual(events,['scan finished','auth status=0','connected'])

    def test_spoofed_events_and_malformed_codes(self):
        for line in (b'private-ssid: '+WLAN+b'assoc: timed out',
                     b'wlan01 (phy #0): assoc: timed out',
                     WLAN+b'unknown: '+WLAN+b'connected to aa:bb:cc:dd:ee:ff',
                     WLAN+b'assoc '+PEERS+b' status: -1: failure',
                     WLAN+b'assoc '+PEERS+b' status: 65536: failure',
                     WLAN+b'assoc '+PEERS+b' status: 17x: failure',
                     b'\xff\xfe'):
            with self.subTest(line=line):
                self.assertIsNone(parse_event(line))
