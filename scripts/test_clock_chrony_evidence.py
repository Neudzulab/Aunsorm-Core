"""Deterministic fixtures for Chrony's local CSV reports and collector entrypoint."""

import csv
import io
import runpy
import subprocess
import unittest
from pathlib import Path
from unittest.mock import patch

MODULE = runpy.run_path(str(Path(__file__).with_name("clock-chrony-evidence.py")))
collect = MODULE["collect"]
main = MODULE["main"]
run = MODULE["run"]
SCOPE = collect.__globals__

NOW_MS = 1_800_000_000_000
SOCKET = Path("/run/chrony/chronyd.sock")
PRIMARY = "192.0.2.1"
SECONDARY = "2001:db8::2"

# Chronyc 4.6 tracking: Ref ID, address, stratum, Ref time, system time,
# last/RMS offset, frequency/residual/skew, root delay/dispersion, update and leap.
TRACKING = (
    "C0000201", PRIMARY, "2", "1799999995.000000000", "0.001234567",
    "-0.000007812", "0.000010000", "1.201", "0.032", "0.123",
    "0.006123456", "0.001723456", "16.0", "Normal",
)
# CSV keeps mode and selection state in separate columns; the last three
# fields are the adjusted offset, the measured offset and estimated error.
SOURCES = (
    ("^", "*", PRIMARY, "1", "4", "377", "5", "0.0", "0.0", "0.0001"),
    ("^", "+", SECONDARY, "1", "4", "377", "4", "0.0", "0.0", "0.0001"),
)
PEER = (
    PRIMARY, "C0000201", "123", "192.0.2.10", "C000020A", "Normal", "4",
    "Server", "1", "4", "16", "-25", "0.000000030", "0.000000",
    "0.001723", "47505300", "GPS", "1799999990.000000000", "0.000020123",
    "0.006123456", "0.000400000", "0.000100000", "0.00", "111", "111", "1111",
    "No", "Yes", "Kernel", "Kernel", "8", "8", "8", "8", "8", "8", "0", "0",
)


def row(data, **fields):
    result = list(data)
    for index, value in fields.items():
        result[int(index[1:])] = value
    return result


def report(*data):
    output = io.StringIO()
    csv.writer(output).writerows(data)
    return output.getvalue()


def capture(first=TRACKING, last=TRACKING, sources=SOURCES, after=None, peer=PEER,
            end_monotonic=1_001_000_000, end_wall=NOW_MS * 1_000_000 + 1_000_000):
    with patch.dict(SCOPE, {"run": unittest.mock.Mock(side_effect=[
        report(first), report(*sources), report(peer),
        report(*(after if after is not None else sources)), report(last),
    ])}), patch.object(MODULE["time"], "monotonic_ns", side_effect=[
        1_000_000_000, end_monotonic,
    ]), patch.object(MODULE["time"], "time_ns", side_effect=[
        NOW_MS * 1_000_000, end_wall,
    ]):
        return collect(SOCKET)


class CollectorTest(unittest.TestCase):
    def test_same_schema_conservative_observation(self):
        self.assertEqual(capture(), {
            "observed_unix_ms": NOW_MS, "sample_unix_ms": NOW_MS - 6000,
            "stratum": 2, "round_trip_ms": 7,
            "root_distance_ms": 5, "estimated_offset_ms": -2,
        })

    def test_last_rx_does_not_replace_an_older_reference(self):
        old = row(TRACKING, f3="1799999988.000000000")
        self.assertEqual(capture(first=old, last=old)["sample_unix_ms"], NOW_MS - 12007)

    def test_source_failover_preserves_two_healthy_sources(self):
        first = row(TRACKING, f0="C0000211", f1="192.0.2.17")
        recovered = (
            row(SOURCES[0], f1="?", f5="0", f6="4294967295"),
            SOURCES[1],
            row(SOURCES[0], f2="192.0.2.17"),
        )
        observed = capture(first=first, last=first, sources=recovered,
                           peer=row(PEER, f0="192.0.2.17"))
        self.assertEqual(observed["round_trip_ms"], 7)

    def test_ipv6_can_be_the_selected_source(self):
        selected = row(TRACKING, f0="ABCDEF12", f1="2001:db8:0::2")
        sources = (row(SOURCES[0], f1="+"), row(SOURCES[1], f1="*"))
        self.assertEqual(capture(first=selected, last=selected, sources=sources,
                                 peer=row(PEER, f0="2001:db8::2"))["stratum"], 2)

    def test_insufficient_sources_and_duplicates_fail_closed(self):
        for sources in [
            SOURCES[:1],
            (SOURCES[0], row(SOURCES[1], f2=PRIMARY)),
            (SOURCES[0], row(SOURCES[1], f1="-")),
            (SOURCES[0], row(SOURCES[1], f5="0")),
            (SOURCES[0], row(SOURCES[1], f6="40")),
            (SOURCES[0], row(SOURCES[1], f0="#")),
        ]:
            with self.subTest(sources=sources), self.assertRaises(ValueError):
                capture(sources=sources)

    def test_reference_identity_or_sample_update_fails_closed(self):
        for last in [row(TRACKING, f1=SECONDARY), row(TRACKING, f3="1799999996.0")]:
            with self.subTest(last=last), self.assertRaises(ValueError):
                capture(last=last)

    def test_bad_timing_quality_fails_closed(self):
        for fields in [
            {"f0": "7F7F0101"}, {"f2": "4"}, {"f3": "1799999900"},
            {"f3": "1800000010"}, {"f4": "0.151"}, {"f10": "-0.1"},
            {"f11": "0.04"}, {"f11": "NaN"}, {"f13": "Not synchronised"},
            {"f13": "Insert second"},
        ]:
            bad = row(TRACKING, **fields)
            with self.subTest(fields=fields), self.assertRaises(ValueError):
                capture(first=bad, last=bad)

    def test_peer_delay_is_not_tracking_root_delay(self):
        for fields in [
            {"f19": "0.051"}, {"f19": "-0.01"}, {"f0": SECONDARY},
            {"f33": "0"}, {"f5": "Not synchronised"},
        ]:
            with self.subTest(fields=fields), self.assertRaises(ValueError):
                capture(peer=row(PEER, **fields))

    def test_source_boundary_and_wall_step_fail_closed(self):
        cases = [
            {"after": (SOURCES[0], row(SOURCES[1], f6="3"))},
            {"after": (SOURCES[0], row(SOURCES[1], f6="39"))},
            {"end_wall": NOW_MS * 1_000_000 - 10_000_000_000},
            {"end_monotonic": 6_000_000_000},
        ]
        for kwargs in cases:
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                capture(**kwargs)

    def test_wrong_csv_schema_rejected(self):
        with self.assertRaises(ValueError):
            capture(first=TRACKING[:-1])
        with self.assertRaises(ValueError):
            capture(peer=PEER + ("unexpected",))

    def test_command_uses_only_local_socket_and_bounded_deadline(self):
        with patch.object(MODULE["time"], "monotonic_ns", return_value=1_000_000_000), \
                patch.object(MODULE["subprocess"], "run", return_value=unittest.mock.Mock(stdout="x")) as call:
            self.assertEqual(run(SOCKET, 3_000_000_000, "tracking"), "x")
            self.assertEqual(call.call_args.args[0],
                             ("chronyc", "-n", "-c", "-h", str(SOCKET), "tracking"))
            self.assertEqual(call.call_args.kwargs["timeout"], 2)
            with self.assertRaises(ValueError):
                run(SOCKET, 1_000_000_000, "tracking")
            self.assertEqual(call.call_count, 1)

    def test_main_publishes_success_and_removes_previous_evidence_on_timeout(self):
        evidence = capture()
        output = Path("/run/aunsorm-clock/evidence.json")
        for error in (None, subprocess.TimeoutExpired("chronyc", 4)):
            with self.subTest(error=error), patch("sys.argv", ["collector", "--output", str(output)]), \
                    patch.object(Path, "is_socket", return_value=True), \
                    patch.object(Path, "unlink") as unlink, \
                    patch.dict(SCOPE, {
                        "collect": unittest.mock.Mock(return_value=evidence, side_effect=error),
                        "write_atomic": unittest.mock.Mock(),
                    }):
                if error is None:
                    main()
                    SCOPE["write_atomic"].assert_called_once_with(output, evidence)
                    unlink.assert_not_called()
                else:
                    with self.assertRaises(SystemExit) as result:
                        main()
                    self.assertEqual(result.exception.code, 1)
                    unlink.assert_called_once_with(missing_ok=True)
                    SCOPE["write_atomic"].assert_not_called()

    def test_main_rejects_comma_separated_socket_or_host(self):
        for socket in ("/run/chrony/chronyd.sock,127.0.0.1", "127.0.0.1"):
            with self.subTest(socket=socket), patch("sys.argv", [
                "collector", "--output", "/run/aunsorm-clock/evidence.json",
                "--socket", socket,
            ]), patch.dict(SCOPE, {"collect": unittest.mock.Mock()}):
                with self.assertRaises(SystemExit) as result:
                    main()
                self.assertEqual(result.exception.code, 2)
                SCOPE["collect"].assert_not_called()


if __name__ == "__main__":
    unittest.main()
