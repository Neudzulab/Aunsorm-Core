"""Tests with synthetic time-service output."""
import json
import runpy
import sys
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path

MODULE = runpy.run_path(str(Path(__file__).with_name("clock-timesyncd-evidence.py")))
parse_status = MODULE["parse_status"]
STATUS = """Leap: normal
Stratum: 2
Root distance: 3.25ms (max: 5s)
Offset: -180us
Delay: 8.5ms
"""


class EvidenceTest(unittest.TestCase):
    def test_units_and_rounding(self):
        result = parse_status(STATUS, 100_000, 102_000)
        self.assertEqual(result["stratum"], 2)
        self.assertEqual(result["root_distance_ms"], 4)
        self.assertEqual(result["round_trip_ms"], 9)
        self.assertEqual(result["estimated_offset_ms"], -1)

    def test_capture_policy(self):
        for status, sample, now in [
            (STATUS, 100_000, 150_000),
            (STATUS, 110_000, 105_000),
            (STATUS.replace("Leap: normal", "Leap: unknown"), 100_000, 102_000),
            (STATUS.replace("Delay: 8.5ms", ""), 100_000, 102_000),
        ]:
            with self.subTest(status=status, sample=sample, now=now):
                with self.assertRaises(ValueError):
                    parse_status(status, sample, now)


class HoldoverTest(unittest.TestCase):
    def run_main(self, output, sample, observed, *, uptime=500_000, boot="boot-a", fail=None, status=STATUS,
                 flags=("--holdover",)):
        main = MODULE["main"]

        def collect():
            if fail:
                raise fail
            return parse_status(status, sample, observed)
        real = Path.read_text
        with (patch.dict(main.__globals__, collect=collect, uptime_ms=lambda: uptime),
              patch.object(Path, "read_text", lambda self, *a, **k: boot + "\n"
                           if self.name == "boot_id" else real(self, *a, **k)),
              patch.object(sys, "argv", ["x", "--output", str(output), *flags]), patch("sys.stderr")):
            try:
                main()
            except SystemExit:
                pass
        return json.loads(output.read_bytes()) if output.exists() else None

    @unittest.skipIf(sys.platform == "win32", "POSIX file modes")
    def test_sample_is_anchored_kept_through_outages_and_never_re_anchored(self):
        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder, "evidence.json")
            first = self.run_main(output, 100_000, 102_000)
            self.assertEqual((first["boot_id"], first["sample_uptime_ms"]), ("boot-a", 498_000))
            for outage in (ValueError("no fresh sample"), OSError("unreadable")):
                self.assertEqual(self.run_main(output, 0, 0, fail=outage), first)
            for poor in (STATUS.replace("8.5ms", "80ms"), STATUS.replace("3.25ms", "26ms"),
                         STATUS.replace("-180us", "-151ms")):
                self.assertEqual(self.run_main(output, 116_000, 117_000, status=poor), first)
            # The wall clock was set back 1 s after the first observation of this sample.
            self.assertEqual(self.run_main(output, 100_000, 106_000, uptime=505_000), first)
            self.assertEqual(self.run_main(output, 132_000, 133_000, uptime=531_000)["sample_uptime_ms"], 530_000)
            self.assertEqual(self.run_main(output, 132_000, 133_000, uptime=9_000, boot="boot-b")["boot_id"], "boot-b")

    @unittest.skipIf(sys.platform == "win32", "POSIX file modes")
    def test_without_the_flag_the_old_format_and_removal_stay(self):
        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder, "evidence.json")
            self.assertNotIn("boot_id", self.run_main(output, 100_000, 102_000, flags=()))
            self.assertIsNone(self.run_main(output, 0, 0, fail=ValueError("no fresh sample"), flags=()))


if __name__ == "__main__":
    unittest.main()
