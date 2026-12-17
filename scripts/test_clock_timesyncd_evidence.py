"""Tests with synthetic time-service output."""
import runpy
import unittest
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


if __name__ == "__main__":
    unittest.main()
