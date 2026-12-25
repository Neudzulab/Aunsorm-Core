#!/usr/bin/env python3
"""Publish local timesyncd observations for the clock authority."""
import argparse
import json
import os
import re
import subprocess
import tempfile
import time
from decimal import Decimal, ROUND_CEILING
from pathlib import Path

MARKER = Path("/run/systemd/timesync/synchronized")
MAX_SAMPLE_AGE_MS = 40_000
SCALES = {"ns": Decimal("0.000001"), "us": Decimal("0.001"),
          "µs": Decimal("0.001"), "ms": Decimal(1), "s": Decimal(1000)}


def duration_ms(value, signed=False):
    match = re.fullmatch(r"([+-]?[0-9]+(?:\.[0-9]+)?)(ns|us|µs|ms|s)", value)
    if not match:
        raise ValueError("invalid timing value")
    number = Decimal(match[1]) * SCALES[match[2]]
    if not signed and number < 0:
        raise ValueError("invalid negative duration")
    magnitude = int(abs(number).to_integral_value(rounding=ROUND_CEILING))
    if magnitude > 1_000_000:
        raise ValueError("timing value out of range")
    return -magnitude if number < 0 else magnitude


def parse_status(status, sample_ms, observed_ms):
    fields = {}
    for line in status.splitlines():
        key, sep, value = line.strip().partition(":")
        if sep and key in {"Leap", "Stratum", "Root distance", "Offset", "Delay"}:
            if key in fields:
                raise ValueError("repeated timing field")
            fields[key] = value.strip().split(" ", 1)[0]
    if set(fields) != {"Leap", "Stratum", "Root distance", "Offset", "Delay"}:
        raise ValueError("incomplete timing report")
    if fields["Leap"] != "normal":
        raise ValueError("time source not synchronized")
    stratum = int(fields["Stratum"])
    if not 1 <= stratum <= 3 or not 0 <= observed_ms - sample_ms <= MAX_SAMPLE_AGE_MS:
        raise ValueError("timing observation outside policy")
    return {
        "observed_unix_ms": observed_ms,
        "sample_unix_ms": sample_ms,
        "stratum": stratum,
        "round_trip_ms": duration_ms(fields["Delay"]),
        "root_distance_ms": duration_ms(fields["Root distance"]),
        "estimated_offset_ms": duration_ms(fields["Offset"], signed=True),
    }


def run(*args):
    return subprocess.run(
        args, check=True, text=True, capture_output=True, timeout=4,
        env={**os.environ, "LC_ALL": "C", "SYSTEMD_COLORS": "0", "SYSTEMD_PAGER": "cat"},
    ).stdout.strip()


def collect():
    if run("systemctl", "is-active", "systemd-timesyncd") != "active":
        raise ValueError("time service not active")
    if run("timedatectl", "show", "-p", "NTPSynchronized", "--value") != "yes":
        raise ValueError("local clock not synchronized")
    before = MARKER.stat().st_mtime_ns
    status = run("timedatectl", "timesync-status", "--no-pager")
    after = MARKER.stat().st_mtime_ns
    if before != after:
        raise ValueError("time sample changed during collection")
    if run("timedatectl", "show", "-p", "NTPSynchronized", "--value") != "yes":
        raise ValueError("local clock not synchronized")
    if MARKER.stat().st_mtime_ns != after:
        raise ValueError("time sample changed during collection")
    return parse_status(status, after // 1_000_000, time.time_ns() // 1_000_000)


def write_atomic(output, evidence):
    with tempfile.NamedTemporaryFile(
        mode="w", encoding="utf-8", dir=output.parent, prefix=".clock-", delete=False,
    ) as handle:
        temp = Path(handle.name)
        try:
            json.dump(evidence, handle, separators=(",", ":"))
            handle.write("\n")
            handle.flush()
            os.fchmod(handle.fileno(), 0o644)
            os.replace(temp, output)
        finally:
            temp.unlink(missing_ok=True)


def uptime_ms():
    seconds, hundredths = Path("/proc/uptime").read_text().split()[0].split(".")
    return int(seconds) * 1000 + int(hundredths) * 10


def anchored(evidence, boot_id, uptime):
    """Tie the sample to this boot's uptime, which setting the wall clock cannot move."""
    return {**evidence, "boot_id": boot_id,
            "sample_uptime_ms": uptime - (evidence["observed_unix_ms"] - evidence["sample_unix_ms"])}


def usable(evidence):
    """The signer's limits: a poor reply must not replace the last good sample."""
    return (evidence["round_trip_ms"] <= 50 and evidence["root_distance_ms"] <= 25
            and abs(evidence["estimated_offset_ms"]) <= 150)


def recorded(output, evidence):
    """The first observation of a sample stays: a later clock change must not re-anchor it."""
    try:
        previous = json.loads(output.read_bytes())
        return all(previous[key] == evidence[key] for key in ("boot_id", "sample_unix_ms"))
    except (OSError, ValueError, KeyError, TypeError):
        return False


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--holdover", action="store_true",
                        help="keep the last good sample for a signer with AUNSORM_CLOCK_HOLDOVER_HOURS")
    args = parser.parse_args()
    try:
        evidence = collect()
        if args.holdover:
            evidence = anchored(evidence, Path("/proc/sys/kernel/random/boot_id").read_text().strip(), uptime_ms())
            if not usable(evidence) or recorded(args.output, evidence):
                return
        write_atomic(args.output, evidence)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        if args.holdover:
            # Keep the sample; the signer bounds its age. No new sample
            # (ValueError) is normal between polls, a failed read is not.
            if isinstance(error, ValueError):
                return
            parser.exit(1, f"clock observation failed: {type(error).__name__}\n")
        args.output.unlink(missing_ok=True)
        parser.exit(1, "clock observation unavailable\n")


if __name__ == "__main__":
    main()
