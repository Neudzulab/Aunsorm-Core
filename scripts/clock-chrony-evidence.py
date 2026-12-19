#!/usr/bin/env python3
"""Opt-in Chrony host collector for the existing clock-authority evidence v1."""

import argparse
import csv
import ipaddress
import json
import os
import re
import subprocess
import tempfile
import time
from decimal import Decimal, ROUND_CEILING, ROUND_FLOOR
from pathlib import Path

MAX_SAMPLE_AGE_MS = 40_000
MIN_FRESH_SOURCES = 2
MS = 1_000_000
SECOND = 1_000_000_000
COMMAND_BUDGET_S = 4


def rows(output, columns):
    if len(output) > 65536:
        raise ValueError("oversized chronyc report")
    data = list(csv.reader(output.splitlines(), strict=True))
    if not data or any(len(row) != columns for row in data):
        raise ValueError("unexpected chronyc CSV schema")
    return data


def only(output, columns):
    data = rows(output, columns)
    if len(data) != 1:
        raise ValueError("expected one chronyc CSV record")
    return data[0]


def number(value, max_abs=1000):
    if not re.fullmatch(r"[+-]?[0-9]{1,12}(?:\.[0-9]{1,12})?", value):
        raise ValueError("invalid chronyc number")
    result = Decimal(value)
    if abs(result) > max_abs:
        raise ValueError("out-of-range chronyc number")
    return result


def up_ms(value):
    return int((value * 1000).to_integral_value(rounding=ROUND_CEILING))


def upstream_address(value):
    parsed = ipaddress.ip_address(value)
    return getattr(parsed, "ipv4_mapped", None) or parsed


def tracking(output):
    row = only(output, 14)
    if (not re.fullmatch(r"[0-9A-Fa-f]{8}", row[0])
            or row[0].upper() in {"00000000", "7F7F0101"}
            or row[13] != "Normal" or row[2] not in {"2", "3"}):
        raise ValueError("clock has no eligible external synchronization")
    address = upstream_address(row[1])
    ref = number(row[3], 253402300799)
    # Chrony correction is applied to system time to obtain Chrony's NTP time.
    correction = number(row[4])
    delay, dispersion = number(row[10]), number(row[11])
    if ref <= 0 or delay < 0 or dispersion < 0:
        raise ValueError("invalid tracking time quality")
    # Round outwards and add one nanosecond per printed positive datum before
    # rounding, so a chronyc decimal rounding near a boundary cannot improve it.
    quantum = Decimal("0.000000001")
    return (
        (row[0].upper(), address, int(row[2]), ref),
        up_ms(dispersion + delay / 2 + 2 * quantum),
        (-1 if correction > 0 else 1) * up_ms(abs(correction) + quantum),
    )


def source_ages(output, selected, tracking_stratum):
    eligible = {}
    seen = set()
    stars = 0
    for row in rows(output, 10):
        mode, state, addr, stratum, _, reach, age = row[:7]
        if state == "*":
            stars += 1
        if mode not in {"^", "="}:
            continue
        address = upstream_address(addr)
        if address in seen:
            raise ValueError("repeated chronyc source")
        seen.add(address)
        if state not in {"*", "+"}:
            continue
        if state == "*" and (address != selected or stratum != str(tracking_stratum - 1)):
            raise ValueError("selected source changed during observation")
        if (stratum not in {"1", "2"} or not re.fullmatch(r"[0-7]{1,3}", reach)
                or not 0 < int(reach, 8) <= 0o377
                or not re.fullmatch(r"[0-9]{1,10}", age)):
            continue
        # LastRx is a whole-second age from chronyd; allow for its precision.
        age_ms = (int(age) + 1) * 1000
        if age_ms <= MAX_SAMPLE_AGE_MS:
            eligible[address] = age_ms
    if stars != 1 or selected not in eligible or len(eligible) < MIN_FRESH_SOURCES:
        raise ValueError("too few fresh, usable upstream clock sources")
    return eligible


def peer_delay_ms(output, selected, tracking_stratum):
    row = only(output, 38)
    if (upstream_address(row[0]) != selected or row[5] != "Normal"
            or row[8] != str(tracking_stratum - 1)
            or row[7] not in {"Server", "Symmetric active", "Symmetric passive"}
            or not re.fullmatch(r"[0-9]{1,10}", row[33])
            or not 0 < int(row[33]) <= 0xffffffff):
        raise ValueError("no matching good upstream packet")
    delay = number(row[19])
    if delay < 0:
        raise ValueError("negative peer delay")
    return up_ms(delay + Decimal("0.000000001"))


def run(socket, deadline, *args):
    left = (deadline - time.monotonic_ns()) / SECOND
    if left <= 0:
        raise ValueError("chronyc observation timed out")
    return subprocess.run(
        ("chronyc", "-n", "-c", "-h", str(socket), *args),
        check=True, text=True, capture_output=True, timeout=left,
        env={**os.environ, "LC_ALL": "C"},
    ).stdout


def collect(socket):
    started_ns, started_wall = time.monotonic_ns(), time.time_ns()
    deadline = started_ns + COMMAND_BUDGET_S * SECOND
    first, root_first, offset_first = tracking(run(socket, deadline, "tracking"))
    _, addr, stratum, ref = first
    sources_first = source_ages(run(socket, deadline, "sources"), addr, stratum)
    peer = peer_delay_ms(run(socket, deadline, "ntpdata", str(addr)), addr, stratum)
    sources_last = source_ages(run(socket, deadline, "sources"), addr, stratum)
    last, root_last, offset_last = tracking(run(socket, deadline, "tracking"))
    finished_wall, finished_ns = time.time_ns(), time.monotonic_ns()
    elapsed = finished_ns - started_ns
    if (first != last or elapsed > COMMAND_BUDGET_S * SECOND
            or abs((finished_wall - started_wall) - elapsed) > 50 * MS):
        raise ValueError("clock changed during observation")
    common = {
        ip for ip in sources_first.keys() & sources_last.keys()
        if sources_first[ip] <= sources_last[ip]
        and (finished_wall - started_wall) // MS + sources_last[ip] <= MAX_SAMPLE_AGE_MS
    }
    if addr not in common or len(common) < MIN_FRESH_SOURCES:
        raise ValueError("source measurements changed or aged out during observation")

    offset = max((offset_first, offset_last), key=abs)
    distance = max(root_first, root_last)
    now_ms = finished_wall // MS
    raw_ref_ms = int((ref * 1000).to_integral_value(rounding=ROUND_FLOOR))
    # Ref time is on Chrony's disciplined clock. Shift the freshness timestamp
    # earlier by the estimated error, and never make it newer than the
    # observed age of the selected source. Use the start of the collection
    # window, not the command's return time, when interpreting LastRx.
    if raw_ref_ms > now_ms + distance + abs(offset):
        raise ValueError("reference timestamp is in the future")
    sample_ms = min(raw_ref_ms - distance - abs(offset),
                    started_wall // MS - max(sources_first[addr], sources_last[addr]))
    age_ms = now_ms - sample_ms
    if (sample_ms <= 0 or not 0 <= age_ms <= MAX_SAMPLE_AGE_MS or peer > 50
            or abs(offset) > 150 or distance + (age_ms + 1999) // 2000 > 25):
        raise ValueError("observation is outside the existing issuer policy")
    # Capture time is rounded down to when observation started, not when the
    # last subprocess returned. Preserve the issuer's observation-age budget.
    return {
        "observed_unix_ms": started_wall // MS,
        "sample_unix_ms": sample_ms,
        "stratum": stratum,
        "round_trip_ms": peer,
        "root_distance_ms": distance,
        "estimated_offset_ms": offset,
    }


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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--socket", type=Path, default=Path("/run/chrony/chronyd.sock"))
    args = parser.parse_args()
    if not args.socket.is_absolute() or "," in str(args.socket):
        parser.error("--socket must be one absolute local Unix socket path")
    try:
        if not args.socket.is_socket():
            raise ValueError("local chronyd socket not available")
        write_atomic(args.output, collect(args.socket))
    except (OSError, ValueError, subprocess.SubprocessError, csv.Error):
        args.output.unlink(missing_ok=True)
        parser.exit(1, "clock observation unavailable\n")


if __name__ == "__main__":
    main()
