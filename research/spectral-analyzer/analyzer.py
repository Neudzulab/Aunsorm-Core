"""Offline spectral diagnostics; synthetic data only, never a security proof."""
import cmath
import json
import math
import random

LIMIT = 1 / (math.pi * math.sqrt(2))


def fresnel(u):
    return -math.sin(math.pi * u * u / 2) / (math.pi * u) if u else 0.0


def scaled_energy(m):
    """Paper (3), (10): hard |log(n/m)| <= 1/4 numerical restriction."""
    if type(m) is not int or not 3 <= m <= 1_000_000:
        raise ValueError("m outside bounded integer range")
    def terms():
        for n in range(max(2, math.ceil(m * math.exp(-0.25))),
                       math.floor(m * math.exp(0.25)) + 1):
            t = n - m
            if t:
                ell = math.log1p(t / m)
                c = (math.sin(math.pi * (m * ell - t)) /
                     (math.pi * math.sqrt(m * n) * ell))
                yield c * c * math.exp(-128 * math.log(m) * ell * ell)
    return math.sqrt(m) * math.fsum(terms())


def fft_score(bits):
    """Max normalized real-input Fourier amplitude, including DC/Nyquist."""
    n = len(bits)
    if not 2 <= n <= 4096 or n & (n - 1):
        raise ValueError("unsupported sample length")
    a = [complex(v) for v in bits]
    j = 0
    for i in range(1, n):
        k = n >> 1
        while j & k:
            j ^= k
            k >>= 1
        j ^= k
        if i < j:
            a[i], a[j] = a[j], a[i]
    width = 2
    while width <= n:
        half = width // 2
        for k in range(half):
            w = cmath.exp(-2j * math.pi * k / width)
            for i in range(k, n, width):
                u, v = a[i], w * a[i + half]
                a[i], a[i + half] = u + v, u - v
        width *= 2
    return max(map(abs, a[:n // 2 + 1])) / math.sqrt(n)


def bank(n):
    if not 32 <= n <= 4096:
        raise ValueError("unsupported template length")
    return [[fresnel((i - center) / scale) for i in range(n)]
            for center in (n / 4, n / 2, 3 * n / 4)
            for scale in (n / 32, n / 16, n / 8)]


def fresnel_score(bits, templates):
    return max(abs(math.fsum(a * b for a, b in zip(bits, w))) /
               math.sqrt(math.fsum(a * a for a in w)) for w in templates)


def experiment():
    # Seeded simulation, NOT cryptographic RNG or live key material.
    n, trials, calibration = 256, 128, 512
    templates = bank(n)
    rng = random.Random(20261214)
    def sample(bias):
        return [1 if rng.random() < (1 + b) / 2 else -1 for b in bias]
    def scores(bits):
        return fft_score(bits), fresnel_score(bits, templates)
    null = [0.0] * n
    cal = [scores(sample(null)) for _ in range(calibration)]
    # Order statistic: exchangeable continuous null false alarm <= 5%; ties
    # are conservative because detection requires strict greater-than.
    rank = math.ceil((calibration + 1) * 0.95) - 1
    cut = [sorted(row[j] for row in cal)[rank] for j in range(2)]
    shape = templates[4]
    peak = max(map(abs, shape))
    # Matched alternative intentionally favors the Fresnel bank; a separate
    # shifted/scaled chirp is NOT present in that bank.
    off = [fresnel((i - 0.43 * n) / (0.09 * n)) for i in range(n)]
    cases = {"null": null, "dc_bias": [0.3] * n,
             "periodic": [0.45 * math.sin(2 * math.pi * i / 16) for i in range(n)],
             "matched_fresnel": [0.8 * v / peak for v in shape],
             "off_grid_fresnel": [0.8 * v / max(map(abs, off)) for v in off]}
    counts = {}
    for name, bias in cases.items():
        hits = [0, 0]
        for _ in range(trials):
            for j, score in enumerate(scores(sample(bias))):
                hits[j] += int(score > cut[j])
        counts[name] = dict(zip(("fft", "fresnel"), hits))
    return {"seed": 20261214, "samples_per_block": n, "calibration_blocks": calibration,
            "holdout_blocks_per_case": trials, "nominal_alpha": 0.05,
            "thresholds": dict(zip(("fft", "fresnel"), cut)), "detections": counts}


if __name__ == "__main__":
    print(json.dumps({"limit": LIMIT, "scaled_energy": {m: scaled_energy(m) for m in
                      (100, 1000, 10000, 100000, 1000000)}, "simulation": experiment()}, indent=2))
