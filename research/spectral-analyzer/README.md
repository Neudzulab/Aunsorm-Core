# Aunsorm Spectral Analyzer — offline research prototype

Source: Oğuzhan Özbay, *Sharp Spectral Recovery of the von Mangoldt Function*,
14 December 2026, revision 1.0, equations (3), (10), Theorem 8 and section 7.
The paper's sharp recovery theorem assumes RH; its Fresnel row-energy limit
is presented unconditionally. Both are author-preprint claims pending independent
review. This prototype reproduces the five numerical row-energy values, not the
RH-dependent theorem, diagonal prime-weighted variance, or full variance.

Run with Python 3 (standard library only):
```sh
cd research/spectral-analyzer
python3 -m unittest -v
python3 analyzer.py
```

The arithmetic computation uses the paper's numerical hard restriction
abs(log(n/m)) <= 1/4, removes the diagonal and computes the exact discrete
parity-reduced kernel with log1p. Work is bounded to m <= 1,000,000.
The normalized squared row energy tends to 1/(pi sqrt(2)) = 0.225079079.
All five rounded reference values reproduce locally (four unit tests passed).
This is numerical corroboration, not a proof or a replication of zero sums.

## Diagnostic experiment (new application hypothesis)

Under independent unbiased +/-1 bits, a weighted sum with deterministic
weights has variance equal to the sum of squared weights. Normalize each
Fresnel template by its L2 norm; take the largest absolute projection across
nine templates (three centers and three scales). The comparator is maximum
real-input FFT amplitude divided by sqrt(N), including DC and Nyquist.
These are different statistics; calibrate each independently.

A fixed noncryptographic Python simulation seed 20261214 creates 512 reference
blocks (256 bits per block) for empirical 95% order-statistic thresholds.
Use disjoint subsequent simulation draws for 128 holdout blocks per case.
Under an exchangeable null, the calibration rule bounds marginal false alarms
at approximately 5%; it does not guarantee a conditional rate for every fixed
calibration, and it does not control the joint alarm rate of both detectors.
Report observed counts rather than claiming a security or significance result.

| Case | FFT | Fresnel |
|---|---:|---:|
| IID unbiased reference | 7/128 | 4/128 |
| DC bias | 122/128 | 2/128 |
| Periodic bias | 118/128 | 9/128 |
| Matched Fresnel-shaped bias | 10/128 | 125/128 |
| Off-grid Fresnel-shaped bias | 18/128 | 19/128 |

The matched alternative intentionally favors the Fresnel bank. The off-grid
control shows poor generalization; no general advantage is established.
The experiment is exploratory, single-seed, and uses independent synthetic
Bernoulli bits with specified position-dependent means. It is not a real RNG
fault model, an entropy estimator, a side-channel test, a cryptographic
security test, or a certification. Thresholds and results are exploratory,
not a deployment policy. See results.json; minor floating-point differences
across platforms are possible.

## Security boundary and next stages

No production secrets, RNG state, key material, network services, dependency
changes or sealed source are involved. No new random source is introduced.
Before using real dedicated Native RNG test streams, pre-register varied
fault models and parameter grids, use independent multi-seed holdouts and
uncertainty intervals, compare to stronger chirp and time-frequency baselines,
control combined false alarms and bound costs. Retain the existing FFT tests.
Never feed public spectral data into the RNG as fresh entropy; never gate
key generation or authorization on this research score.

## Calibration V2

The separate test-only candidate evaluates versioned input framing,
not changes to the Native RNG or production calibration format.
