# Selected NIST ACVP FIPS 203 sample vectors

Public test data copied from NIST's ACVP-Server repository, not a live ACVP
certification session. Source commit: `c719d09ba78c58c8a2083f0967c23fafb2e088bc`.

- [Key generation inputs and expected results](https://github.com/usnistgov/ACVP-Server/tree/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-KEM-keyGen-FIPS203)
- [Encapsulation/decapsulation and key checks](https://github.com/usnistgov/ACVP-Server/tree/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-KEM-encapDecap-FIPS203)

The fixture rows join prompt and expectedResults by test-group and test-case
IDs; internalProjection identifies valid/modified cases. Select the first
and last AFT cases and first positive and negative VAL cases in each selected
group. Do not use public fixture bytes as production entropy or private keys.
Keygen joins d then z into the standard 64-byte seed. Hex fields otherwise
retain the published values. Each TSV contains exactly two rows; fields are:

- keygen: tcId, d||z, ek, dk
- encapsulation: tcId, ek, m, c, k
- decapsulation: tcId, dk, c, k
- decapsulationKeyCheck: tcId, dk, testPassed
- encapsulationKeyCheck: tcId, ek, testPassed

| Suite | Operation | Vector set | Group | Case | Projection reason |
|---|---|---:|---:|---:|---|
| 768 | keygen | 42 | 2 | 26 | AFT |
| 768 | keygen | 42 | 2 | 50 | AFT |
| 768 | encapsulation | 42 | 2 | 26 | AFT |
| 768 | encapsulation | 42 | 2 | 50 | AFT |
| 768 | decapsulation | 42 | 5 | 86 | valid decapsulation |
| 768 | decapsulation | 42 | 5 | 87 | modified ciphertext |
| 768 | decapsulationKeyCheck | 42 | 9 | 127 | valid decapsulation key |
| 768 | decapsulationKeyCheck | 42 | 9 | 126 | modified H |
| 768 | encapsulationKeyCheck | 42 | 10 | 139 | valid encapsulation key |
| 768 | encapsulationKeyCheck | 42 | 10 | 136 | noisy linear system values too large |
| 1024 | keygen | 42 | 3 | 51 | AFT |
| 1024 | keygen | 42 | 3 | 75 | AFT |
| 1024 | encapsulation | 42 | 3 | 51 | AFT |
| 1024 | encapsulation | 42 | 3 | 75 | AFT |
| 1024 | decapsulation | 42 | 6 | 96 | valid decapsulation |
| 1024 | decapsulation | 42 | 6 | 97 | modified ciphertext |
| 1024 | decapsulationKeyCheck | 42 | 11 | 146 | valid decapsulation key |
| 1024 | decapsulationKeyCheck | 42 | 11 | 147 | modified H |
| 1024 | encapsulationKeyCheck | 42 | 12 | 158 | valid encapsulation key |
| 1024 | encapsulationKeyCheck | 42 | 12 | 156 | noisy linear system values too large |

## Test coverage and limitations

The selected RustCrypto tests compare seed-derived **public** keys and
deterministic encapsulation ciphertext and shared secret against NIST expected
values, and check public key validation. Keygen's NIST expanded dk is used
only in a legacy interop cross-check; the candidate does not export or compare
its expanded dk. The published decapsulation and decapsulation-key-check
vectors contain expanded private keys, so those independent comparisons run
against the existing Aunsorm legacy wrapper. Modified ciphertext cases compare
the exact expected implicit-rejection key rather than expect an error.
Candidate seed-key decapsulation is exercised by the keygen cross-check but
is not an independent NIST decapsulation known-answer test. No deprecated
expanded-key import or production fallback is introduced.

This is a selected 20-case regression subset, not full FIPS 203 conformance,
ACVP validation, FIPS 140-3 certification, or a production approval. The
candidate's independent decapsulation and full keygen-output validation,
larger vector coverage, official current standard review, and external
security assessment remain open. Locked CI must establish the first actual
results. No dependency or lock change is required.

## Independent seed decapsulation — FIPS203-tr1

The original 20 cases above are retained. A second set uses the same pinned
NIST commit, [ML-KEM-encapDecap-FIPS203-tr1](https://github.com/usnistgov/ACVP-Server/tree/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-KEM-encapDecap-FIPS203-tr1).
This revision supplies seed-form decapsulation prompts directly. Include every
case in ML-KEM-768 group 3 and ML-KEM-1024 group 5 (15 each, 30 total), vector
set 389750. Join by group and case IDs; require d, z, c and k to agree
between applicable prompt, expectedResults and internalProjection fields.
Public ek is taken from internalProjection. Each new TSV row contains
`tcId, d||z, ek, c, k`. All fields are public known-answer fixture data.

| Suite | Group | Case | NIST projection reason |
|---|---:|---:|---|
| 768 | 3 | 43 | valid decapsulation |
| 768 | 3 | 44 | modified ciphertext |
| 768 | 3 | 45 | modified ciphertext |
| 768 | 3 | 46 | modified ciphertext |
| 768 | 3 | 47 | valid decapsulation |
| 768 | 3 | 48 | decrypt pass decapsulation fail |
| 768 | 3 | 49 | modified ciphertext |
| 768 | 3 | 50 | decrypt pass decapsulation fail |
| 768 | 3 | 51 | valid decapsulation |
| 768 | 3 | 52 | decrypt pass decapsulation fail |
| 768 | 3 | 53 | modified ciphertext |
| 768 | 3 | 54 | valid decapsulation |
| 768 | 3 | 55 | valid decapsulation |
| 768 | 3 | 56 | decrypt pass decapsulation fail |
| 768 | 3 | 57 | decrypt pass decapsulation fail |
| 1024 | 5 | 85 | valid decapsulation |
| 1024 | 5 | 86 | decrypt pass decapsulation fail |
| 1024 | 5 | 87 | decrypt pass decapsulation fail |
| 1024 | 5 | 88 | valid decapsulation |
| 1024 | 5 | 89 | modified ciphertext |
| 1024 | 5 | 90 | valid decapsulation |
| 1024 | 5 | 91 | modified ciphertext |
| 1024 | 5 | 92 | decrypt pass decapsulation fail |
| 1024 | 5 | 93 | valid decapsulation |
| 1024 | 5 | 94 | decrypt pass decapsulation fail |
| 1024 | 5 | 95 | decrypt pass decapsulation fail |
| 1024 | 5 | 96 | modified ciphertext |
| 1024 | 5 | 97 | modified ciphertext |
| 1024 | 5 | 98 | valid decapsulation |
| 1024 | 5 | 99 | modified ciphertext |

Both tests exercise SeedKey::import and SeedKey::decapsulate, not a test-only
expanded-key importer or legacy-provider oracle. The shared key is compared
byte-for-byte to the published expected result, including implicit-rejection
cases. This extends the previous subset to 50 public cases in 12 integration
test functions. It addresses the independent candidate seed decapsulation
coverage gap noted above, subject to actual locked CI results. It does not
compare the candidate's expanded private key representation, constitute full
ACVP validation, or authorize production migration. No dependency changes.
