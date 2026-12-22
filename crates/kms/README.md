# aunsorm-kms

## Servisin Görevi
KMS servisi, anahtar üretimi, rotasyonu ve erişim kontrolünü `BackendKind` arabirimi üzerinden sunar. Strict kipte kalibrasyon ve fingerprint doğrulaması zorunlu tutulur.

## Portlar
- **50014** — KMS API

## Örnek İstek/Response
```bash
curl -X POST http://${HOST:-localhost}:50014/kms/keys \
  -H "Content-Type: application/json" \
  -d '{"keyType":"ed25519","strict":true}'
```

```json
{
  "id": "kms-key-01HXXX",
  "algorithm": "ed25519",
  "publicKey": "MCowBQYDK2VwAyEAc0Zq..."
}
```

## Güvenlik Notları
- `AunsormNativeRng` ile üretilen anahtarlar zeroization dostu yapılardan geçirilir.
- Fallback yalnızca `AUNSORM_KMS_FALLBACK=1` ve strict kapalı olduğunda denenir; aksi durumda anlamlı hata döner.
- JSON yapılandırma hataları açıklayıcı mesajlarla raporlanır.
- Rustdoc örnekleri ve testler hem yerel backend'i hem strict kipini kapsar.


## PKCS#11 EC nokta doğrulaması

Ed25519 `CKA_EC_POINT` yalnızca tam, kanonik DER OCTET STRING olarak kabul
edilir: `04 20 <32 bayt>` veya mevcut çift sarmalama için
`04 22 04 20 <32 bayt>`. Boş/yanlış/çoklu öznitelik listeleri, uzun/kanonik
olmayan DER uzunlukları, eksik/ek baytlar ve üçüncü sarmalama hata döndürür.
Ayrıştırıcı sabit uzunluk eşleştirmesiyle çalışır; güvenilmeyen uzunluk alanında
toplama/kaydırma veya tahsis yapmaz. Üst Cryptoki çağrısının tahsislerini veya
HSM sağlayıcısının güvenilirliğini bu kontrol doğrulamaz.

`cargo test -p aunsorm-kms --all-features --locked` gerçek Ed25519 imza
doğrulaması ve öznitelik/DER kontrollerini çalıştırır. Paylaşılan kaynak
`fuzz_pkcs11_point` hedefinde ve `pkcs11_point_stdin` örneğinde kullanılır.
Saf ayrıştırıcı/stdin kaynağı gerçek Rust 1.76 ile derlenmiştir; bu, bütün
workspace bağımlılık grafiğinin 1.76 uyumlu olduğu anlamına gelmez.

Cryptoki 0.6.2 bağımlılığı
[RUSTSEC-2026-0286](https://rustsec.org/advisories/RUSTSEC-2026-0286.html)
kapsamında hâlâ savunmasızdır. Düzeltilmiş 0.10.1 hattı Rust 1.77 ister;
MSRV politikası çözümlenmeden bağımlılık yükseltmesi yapılmadı. Yerel EC nokta
hatasının düzeltilmesi `CKA_ALLOWED_MECHANISMS` açığını gidermez.


## Sarılmış yazılım seed’i

`kms-pkcs11` yapılandırmasının `module: null` yazılım yolu, key-id AAD’sine
bağlı AES-256-GCM seed zarfını açar: 12 bayt nonce + 32 bayt seed + 16 bayt
etiket = 60 bayt; standart base64 karşılığı 80 bayttır. Bu uzunluklar
base64 çözme/AEAD işleminden önce denetlenir. `AUNSORM_KMS_PKCS11_WRAP_KEY`,
kırpılmış 44 baytlık standart base64 içinde tam 32 bayt anahtar içermelidir.

Ortamdan okunan anahtar metni, çözme için kullanılan sabit 33 baytlık tampon
(kısmi çözme hata yolları dahil) ve sabit 32 baytlık yerinde-açılan seed tamponu `Zeroizing` ile
temizlenir. KMS, Ed25519 `zeroize` özelliğini açıkça etkinleştirir; başka
crate’lerin özellik birleşimine ihtiyaç duymaz. Bu kontrol bütün kütüphane/OS
kopyalarının veya AES iç durumunun bellek denetimi olduğu anlamına gelmez.

Gerçek sarılmış-seed testleri Native RNG nonce’ları ve gerçek AES-GCM/Ed25519
işlemleri kullanır; yanlış key-id/anahtar, nonce/şifreli veri/etiket değişiklikleri
ve boyut/encoding hataları reddedilir. Test ortam değişkeni mutex altında
saklanır ve scope sonunda eski değere döndürülür. Önceki geçersiz ve ertelenmiş
fixture yerine bu yazılım testi çalışır. Bu, gerçek HSM çağrısı veya strict
hardware `public_key` denetiminin kanıtı değildir; onlar ayrı doğrulama
gereksinimleridir.


Üretim zarf decoder’ı `src/wrapped_seed.rs` içinde paylaşılır.
`fuzz_wrapped_seed` aynı kaynağı Cryptoki olmadan derler; KMS sınırı hata türünü
key-id bağlamıyla `KmsError::Config` biçimine dönüştürür. AES-GCM çözme yerinde
yapılır; base64 zarf için sabit 60 bayt, seed için temizlenen sabit 32 bayt
tampon kullanılır ve plaintext `Vec` ayırılmaz.

`cargo build -p aunsorm-kms --example wrapped_seed_stdin --locked` sonrasında
`python -B fuzz/wrapped_seed_corpus.py target/debug/examples/wrapped_seed_stdin.exe
scripts/data/pkcs11-wrapped-seed-native-fixture.bin` kayıtlı sentetik fixture
üzerinde 656 vakayı tekrarlar. Fixture anahtarı/seed’i bilinen test verisidir;
nonce gerçek Native RNG ile üretilmiştir. Yeni fixture için `--generate-fixture`
ve mevcut olmayan bir çıktı yolu kullanılır; mevcut dosya üzerine yazılmaz.


## Public-key kimlik bağlaması

Sarılmış yazılım seed’i ile `public_key` verilirse, anahtar tam 32 bayt
standart base64 olarak çözülür ve seed’den türeyen gerçek public key ile
eşleşmelidir. Yanlış, bozuk, aşırı büyük veya weak Ed25519 anahtarlar
yapılandırma hatasıdır; normal/strict yazılım kiplerinde alan artık göz ardı
edilmez. Alan yoksa mevcut seed’den türetme davranışı devam eder.

HSM `sign` yanıtı istemciye verilmeden önce, saklanan seçili public key ve
istenen mesajla `verify_strict` üzerinden doğrulanır. Tam 64 bayt olmayan,
noncanonical scalar içeren veya yanlış anahtar/mesaja ait yanıtlar HSM hatası
döndürür. Donanım oturumu kilidi kriptografik doğrulamadan önce bırakılır.
Bu denetim HSM anahtarın donanımda tutulduğunu veya cihaz/oturumun gerçekten
güvenilir olduğunu kanıtlamaz; canlı HSM ve gecikme doğrulaması gerekir.

`src/pkcs11_identity.rs`, üretim ve `fuzz_pkcs11_identity` hedefinde aynıdır.
`pkcs11_identity_stdin` örneği ile kayıtlı fixture üzerinde 987 bozulma vakası
çalışır: geçerli imza kabul edilir, 986 değişiklik reddedilir. Fixture bilinen
sentetik seed’den gerçek Ed25519 imzasıdır; bir HSM oturumu yerine geçmez.

## PKCS#11 özel anahtar etiketinin tekilliği

Donanım özel anahtar araması tam bir eşleşme gerektirir. Sıfır eşleşme
`not found`, birden fazla eşleşme `ambiguous` HSM hatası verir; aynı handle
iki kez dönse de ilk nesne seçilmez. Böylece sağlayıcının nesne sırası
anahtar seçimini değiştiremez.

Bu kontrol sonuçların alınmasından sonra uygulanır. Cryptoki 0.6.2
`find_objects` API’si tüm sonuçları bir vektörde toplar; sınırlı donanım
sorgulaması için sağlayıcı/MSRV geçişi hâlâ gereklidir. Üç seçim politikası
testi gerçek donanım oturumu veya satıcı uyumluluğu kanıtı değildir.

## Experimental protected ML-KEM seed reader

Enable `kms-mlkem-seed` for `KmsClient::open_mlkem_seed`. The API accepts
the exact 92-byte version-one envelope (12-byte nonce, 64-byte encrypted
seed, 16-byte tag), trusted `MlKemSeedContext` and independently authenticated
public key. The local AES wrapping key is selected by the lowercase hex
encoding of the 16-byte wrapping ID. No remote backend or fallback is used.
The entire seed is authenticated before reconstruction; the plaintext seed
buffer is zeroized and the API returns a prepared, redacted `SeedKey`.

This is read-only experimental integration. It does not authorize a tenant,
prove that a record is current, or provide a nonce ledger.
Provision fresh dedicated wrapping material with the local store purpose
`mlkem-seed-wrap` and an ID of exactly 32 lowercase hexadecimal characters.
Generic `aes256-wrap` entries cannot open protected seeds, and `mlkem-seed-wrap`
entries cannot be used by generic wrap/unwrap even with the seed feature disabled.
An encrypted local store is rejected at load or restore if any dedicated key
material matches another dedicated or generic AES entry, or an active or retained
Ed25519 seed in that store. Generic-only registrations remain unchanged.
Do not relabel previously used keys. Older readers reject stores containing
the dedicated purpose. No record wire change is needed.
This validation does not establish exclusivity across stores, providers, or past
backups. Persistent nonce reservations, dedicated key custody and external
rollback authority must precede write support or production activation.
The local JSON store is not an HSM.

Validation: `cargo test --locked -p aunsorm-kms --features kms-mlkem-seed`.


### Protected ML-KEM seed provisioning

Enable `kms-mlkem-seed-provision` to use `KmsClient::provision_mlkem_seed`.
It generates a fresh ML-KEM seed inside the process with the sealed native
RNG, wraps it with the installation's local `mlkem-seed-wrap` key named by
`MlKemSeedContext::wrapping_key_id`, reopens the result and returns a
`ProvisionedMlKemSeed`: the existing 92-byte version-one record (bound to
tenant, recipient, wrapping key, generation and public key), the public key and
`key_ref()` = `sha256:` + lowercase hex SHA-256 of the encoded public key
(`mlkem_public_key_ref`). The raw seed is never returned, logged or written;
it only exists in zeroizing memory during the call. Nothing is written to the
store, so the caller persists the record.

This API does not choose the current generation, authorize writes or reserve
generation numbers. The caller must keep generations strictly increasing and
never provision the same number twice. Each record uses a random 96-bit nonce,
so keep the number of records per wrapping key small. Generic `aes256-wrap`
entries cannot provision. Existing read APIs are unchanged.

Validation: `cargo test --locked -p aunsorm-kms --no-default-features --features kms-managed-pq,kms-mlkem-seed-provision provisioned_`.


### Experimental one-shot packet reader

Enable `kms-mlkem-packet` to use `KmsClient::decrypt_mlkem_seed_packet`.
It opens the local protected record and immediately uses the prepared key for
the RustCrypto one-shot packet API, without returning the key or seed. It
returns plaintext only after packet integrity checks. Callers still have to
authorize the tenant and recipient, establish the current generation and
expected public key from trusted storage, keep separate keys for different
authorization domains, and supply the expected packet context. This is not
a replay authority, packet sender identity check, remote KMS route, or
post-quantum session mechanism. Encoded packets are limited to 8 MiB. The
feature is disabled by default.


### Scoped local backup restore approvals

For a local restore, configure a distinct stable destination ID using
`KmsClient::from_config_for_bound_restore`. Approvers sign the bytes from
`bound_local_restore_message` under `BOUND_LOCAL_RESTORE_OPERATION`.
The signing message binds the configured destination, exact encrypted
backup bytes (by SHA-256), and an exclusive deadline at most one hour away.
`restore_local_backup_bound` checks the current store's approval policy
before replacing it. Bound restores require distinct non-weak public keys
in that policy and use strict Ed25519 signature verification. Distinct keys
do not prove separate operators or custody. A bound client refuses the
legacy restore method.

This changes only the in-memory store. Provision the ID outside requests
and backups, verify freshness independently, and reconcile the persisted
store separately. This is neither single-use authorization nor proof of
the latest backup. Clients using the original constructor keep their
legacy behavior; do not use that legacy path when bound approval is required.

An opt-in local restore can also require a recovery-authority checkpoint.
Sign `LocalRestoreCheckpoint::signing_message` over the destination, backup
generation, encrypted backup digest and expiry. Open the recovery client
with `KmsClient::from_config_for_checkpointed_local_restore`. The destination,
current expected generation and authority verification key must come from a
trusted source independent of the checkpoint, backup and approval bundle.
The authority must not be one of the current store's restore approval keys.
The existing bound multi-party approval is still required, and the restore
must commit before both deadlines. Keep the current generation in an external
recovery authority; this client does not persist it or consume checkpoints.

### Local managed bridge status (opt-in)

Build separately with the repository's pinned stable toolchain:

```sh
cargo +1.100.1 build --locked -p aunsorm-kms --no-default-features \
  --features managed-bridge --bin aunsorm-managed-bridge
aunsorm-managed-bridge capabilities
aunsorm-managed-bridge status /run/aunsorm/profile.json /run/aunsorm/grant.jws
```

This is a one-shot status runner, not a network server. It accepts no secret
arguments and exposes no enrollment, signing, decrypt, seal, mutation or
fallback command. Its one-line JSON result contains only protocol fields;
errors go to stderr as fixed messages with a nonzero exit status and no
successful status report. Grant windows are classified against the local OS
clock, which this runner does not attest. Even `within_window` is not write
authority. An `authenticated` KMS result proves the selected protected local
record opened under the configured custody, not that it is the latest record.

Keep the trusted profile and referenced paths in operator-owned, read-only
mounts, separate from the independently signed compact Case-compatible grant.
The profile is selected by local configuration, never by a token or request.
All six paths (including the two command arguments) must be absolute. The
profile uses exactly these fields:

- `schema`: `aunsorm-managed-bridge/v1`.
- `application`, `deployment`, `license_id`: independently provisioned Case
  identities. The application and deployment use canonical lowercase slugs.
- `case_issuer`, `case_kid`, `case_ed25519_public_key_hex`: the trusted issuer
  origin, key ID and exact lowercase hex encoding of 32 raw public-key bytes.
  Do not take these from the grant.
- `calibration_sha256`, `key_ref`, `generation`: the 32-byte lowercase hex
  calibration fingerprint, the provisioned `sha256:` ML-KEM public-key
  reference and its positive generation.
- `tenant_id`, `recipient_id`, `wrapping_key_id`: 16-byte lowercase hex
  local custody IDs.
- `kms_store`, `kms_store_key`, `mlkem_public_key`, `protected_seed_record`:
  paths to the Core encrypted JSON store (up to 4 MiB), the exact 32 raw store
  key bytes, the exact 1184 public-key bytes and the exact 92 protected seed
  record bytes. These files are not sent over the process boundary.

The grant file holds one compact signed JWS (optional final LF or CRLF).
There is no dependency on private product repositories, no live issuer lookup,
and no integration with an application database or session. The existing
packet permissions and defaults are unchanged. Commercial managed writes
still need trusted time, current-generation/revocation evidence and an
application-bound transaction or write fence. No production activation
or signed release is implied.

## Offline customer recovery file (Linux)

Build the `aunsorm-cli` package with the `kms-recovery` feature. The command
uses the current policy store's approval keys and an independently signed
checkpoint to stage the exact encrypted backup as a new local store. It
does not contact Case, alter the policy store or activate writers.

    cargo build --locked -p aunsorm-cli --features kms-recovery
    aunsorm-cli kms-recover \
      --policy-store /private/current.store --policy-store-key /private/current.key \
      --backup /private/customer.backup --backup-key /private/customer.key \
      --target TRUSTED_TARGET_HEX --generation TRUSTED_GENERATION \
      --authority-key /private/checkpoint-public.key --checkpoint /private/checkpoint.json \
      --approvals /private/approvals.json --output /private/recovered.store

Use an operator-owned, private directory. All input files are absolute,
regular files with mode 0400 or 0600. Key files contain exactly 32 raw
bytes. The authority file holds a public key. The store and backup key
files hold separate customer-controlled keys. Keep the keys outside the
store images and outside the approval bundle.

A checkpoint JSON contains `target` (16 bytes in hex), `generation`,
`backup_sha256` (32 bytes in hex), `expires_at` (Unix seconds), and
`signature` (64 bytes in hex). The independent authority signs the
bytes returned by `LocalRestoreCheckpoint::signing_message`. Supply the
expected target and generation from trusted deployment state, outside
the checkpoint and backup. The approvals JSON contains `expires_at` and
`signatures`, an array of `signer_id` and 64-byte hex `signature` fields.
The current store's approval signers sign the bytes returned by
`bound_local_restore_message`. The same target, backup bytes and approval
deadline must be used.

The staged file remains encrypted under the customer backup key and is
created without overwriting any existing file. Reopen it with that key
using the normal KMS configuration. Check the product's independently
authorized restore gate, matching database backup, catalog and historical
seed records before adopting it. Preserve the prior store and its recovery
evidence for rollback.

### Customer-controlled backup

The same Linux `kms-recovery` feature enables `kms-backup-request` and
`kms-backup`. Use a privately held, randomly generated 32-byte customer
backup key and a source-store snapshot with an existing approval policy.

```sh
aunsorm-cli kms-backup-request \
  --policy-store /private/store.snapshot --backup-key /private/customer.key \
  --expires-at "$EXPIRY" > /private/backup-request.bin

aunsorm-cli kms-backup \
  --policy-store /private/store.snapshot --policy-store-key /private/store.key \
  --backup-key /private/customer.key --approvals /private/backup-approvals.json \
  --output /private/customer.backup
```

The request is a binary Ed25519 signing message containing a domain prefix
(`Aunsorm/KMS/local-backup-approval/v2` followed by a NUL), signed Unix
expiry as a big-endian 64-bit integer, SHA-256 of the exact encrypted store
and SHA-256 of the customer backup key. Give the signers the request and
independently verified commitments. Keep the customer key private. Use the
same JSON structure as restore approvals, with the backup request expiry
and each approver's signature on the backup request.

The approval expires within one hour. Each approval binds the encrypted
source bytes and the recipient key commitment. The command refuses an
existing output and leaves the source snapshot untouched. Preserve the
separate restore policy, checkpoint evidence and customer key for recovery.
