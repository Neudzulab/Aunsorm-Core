# aunsorm-cli

`aunsorm-cli`, Aunsorm güvenlik araç takımına ait komut satırı
arabirimidir. EXTERNAL kalibrasyon bağlamını zorunlu tutarak
paket üretme ve çözme iş akışlarını otomatikleştirir.

## Özellikler

- Deterministik salt türetimi ile `encrypt` ve `decrypt` komutları.
- Parola girdileri için CLI geçmişine yazmayan `--password-file`
  seçeneği (dosya sonundaki satır sonları kırpılır).
- KDF profilleri (`mobile`, `low`, `medium`, `high`, `ultra`) ve
  AEAD seçimleri (`aes-gcm`, `chacha20poly1305`).
- Kalibrasyon metnini komut satırından veya `--calib-file` ile dosyadan
  güvenle okuma (satır sonları temizlenir).
- Kalibrasyon raporlarını JSON ya da metin formatında üretme (`--format text`).
- Opsiyonel ek bağlamsal AAD girişi (metin ya da dosya).
- KEM alanlarını manuel besleme desteği (ileri sürümler için)
  ve strict kipinin ortam/parametre ile yönetimi.
- Oturum ratchet akışları için `session-encrypt` ve
  `session-decrypt` komutları; ratchet durumu ile replay store
  JSON dosyaları otomatik güncellenir.
- `--out` benzeri çıktı parametrelerinde `-` değeri desteklenir;
  böylece Base64 paketler, raporlar veya JWT çıktıları doğrudan
  stdout üzerinden boru hatlarına yönlendirilebilir.
- JWT anahtar üretimi, imzalama/doğrulama ve JWKS dışa aktarımı.
- Kalibrasyon uzantılı Ed25519 öz-imzalı X.509 sertifika üretimi.
- Uzak API uçlarını keşfeden ve raporlayan `validate-endpoints` komutu.

## Kullanım

```bash
cargo run -p aunsorm-cli -- encrypt \
  --password-file secret.txt \
  --in plaintext.bin \
  --out packet.b64 \
  --org-salt V2VBcmVLdXQuZXU= \
  --calib-text "Neudzulab | Prod | 2025-08"
```

Kalibrasyon metni bir dosyada tutuluyorsa, aynı komut
`--calib-file calib.txt` seçeneği ile de çalıştırılabilir; dosya
sonundaki boş satırlar otomatik kırpılır.

```bash
cargo run -p aunsorm-cli -- decrypt \
  --password-file secret.txt \
  --in packet.b64 \
  --out recovered.bin \
  --org-salt V2VBcmVLdXQuZXU= \
  --calib-text "Neudzulab | Prod | 2025-08"
```

`decrypt` komutu için de aynı şekilde `--calib-file` kullanılabilir.

Raporları insan tarafından okunur biçimde almak için `calib` alt
komutlarına `--format text` parametresini ekleyebilirsiniz.

# Oturum Kullanımı

```bash
cargo run -p aunsorm-cli -- decrypt \
  --password-file secret.txt \
  --in bootstrap.b64 \
  --out bootstrap.bin \
  --org-salt V2VBcmVLdXQuZXU= \
  --calib-text "Neudzulab | Prod | 2025-08" \
  --metadata-out session-metadata.json

cargo run -p aunsorm-cli -- session-encrypt \
  --metadata session-metadata.json \
  --state sender-state.json \
  --ratchet-root-file ratchet-root.b64 \
  --session-id AbCd...== \
  --in message.bin \
  --out session-packet.b64

cargo run -p aunsorm-cli -- session-decrypt \
  --metadata session-metadata.json \
  --state receiver-state.json \
  --store receiver-store.json \
  --ratchet-root-file ratchet-root.b64 \
  --session-id AbCd...== \
  --in session-packet.b64 \
  --out plain.bin
```

İlk kullanımda `--ratchet-root-file`, standart Base64 biçiminde 32 baytlık
kök anahtar içeren özel bir normal dosyayı gösterir. Dosya başında ve sonunda
ASCII boşluklara izin verilir; dosya en çok 128 bayt olabilir. Unix'te grup ve
diğer kullanıcı izinleri kapalı olmalıdır (örneğin `0600`). Unix dışındaki
sistemlerde özel dosya ve dizin izinlerini önceden ayarlayın. Sembolik
bağlantı kabul edilmez; Unix'te ek sabit bağlantı da kabul edilmez. Dosyayı
güvenilir, yetkisiz kişilerin değiştiremediği bir dizinde tutun ve çıktılardan
ayrı bir yol kullanın. Bu seçenek anahtarı komut argümanlarına koymaz, ancak
dosyayı şifrelemez veya silmez. Durum dosyası zaten varsa kök anahtar dosyası
okunmaz. Eski `--ratchet-root` seçeneği uyumluluk için durur, fakat anahtarı
komut argümanlarına taşır ve dosya seçeneğiyle birlikte kullanılamaz.

Oturum komutlarında `--state` özel bir normal dosyayı göstermelidir;
`--state -` ve sembolik bağlantılar reddedilir. Unix'te başka sabit
bağlantısı olan ya da grup veya diğer kullanıcı izinleri açık olan durum
dosyaları da reddedilir. Yeni veya güncellenen dosyalar
aynı dizinde, yalnızca sahibi erişebilecek şekilde (`0600` veya daha kısıtlı)
oluşturulur. Unix dışındaki sistemlerde dizinin erişim izinlerini kullanım
öncesinde kısıtlayın. Dizin güvenilir olmalı ve yetkisiz kişilerce
değiştirilememelidir. İzinleri uygun eski JSON dosyaları okunmaya devam eder;
güncelleme eski kopyaları veya önceki olası ifşayı geri almaz.

Linux'ta CLI, dosya içeriğini eşitledikten sonra dosyayı yerine koyar ve
bulunduğu dizini de [diske eşitler](https://man7.org/linux/man-pages/man2/fsync.2.html).
Yeni alt dizinler oluşturulduysa var olan ilk üst dizine kadar dizin
kayıtları da eşitlenir. Önceden var olan üst dizinlerin kalıcı biçimde
oluşturulduğu varsayılır; dosya sisteminin dizin eşitlemesini desteklemesi
gerekir. Dosya yerine konduktan sonra eşitleme hata verirse kalıcılık
doğrulanmamış olabilir; komutu körlemesine yeniden çalıştırmayın. Diğer
platformlarda mevcut dosya yazım davranışı değişmez.

Durum dosyası anahtar materyali içerir ve diskte şifrelenmez. Tek dosya
değişimi, paket çıktısı ve replay store ile ortak bir işlem veya eski yedeğe
dönme koruması sağlamaz.

Aynı durum dosyasını kullanan oturum komutları, dosyanın yanındaki
`<durum>.lock` dosyası üzerinden sırayla çalışır; kilit dosyası silinmez ve
bekleme için zaman aşımı yoktur. `session encrypt` paketi ancak ilerletilmiş
durum diske yazıldıktan sonra yayımlar: durum yazılamazsa paket ortaya
çıkmaz, paket yazılamazsa o mesaj numarası bir daha kullanılmaz. Kilit
yalnızca aynı makinedeki süreçler arasında geçerlidir; durum dosyasının
kopyalanması ya da eski bir yedeğin geri yüklenmesi aynı anahtar ve nonce ile
ikinci bir paket üretilmesine yol açabilir.

Özel anahtar, tohum ve ACME hesap dosyaları (`--key-out`, JWT anahtar dosyası,
hesap durumu) Unix'te yalnızca sahibinin okuyabileceği (`0600`) yeni bir dosya
olarak yazılır ve hedefin yerine konur; hedefteki sembolik bağlantı izlenmez,
eski dosyanın daha geniş izinleri korunmaz. `-`, `/dev/stdout` ve
`/dev/fd/N` gibi akış hedeflerine doğrudan yazılır.

Her komutun ayrıntılı yardım sayfasına `--help` ile erişilebilir.

Parola dosyaları yalnızca satır sonu karakterlerinden arındırılır;
dosya boşsa komut hata döndürür.


## Deneysel Linux alıcı kaydı

Bu yol varsayılan derlemede yoktur. Yalnızca Linux'ta
`--features experimental-receive-checkpoint` ile açılır. Özel, önceden
oluşturulmuş (`0700`) bir dizin ve yeni bir oturum kullanın. Dizin yolu ve
üst dizinleri güvenilir olmalı; yerel dosya sistemi ilgili dizin
kilidini ve eşitlemeyi desteklemelidir. Her oturumun ayrı bir dizini olmalı.
`--metadata` ve `--session-id` doğrulanmış oturum kurulumundan gelmelidir.

```bash
cargo run -p aunsorm-cli --features experimental-receive-checkpoint -- \
  session-receive-checkpoint --checkpoint-dir receiver-private \
  --metadata session-metadata.json --session-id AbCd...== \
  --initialize-with-root-file ratchet-root.b64 --in session-packet.b64
```

Başarılı ilk kayıttan sonra `--initialize-with-root-file` seçeneğini yeniden
vermeyin. Eski bölünmüş durum dosyaları içe aktarılmaz; kayıp bir kayıt eski
bir oturumla otomatik yeniden başlatılmaz. Alıcı, doğrulanmış paket için hem
bir sonraki ratchet durumunu hem de son kabul edilen mesaj numarasını aynı
özel dosyada kaydeder; ancak yazım ve eşitleme tamamlanınca stdout'a çıkar.
Bir dizin kilidi, aynı kipte çalışan alıcıların birbirine karışmasını önler.

**Üretim kipi değildir.** Kabulün kaydı ile stdout teslimi aynı işlem
değildir: kayıt tamamlandıktan sonra işlem durursa ya da stdout yazımı
başarısız olursa mesaj teslim edilmemiş olabilir ve otomatik olarak yeniden
verilmez. Yeniden denemeden önce çıktıyı ve kayıt durumunu kontrol edin.
Kayıt diskte şifrelenmez ve eski yedeğe dönmeyi tespit etmez. Eski
`session-decrypt` komutu ve gönderici davranışı değişmez.

## Endpoint Doğrulama

```bash
cargo run -p aunsorm-cli -- validate-endpoints \
  --base-url https://api.example.com \
  --markdown-report endpoint-report.md \
  --json-output endpoint-results.json \
  --allowlist ci/endpoint-validator-allowlist.json
```

Komut otomatik olarak OpenAPI, sitemap ve HTML kaynaklarını tarayıp uçları
toplar, güvenli metodları çağırır ve başarısızlıkları Markdown/JSON olarak
raporlar. Allowlist dosyası bilinen hataları toleranslı hale getirir.

### Offline Calibration V2 assertion issuance (opt-in, Linux)

A separately provisioned operator can sign a V2 context assertion, without
running a service or putting seed, note or salt bytes in the command line:

```sh
cargo +1.100.1 run --locked -p aunsorm-cli --features calibration-v2-issuer -- \
  calib issue-v2-context --policy-file /private/issuer-policy.json \
  --signing-key-file /private/issuer.seed --output /private/new-context.jwt
```

The operator-owned JSON policy has exactly these fields:

- `schema`: `aunsorm-calibration-v2-issuer/v1`.
- `issuer`, `tenant`, `key_id`: exact provisioned issuer identity, canonical
  unpadded Base64URL tenant bytes and dedicated Ed25519 key identifier.
- `issuer_key_sha256`: trusted lowercase hex SHA-256 of the 32 raw Ed25519
  public-key bytes. Provision independently of the seed and returned assertion.
- `organization_salt_file`, `calibration_note_file`: absolute paths to the
  standard Base64 organization salt and UTF-8 note.
- `lifetime_secs`: whole seconds in 1–3600.

Keep these inputs and the raw 32-byte seed in protected operator-owned
directories. Files must be private (0400 or 0600) and regular, with no
symbolic or hard-link aliases. Parent paths must be controlled by the
operator. Use a dedicated reliably provisioned issuer key; never reuse a
Case-grant, clock, or interactive JWT signing key. The output directory must
be private and operator-owned. The command emits no token to stdout and will
not replace an existing output. Verify the result separately with
`calib verify-v2-context`, the independently distributed public JWK, and
`--issuer-key-sha256`.

This command trusts local operator configuration and the local system time.
It is not customer self-service, a trust-anchor installation, a Case grant,
an enrollment endpoint, an attested clock, or proof of production authority.
It does not activate Calibration V2 for sessions or packets.
