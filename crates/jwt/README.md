# aunsorm-jwt

## Servisin Görevi
JWT katmanı Ed25519 (`EdDSA`) ve `ML-DSA-65` imzalı token üretimi ve doğrulamasını destekler. Sunucuda Ed25519 varsayılandır; ML-DSA-65 imzalama açıkça yapılandırılır. Kitaplık doğrulama seçeneklerinde JTI kontrolü varsayılan olarak zorunludur; bu seçenek açıkken eksik JTI veya JTI deposu doğrulama hatasına neden olur.

## Portlar
- **50011** — Auth servisindeki JWT uçları (gateway üzerinden erişilir)

## Örnek İstek/Response

### Authorization Code (PKCE) akışı

```bash
# 1. Yetkilendirme başlat. Kullanıcıyı oturum açtırmış sunucu çağırır; tarayıcıdan çağrılmaz.
curl -X POST http://${HOST:-localhost}:50011/oauth/begin-auth \
  -H "Content-Type: application/json" \
  -H "X-Aunsorm-Internal-Secret: $AUNSORM_INTERNAL_SECRET" \
  -d '{"grant_type":"authorization_code","subject":"alice","client_id":"demo-client","redirect_uri":"https://app.example.com/callback","code_challenge":"<S256_challenge>","code_challenge_method":"S256"}'

# 2. Token al
curl -X POST http://${HOST:-localhost}:50011/oauth/token \
  -H "Content-Type: application/json" \
  -d '{"grant_type":"authorization_code","code":"<code>","code_verifier":"<verifier>","client_id":"demo-client","redirect_uri":"https://app.example.com/callback"}'
```

### Client Credentials (M2M) akışı

```bash
curl -X POST http://${HOST:-localhost}:50011/oauth/token \
  -H "Content-Type: application/json" \
  -d '{"grant_type":"client_credentials","client_id":"service-client","client_secret":"aunsorm-service-secret"}'
```

```json
{
  "access_token": "<signed-jwt>",
  "token_type": "Bearer",
  "expires_in": 600,
  "refreshToken": "...",
  "refreshExpiresIn": 7200,
  "role": "service",
  "mfaVerified": false
}
```

> **Not:** `service-client` gizli anahtarını `AUNSORM_SERVICE_CLIENT_SECRET` ortam değişkeni ile geçersiz kılabilirsiniz.

## ML-DSA-65 (post-quantum) imzalar

`JwtSigner::new_ml_dsa_65(MlDsa65KeyPair)` produces JWS tokens with
`alg: "ML-DSA-65"` (FIPS 204, RustCrypto `ml-dsa`), signing the JWS signing
input with an empty context using the hedged (randomized) variant of ML-DSA.Sign.
Keys come from a 32-byte seed (`MlDsa65KeyPair::from_seed`) or from
`AunsormNativeRng` (`generate`). Public ML-DSA-65 JWKs use the public-key
encoding fields defined in [RFC 9964 §3](https://www.rfc-editor.org/rfc/rfc9964.html#section-3):
`kty: "AKP"` identifies the key type, `alg: "ML-DSA-65"` identifies the
algorithm, and `pub` contains the base64url-encoded 1952-byte public key.
Public JWKs do not contain `priv`. Signatures are 3309 bytes, so a token is
about 4.5 KB.

`JwtVerifier` accepts Ed25519 and ML-DSA-65 keys together (`new` with any
`Into<VerificationKey>`, or `from_jwks`). The key decides the algorithm: a
header `alg` that does not match the key type is rejected, so a token cannot be
moved between key types. `Jwks::to_map` still returns only Ed25519 keys and
skips `AKP` entries, so Ed25519-only consumers keep working when a JWKS also
publishes an ML-DSA key; `Jwks::to_verification_keys` returns both.

Existing `EdDSA` tokens, JWKs and `JwtSigner::new` are unchanged.
`JwtSigner::key_pair` now returns `Option<&Ed25519KeyPair>` (`None` for an
ML-DSA signer), and `Jwk` has a `pub_key` (`"pub"`) member that is empty and not
serialized for Ed25519 keys.

## Güvenlik Notları
- Yalnız `EdDSA` (Ed25519) ve `ML-DSA-65` doğrulanır. İmzalı `alg` alanı, seçilen doğrulama anahtarının algoritmasıyla eşleşmelidir.
- İmzalayıcı, imzalı başlığa `kid` ekler. Bilinmeyen bir `kid` reddedilir. Eski `kid` alanı olmayan tokenlar için varsayılan doğrulayıcı yapılandırılan ilk anahtarı kullanır; başka anahtar denemez.
- Yeni doğrulayıcılar `JwtVerifier::with_required_key_id()` ile bu eski uyumluluk davranışını kapatabilir. Sunucunun kendi anahtarlarıyla yaptığı doğrulamalarda karşılık gelen seçenek `AUNSORM_JWT_REQUIRE_KID=true`; ayarlanmamış veya `false` varsayılan davranışı korur. Bu seçenek hangi algoritmaların kabul edildiğini değiştirmez.
- JWKS imza doğrulaması için açık anahtarları ve `kid` değerlerini yayımlar: Ed25519 için `OKP`/`Ed25519`, ML-DSA-65 için `AKP`. `kid` şifre çözme anahtarı değildir.
- SQLite JTI deposu WAL kipinde açılır ve eşzamanlı erişimlere karşı test edilir.
- Rastgelelik ve JTI üretimi `AunsormNativeRng` ile yapılır.

## Eski JWE formatı

Eski `HybridJwe` formatı artık şifreleme veya çözme için desteklenmez. Rust
metotları `UnsupportedAlgorithm` döndürür. Tarihsel metadata ayrıştırılabilir,
ancak ayrıştırma güvenilirlik veya gizlilik garantisi vermez. HTTP servisinde
eski JWE uçları yetkili çağrılara `410 Gone` (`jwe_retired`) döndürür. İmzalı
JWT/JWKS bu değişiklikten etkilenmez ve içerik şifrelemesi yerine kullanılmaz.

Bu formatı kullanmış kurulumlar yükseltme öncesinde istemcilerini ve eski zarf
envanterini belirlemelidir. Güncelleme geçmiş zarflara gizlilik kazandırmaz.
Var olan kayıtlara yerinde dönüşüm veya otomatik fallback yapılmaz. Yeni bir
şifreli formatın anahtar yönetimi ve uyumluluğu ayrı incelenmelidir.

## Replay kaydı ve expiration leeway
Verifier yeni tüketim kayıtlarını `exp + leeway + 1 saniye` tarihine kadar tutar.
Ek saniye, kabulün `exp + leeway` sınırında kapsayıcı olmasını ve SQLite'ın
saniyeye yuvarlamasını korur. Zaman hesabı taşarsa `TimeConversion` hatası döner;
expiration olmayan kayıtlar önceki gibi süresiz kalır. Bu yalnız store saklama
süresidir; token'ın `exp`, leeway kabul kuralı ve JWT wire alanları değişmez.

Aynı store'u paylaşan verifier'lar kabul/retention politikalarını koordine
etmelidir. Daha sonra leeway artırılması veya önceden silinmiş kayıtların olması
bu düzeltmeyle geçmiş tüketim bilgisini geri getirmez. Eski SQLite satırlarının
raw-exp saklama süresi kendiliğinden uzatılmaz; kalıcı geçiş ayrıca doğrulanmalıdır. Namespace/JTI key kodlaması değiştirilmemiştir.

`tests/replay_schema_fence.rs`, gerçek mevcut SqliteJtiStore üzerinde altı geçici
WAL veritabanı kontrolü içerir. Yalnız sürüm işareti eski writer'ı durdurmaz;
görünüm/trigger bariyeri açık bağlantıda yazmayı ve yeniden açılan store'da index
oluşturmayı reddeder. Başarısız transaction eski tüketim kayıtlarını korur;
rollback projeksiyonu en uzun/süresiz saklamayı ve canonical fixture satırlarını
tutar. SQL dosyaları yalnız test fixture'ıdır; üretim verifier'ı bunları yüklemez.
Canonical atomic-consume API, tam geçmiş/drain ve güvenlik incelemesi hâlâ gerekir.
