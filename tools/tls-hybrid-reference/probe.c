/* Independent OpenSSL reference experiment, not Aunsorm runtime code. */
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <stdio.h>
#include <string.h>

#ifdef REQUIRE_MLDSA
#define PROFILE "aunsorm-pq-mtls/1"
#define WRONG_PROFILE "aunsorm-pq-mtls/2"
#else
#define PROFILE "aunsorm-reference/1"
#define WRONG_PROFILE "aunsorm-reference/2"
#endif
#define DIGEST_BYTES 32

struct peer_policy {
    unsigned char client[DIGEST_BYTES];
    unsigned char server[DIGEST_BYTES];
};

static int select_profile(SSL *ssl, const unsigned char **out, unsigned char *outlen,
                          const unsigned char *in, unsigned int inlen, void *arg) {
    (void)ssl;
    (void)arg;
    if (inlen != sizeof(PROFILE) || in[0] != sizeof(PROFILE) - 1 ||
        memcmp(in + 1, PROFILE, sizeof(PROFILE) - 1) != 0)
        return SSL_TLSEXT_ERR_ALERT_FATAL;
    *out = in + 1;
    *outlen = in[0];
    return SSL_TLSEXT_ERR_OK;
}

static SSL_CTX *configure(int server, const char *certificate, const char *key,
                          const char *ca, const char *group, const char *profile) {
    SSL_CTX *ctx = SSL_CTX_new(server ? TLS_server_method() : TLS_client_method());
    if (ctx == NULL)
        return NULL;
    SSL_CTX_set_verify(ctx, server ? SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT
                                  : SSL_VERIFY_PEER, NULL);
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);
#ifdef REQUIRE_MLDSA
    if (!SSL_CTX_set1_sigalgs_list(ctx, "mldsa65") ||
        !SSL_CTX_set1_client_sigalgs_list(ctx, "mldsa65")) {
        SSL_CTX_free(ctx);
        return NULL;
    }
#endif
    if (!SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION) ||
        !SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION) ||
        !SSL_CTX_set1_groups_list(ctx, group) ||
        !SSL_CTX_set_num_tickets(ctx, 0) ||
        !SSL_CTX_set_max_early_data(ctx, 0) ||
        !SSL_CTX_load_verify_locations(ctx, ca, NULL) ||
        (certificate != NULL &&
         (!SSL_CTX_use_certificate_chain_file(ctx, certificate) ||
          !SSL_CTX_use_PrivateKey_file(ctx, key, SSL_FILETYPE_PEM) ||
          !SSL_CTX_check_private_key(ctx)))) {
        SSL_CTX_free(ctx);
        return NULL;
    }
    if (server) {
        SSL_CTX_set_alpn_select_cb(ctx, select_profile, NULL);
    } else if (profile != NULL) {
        unsigned char offer[sizeof(PROFILE)];
        const size_t length = strlen(profile);
        if (length != sizeof(PROFILE) - 1) {
            SSL_CTX_free(ctx);
            return NULL;
        }
        offer[0] = (unsigned char)length;
        memcpy(offer + 1, profile, length);
        if (SSL_CTX_set_alpn_protos(ctx, offer, sizeof(offer)) != 0) {
            SSL_CTX_free(ctx);
            return NULL;
        }
    }
    return ctx;
}

static int step(SSL *ssl) {
    if (SSL_is_init_finished(ssl))
        return 1;
    int result = SSL_do_handshake(ssl);
    if (result == 1)
        return 1;
    int error = SSL_get_error(ssl, result);
    return (error == SSL_ERROR_WANT_READ || error == SSL_ERROR_WANT_WRITE) ? 0 : -1;
}

/* 1 completed, 0 handshake rejected, -1 setup/probe failure. */
static int connect_memory(SSL *client, SSL *server) {
    BIO *client_bio = NULL;
    BIO *server_bio = NULL;
    if (client == NULL || server == NULL || !SSL_set1_host(client, "server.example"))
        return -1;
    if (!BIO_new_bio_pair(&client_bio, 0, &server_bio, 0))
        return -1;
    SSL_set_bio(client, client_bio, client_bio);
    SSL_set_bio(server, server_bio, server_bio);
    SSL_set_connect_state(client);
    SSL_set_accept_state(server);
    for (unsigned attempt = 0; attempt < 128; ++attempt) {
        int client_progress = step(client);
        int server_progress = step(server);
        if (client_progress < 0 || server_progress < 0)
            return 0;
        if (client_progress == 1 && server_progress == 1)
            return 1;
    }
    return -1;
}

static int hybrid_verified(SSL *ssl) {
    if (!SSL_is_init_finished(ssl) || SSL_version(ssl) != TLS1_3_VERSION ||
        SSL_session_reused(ssl) || SSL_get_early_data_status(ssl) != SSL_EARLY_DATA_NOT_SENT ||
        SSL_get_verify_result(ssl) != X509_V_OK || SSL_get0_peer_certificate(ssl) == NULL)
        return 0;
#ifdef REQUIRE_MLDSA
    int peer_signature = NID_undef;
    if (SSL_get_peer_signature_type_nid(ssl, &peer_signature) != 1 ||
        peer_signature != NID_ML_DSA_65 ||
        !EVP_PKEY_is_a(X509_get0_pubkey(SSL_get0_peer_certificate(ssl)), "ML-DSA-65"))
        return 0;
#endif
    const char *group = SSL_group_to_name(ssl, SSL_get_negotiated_group(ssl));
    return group != NULL && strcmp(group, "X25519MLKEM768") == 0;
}

static int leaf_digest(X509 *certificate, unsigned char out[DIGEST_BYTES]) {
    unsigned int length = 0;
    return certificate != NULL && X509_digest(certificate, EVP_sha256(), out, &length) == 1 &&
           length == DIGEST_BYTES;
}

static int selected_profile(SSL *ssl) {
    const unsigned char *selected = NULL;
    unsigned int size = 0;
    SSL_get0_alpn_selected(ssl, &selected, &size);
    return selected != NULL && size == sizeof(PROFILE) - 1 &&
           memcmp(selected, PROFILE, size) == 0;
}

/* Pins are provisioned for this fixture role pair, not supplied by the peer. */
static int authorized(SSL *ssl, const struct peer_policy *policy) {
    unsigned char remote[DIGEST_BYTES];
    unsigned char local[DIGEST_BYTES];
    const int server = SSL_is_server(ssl);
    const unsigned char *expected_remote = server ? policy->client : policy->server;
    const unsigned char *expected_local = server ? policy->server : policy->client;
    return hybrid_verified(ssl) && selected_profile(ssl) &&
           leaf_digest(SSL_get0_peer_certificate(ssl), remote) &&
           leaf_digest(SSL_get_certificate(ssl), local) &&
           CRYPTO_memcmp(remote, expected_remote, sizeof(remote)) == 0 &&
           CRYPTO_memcmp(local, expected_local, sizeof(local)) == 0;
}

static int export_context(SSL *ssl, const struct peer_policy *policy,
                          const unsigned char application[DIGEST_BYTES],
                          unsigned char out[DIGEST_BYTES]) {
    static const char label[] = "EXPORTER-Aunsorm-authorized-reference-v1";
    unsigned char context[sizeof(PROFILE) - 1 + 3 * DIGEST_BYTES];
    if (!authorized(ssl, policy))
        return 0;
    size_t offset = sizeof(PROFILE) - 1;
    memcpy(context, PROFILE, offset);
    memcpy(context + offset, policy->client, DIGEST_BYTES);
    memcpy(context + offset + DIGEST_BYTES, policy->server, DIGEST_BYTES);
    memcpy(context + offset + 2 * DIGEST_BYTES, application, DIGEST_BYTES);
    return SSL_export_keying_material(ssl, out, DIGEST_BYTES, label, sizeof(label) - 1,
                                      context, sizeof(context), 1);
}

enum expectation {
    HANDSHAKE_REFUSED,
    AUTHORIZED_PAIR,
    CLIENT_NOT_AUTHORIZED,
    SERVER_NOT_AUTHORIZED,
    PROFILE_MISSING,
};

static int run(SSL_CTX *client_ctx, SSL_CTX *server_ctx, const struct peer_policy *policy,
               enum expectation expected, unsigned char out[DIGEST_BYTES]) {
    SSL *client = SSL_new(client_ctx);
    SSL *server = SSL_new(server_ctx);
    const unsigned char context_a[DIGEST_BYTES] = {1};
    const unsigned char context_b[DIGEST_BYTES] = {2};
    unsigned char peer[DIGEST_BYTES] = {0};
    unsigned char independent[DIGEST_BYTES] = {0};
    int result = connect_memory(client, server);
    int success = 0;
    if (expected == HANDSHAKE_REFUSED) {
        success = result == 0;
    } else if (result == 1 && hybrid_verified(client) && hybrid_verified(server)) {
        switch (expected) {
        case AUTHORIZED_PAIR:
            success = export_context(client, policy, context_a, out) &&
                      export_context(server, policy, context_a, peer) &&
                      export_context(client, policy, context_b, independent) &&
                      CRYPTO_memcmp(out, peer, sizeof(peer)) == 0 &&
                      CRYPTO_memcmp(out, independent, sizeof(independent)) != 0;
            break;
        case CLIENT_NOT_AUTHORIZED:
            success = selected_profile(server) &&
                      !export_context(server, policy, context_a, peer);
            break;
        case SERVER_NOT_AUTHORIZED:
            success = selected_profile(client) &&
                      !export_context(client, policy, context_a, peer);
            break;
        case PROFILE_MISSING:
            success = !selected_profile(client) && !selected_profile(server) &&
                      !export_context(client, policy, context_a, peer) &&
                      !export_context(server, policy, context_a, independent);
            break;
        case HANDSHAKE_REFUSED:
            break;
        }
    }
    OPENSSL_cleanse(peer, sizeof(peer));
    OPENSSL_cleanse(independent, sizeof(independent));
    SSL_free(client);
    SSL_free(server);
    ERR_clear_error();
    return success;
}

int main(int argc, char **argv) {
#ifdef REQUIRE_MLDSA
    if (argc != 14)
#else
    if (argc != 10)
#endif
        return 2;
    static const char hybrid[] = "X25519MLKEM768";
    SSL_CTX *server = configure(1, argv[2], argv[3], argv[1], hybrid, NULL);
    SSL_CTX *client = configure(0, argv[4], argv[5], argv[1], hybrid, PROFILE);
    SSL_CTX *other_client = configure(0, argv[6], argv[7], argv[1], hybrid, PROFILE);
    SSL_CTX *other_server = configure(1, argv[8], argv[9], argv[1], hybrid, NULL);
    SSL_CTX *no_certificate = configure(0, NULL, NULL, argv[1], hybrid, PROFILE);
    SSL_CTX *classical = configure(0, argv[4], argv[5], argv[1], "X25519", PROFILE);
    SSL_CTX *no_profile = configure(0, argv[4], argv[5], argv[1], hybrid, NULL);
    SSL_CTX *wrong_profile = configure(0, argv[4], argv[5], argv[1], hybrid,
                                       WRONG_PROFILE);
#ifdef REQUIRE_MLDSA
    SSL_CTX *ed_client = configure(0, argv[10], argv[11], argv[1], hybrid, PROFILE);
    SSL_CTX *ed_server = configure(1, argv[12], argv[13], argv[1], hybrid, NULL);
#endif
    struct peer_policy policy = {0};
    unsigned char first[DIGEST_BYTES] = {0};
    unsigned char second[DIGEST_BYTES] = {0};
    unsigned char unused[DIGEST_BYTES] = {0};
    int ok = server != NULL && client != NULL && other_client != NULL && other_server != NULL &&
             no_certificate != NULL && classical != NULL && no_profile != NULL &&
             wrong_profile != NULL &&
             leaf_digest(SSL_CTX_get0_certificate(client), policy.client) &&
             leaf_digest(SSL_CTX_get0_certificate(server), policy.server) &&
             run(client, server, &policy, AUTHORIZED_PAIR, first) &&
             run(client, server, &policy, AUTHORIZED_PAIR, second) &&
             CRYPTO_memcmp(first, second, sizeof(first)) != 0 &&
             run(other_client, server, &policy, CLIENT_NOT_AUTHORIZED, unused) &&
             run(client, other_server, &policy, SERVER_NOT_AUTHORIZED, unused) &&
             run(no_profile, server, &policy, PROFILE_MISSING, unused) &&
             run(wrong_profile, server, &policy, HANDSHAKE_REFUSED, unused) &&
             run(no_certificate, server, &policy, HANDSHAKE_REFUSED, unused) &&
             run(classical, server, &policy, HANDSHAKE_REFUSED, unused);
#ifdef REQUIRE_MLDSA
    ok = ok && ed_client != NULL && ed_server != NULL &&
         run(ed_client, server, &policy, HANDSHAKE_REFUSED, unused) &&
         run(client, ed_server, &policy, HANDSHAKE_REFUSED, unused);
    SSL_CTX_free(ed_client);
    SSL_CTX_free(ed_server);
#endif
    OPENSSL_cleanse(first, sizeof(first));
    OPENSSL_cleanse(second, sizeof(second));
    OPENSSL_cleanse(unused, sizeof(unused));
    SSL_CTX_free(server);
    SSL_CTX_free(client);
    SSL_CTX_free(other_client);
    SSL_CTX_free(other_server);
    SSL_CTX_free(no_certificate);
    SSL_CTX_free(classical);
    SSL_CTX_free(no_profile);
    SSL_CTX_free(wrong_profile);
    if (!ok) {
        fputs("Hybrid TLS reference probe failed.\n", stderr);
        return 1;
    }
    puts("TLS 1.3 X25519MLKEM768 mTLS: authorized peers and negotiated profile bound to a fresh contextual exporter.");
#ifdef REQUIRE_MLDSA
    puts("Both peer signatures: ML-DSA-65; classical-only credentials refused.");
#endif
    puts("Policy controls: missing or incompatible profile and unauthorized authenticated peers cannot export.");
    return 0;
}
