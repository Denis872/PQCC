#include <oqs/oqs.h>
#include <stddef.h>
#include <stdint.h>

void pqcc_oqs_init(void) {
    OQS_init();
}

void pqcc_oqs_destroy(void) {
    OQS_destroy();
}

OQS_SIG *pqcc_oqs_new(int param_set) {
    const char *alg = NULL;
    if (param_set == 44) {
        alg = OQS_SIG_alg_ml_dsa_44;
    } else if (param_set == 65) {
        alg = OQS_SIG_alg_ml_dsa_65;
    } else if (param_set == 87) {
        alg = OQS_SIG_alg_ml_dsa_87;
    }
    if (alg == NULL) {
        return NULL;
    }
    if (!OQS_SIG_supports_ctx_str(alg)) {
        return NULL;
    }
    return OQS_SIG_new(alg);
}

void pqcc_oqs_free(OQS_SIG *sig) {
    OQS_SIG_free(sig);
}

void pqcc_oqs_lengths(const OQS_SIG *sig, size_t *pk_len, size_t *sk_len, size_t *sig_len) {
    *pk_len = sig->length_public_key;
    *sk_len = sig->length_secret_key;
    *sig_len = sig->length_signature;
}

int pqcc_oqs_keypair(const OQS_SIG *sig, uint8_t *pk, uint8_t *sk) {
    return OQS_SIG_keypair(sig, pk, sk) == OQS_SUCCESS ? 0 : -1;
}

int pqcc_oqs_sign(
    const OQS_SIG *sig,
    uint8_t *signature,
    size_t *signature_len,
    const uint8_t *message,
    size_t message_len,
    const uint8_t *ctx,
    size_t ctx_len,
    const uint8_t *sk
) {
    static const uint8_t k_empty = 0;
    const uint8_t *msg_ptr = message_len == 0 ? &k_empty : message;
    const uint8_t *ctx_ptr = ctx_len == 0 ? NULL : ctx;
    return OQS_SIG_sign_with_ctx_str(
        sig, signature, signature_len, msg_ptr, message_len, ctx_ptr, ctx_len, sk
    ) == OQS_SUCCESS ? 0 : -1;
}

int pqcc_oqs_verify(
    const OQS_SIG *sig,
    const uint8_t *message,
    size_t message_len,
    const uint8_t *signature,
    size_t signature_len,
    const uint8_t *ctx,
    size_t ctx_len,
    const uint8_t *pk
) {
    static const uint8_t k_empty = 0;
    const uint8_t *msg_ptr = message_len == 0 ? &k_empty : message;
    const uint8_t *sig_ptr = signature_len == 0 ? &k_empty : signature;
    const uint8_t *ctx_ptr = ctx_len == 0 ? NULL : ctx;
    return OQS_SIG_verify_with_ctx_str(
        sig, msg_ptr, message_len, sig_ptr, signature_len, ctx_ptr, ctx_len, pk
    ) == OQS_SUCCESS ? 1 : 0;
}
