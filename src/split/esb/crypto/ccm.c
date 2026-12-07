/*
 * Copyright (c) 2026 The ZMK Contributors
 *
 * SPDX-License-Identifier: MIT
 */

#include "ccm.h"

#define L_LEN 2 /* bytes of the length / counter field: 15 - nonce length */

int esb_ct_memcmp(const uint8_t *a, const uint8_t *b, size_t len) {
    uint8_t diff = 0;

    for (size_t i = 0; i < len; i++) {
        diff |= a[i] ^ b[i];
    }
    return diff;
}

static void xor_block(uint8_t *dst, const uint8_t *src, size_t len) {
    for (size_t i = 0; i < len; i++) {
        dst[i] ^= src[i];
    }
}

/* CBC-MAC over B_0 | encoded aad | message, each zero padded to a block */
static void ccm_mac(const struct esb_aes_key *key, const uint8_t *nonce, const uint8_t *aad,
                    size_t aad_len, const uint8_t *msg, size_t len, size_t tag_len,
                    uint8_t x[ESB_AES_BLOCK_LEN]) {
    /* B_0: flags | nonce | message length */
    x[0] = (uint8_t)((aad_len ? 0x40 : 0) | (((tag_len - 2) / 2) << 3) | (L_LEN - 1));
    memcpy(&x[1], nonce, ESB_CCM_NONCE_LEN);
    x[14] = (uint8_t)(len >> 8);
    x[15] = (uint8_t)len;
    esb_aes_encrypt(key, x, x);

    if (aad_len) {
        /* The first block starts with the 2 byte length of the aad */
        size_t pos = 2;

        x[0] ^= (uint8_t)(aad_len >> 8);
        x[1] ^= (uint8_t)aad_len;

        while (aad_len) {
            size_t n = ESB_AES_BLOCK_LEN - pos;

            if (n > aad_len) {
                n = aad_len;
            }
            xor_block(&x[pos], aad, n);
            esb_aes_encrypt(key, x, x);
            aad += n;
            aad_len -= n;
            pos = 0;
        }
    }

    while (len) {
        size_t n = len < ESB_AES_BLOCK_LEN ? len : ESB_AES_BLOCK_LEN;

        xor_block(x, msg, n);
        esb_aes_encrypt(key, x, x);
        msg += n;
        len -= n;
    }
}

/* Key stream block S_i = E(flags | nonce | i) */
static void ccm_stream_block(const struct esb_aes_key *key, const uint8_t *nonce, uint16_t i,
                             uint8_t s[ESB_AES_BLOCK_LEN]) {
    s[0] = L_LEN - 1;
    memcpy(&s[1], nonce, ESB_CCM_NONCE_LEN);
    s[14] = (uint8_t)(i >> 8);
    s[15] = (uint8_t)i;
    esb_aes_encrypt(key, s, s);
}

static void ccm_ctr(const struct esb_aes_key *key, const uint8_t *nonce, const uint8_t *in,
                    size_t len, uint8_t *out) {
    uint8_t s[ESB_AES_BLOCK_LEN];
    uint16_t i = 1;

    while (len) {
        size_t n = len < ESB_AES_BLOCK_LEN ? len : ESB_AES_BLOCK_LEN;

        ccm_stream_block(key, nonce, i++, s);
        for (size_t k = 0; k < n; k++) {
            out[k] = in[k] ^ s[k];
        }
        in += n;
        out += n;
        len -= n;
    }
}

static bool ccm_params_ok(size_t aad_len, size_t len, size_t tag_len) {
    return tag_len >= 4 && tag_len <= 16 && (tag_len % 2) == 0 && len <= ESB_CCM_MAX_LEN &&
           aad_len < 0xFF00;
}

int esb_ccm_seal(const struct esb_aes_key *key, const uint8_t nonce[ESB_CCM_NONCE_LEN],
                 const uint8_t *aad, size_t aad_len, const uint8_t *in, size_t len, uint8_t *out,
                 uint8_t *tag, size_t tag_len) {
    uint8_t mac[ESB_AES_BLOCK_LEN];
    uint8_t s0[ESB_AES_BLOCK_LEN];

    if (!ccm_params_ok(aad_len, len, tag_len)) {
        return -1;
    }

    /* The MAC is over the plaintext: compute it before encrypting in place */
    ccm_mac(key, nonce, aad, aad_len, in, len, tag_len, mac);
    ccm_ctr(key, nonce, in, len, out);

    ccm_stream_block(key, nonce, 0, s0);
    xor_block(mac, s0, tag_len);
    memcpy(tag, mac, tag_len);

    return 0;
}

int esb_ccm_open(const struct esb_aes_key *key, const uint8_t nonce[ESB_CCM_NONCE_LEN],
                 const uint8_t *aad, size_t aad_len, const uint8_t *in, size_t len,
                 const uint8_t *tag, size_t tag_len, uint8_t *out) {
    uint8_t mac[ESB_AES_BLOCK_LEN];
    uint8_t s0[ESB_AES_BLOCK_LEN];

    if (!ccm_params_ok(aad_len, len, tag_len)) {
        return -1;
    }

    ccm_ctr(key, nonce, in, len, out);
    ccm_mac(key, nonce, aad, aad_len, out, len, tag_len, mac);

    ccm_stream_block(key, nonce, 0, s0);
    xor_block(mac, s0, tag_len);

    if (esb_ct_memcmp(mac, tag, tag_len) != 0) {
        memset(out, 0, len);
        return -1;
    }

    return 0;
}
