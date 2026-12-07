/*
 * Copyright (c) 2026 The ZMK Contributors
 *
 * SPDX-License-Identifier: MIT
 */

#pragma once

#include "aes.h"

/*
 * AES-CCM (RFC 3610 / NIST SP 800-38C) with a 13 byte nonce (L = 2).
 *
 * tag_len: 4, 6, 8, 10, 12, 14 or 16. aad may be NULL if aad_len is 0.
 * Encryption and decryption work in place (out == in is allowed).
 * A (key, nonce) pair must never be used for two different messages.
 */
#define ESB_CCM_NONCE_LEN 13
#define ESB_CCM_MAX_LEN 0xFFFF

int esb_ccm_seal(const struct esb_aes_key *key, const uint8_t nonce[ESB_CCM_NONCE_LEN],
                 const uint8_t *aad, size_t aad_len, const uint8_t *in, size_t len, uint8_t *out,
                 uint8_t *tag, size_t tag_len);

/* Returns 0 and the plaintext if the tag is right; otherwise a negative
 * value, and out is zeroed. */
int esb_ccm_open(const struct esb_aes_key *key, const uint8_t nonce[ESB_CCM_NONCE_LEN],
                 const uint8_t *aad, size_t aad_len, const uint8_t *in, size_t len,
                 const uint8_t *tag, size_t tag_len, uint8_t *out);

/* Constant time comparison, 0 if equal */
int esb_ct_memcmp(const uint8_t *a, const uint8_t *b, size_t len);
