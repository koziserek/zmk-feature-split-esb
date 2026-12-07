/*
 * Copyright (c) 2026 The ZMK Contributors
 *
 * SPDX-License-Identifier: MIT
 */

#pragma once

#include "port.h"

#define ESB_AES_BLOCK_LEN 16
#define ESB_AES_KEY_LEN 16

/* AES-128, encryption direction only (all that CCM and the handshake need). */
struct esb_aes_key {
    uint8_t raw[ESB_AES_KEY_LEN]; /* for the nRF ECB peripheral */
    uint32_t rk[44];              /* expanded, for the software implementation */
};

/*
 * Build the lookup tables, pick the backend and run known answer tests.
 * Must be called once before anything else. Returns 0 if AES works,
 * a negative value if no backend passed its self test (do not use it then).
 */
int esb_aes_init(void);

/* true if blocks are encrypted by the nRF ECB peripheral */
bool esb_aes_is_hw(void);

void esb_aes_set_key(struct esb_aes_key *key, const uint8_t raw[ESB_AES_KEY_LEN]);

void esb_aes_encrypt(const struct esb_aes_key *key, const uint8_t in[ESB_AES_BLOCK_LEN],
                     uint8_t out[ESB_AES_BLOCK_LEN]);

/* Software implementation, exposed for the tests */
void esb_aes_encrypt_sw(const struct esb_aes_key *key, const uint8_t in[ESB_AES_BLOCK_LEN],
                        uint8_t out[ESB_AES_BLOCK_LEN]);
