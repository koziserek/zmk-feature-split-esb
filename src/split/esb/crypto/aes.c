/*
 * Copyright (c) 2026 The ZMK Contributors
 *
 * SPDX-License-Identifier: MIT
 */

/*
 * AES-128 block encryption.
 *
 * Two backends:
 *  - the ECB peripheral of the nRF52 (CONFIG_ZMK_SPLIT_ESB_ENCRYPTION_HW_AES):
 *    about 10 us per block, constant time. It is not used by ESB or MPSL;
 *    it *is* used by the Bluetooth controllers, hence not with BT.
 *  - a table based software implementation (one 1 KiB table, about
 *    20 us per block on the 64 MHz Cortex-M4).
 *
 * The hardware backend is only used if it reproduces the FIPS-197 test
 * vector at boot, and is abandoned for good the first time the peripheral
 * reports an error or does not finish in time: the software implementation
 * is always there as a fallback, so the link keeps working either way.
 */

#include "aes.h"

#if defined(CONFIG_ZMK_SPLIT_ESB_ENCRYPTION_HW_AES)
#include <nrfx.h>
#endif

static uint8_t sbox[256];
/* te0[x] = (2*S[x], S[x], S[x], 3*S[x]), the MixColumns image of row 0 */
static uint32_t te0[256];
static bool hw_ok;

static inline uint32_t ror32(uint32_t x, unsigned int n) { return (x >> n) | (x << (32 - n)); }

static inline uint8_t rol8(uint8_t x, unsigned int n) {
    return (uint8_t)((x << n) | (x >> (8 - n)));
}

static inline uint32_t get_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

static inline void put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

/* The tables are computed instead of being spelled out: the known answer
 * test in esb_aes_init() proves them right. */
static void build_tables(void) {
    uint8_t p = 1, q = 1;

    /* p runs through all non-zero elements of GF(2^8) (generator 3),
     * q is its multiplicative inverse */
    do {
        p = (uint8_t)(p ^ (p << 1) ^ ((p & 0x80) ? 0x1B : 0));

        q ^= (uint8_t)(q << 1);
        q ^= (uint8_t)(q << 2);
        q ^= (uint8_t)(q << 4);
        if (q & 0x80) {
            q ^= 0x09;
        }

        sbox[p] = (uint8_t)(q ^ rol8(q, 1) ^ rol8(q, 2) ^ rol8(q, 3) ^ rol8(q, 4) ^ 0x63);
    } while (p != 1);
    sbox[0] = 0x63;

    for (int i = 0; i < 256; i++) {
        uint8_t s = sbox[i];
        uint8_t s2 = (uint8_t)((s << 1) ^ ((s & 0x80) ? 0x1B : 0));
        uint8_t s3 = s2 ^ s;

        te0[i] = ((uint32_t)s2 << 24) | ((uint32_t)s << 16) | ((uint32_t)s << 8) | s3;
    }
}

static inline uint32_t sub_word(uint32_t w) {
    return ((uint32_t)sbox[w >> 24] << 24) | ((uint32_t)sbox[(w >> 16) & 0xFF] << 16) |
           ((uint32_t)sbox[(w >> 8) & 0xFF] << 8) | sbox[w & 0xFF];
}

void esb_aes_set_key(struct esb_aes_key *key, const uint8_t raw[ESB_AES_KEY_LEN]) {
    uint32_t *rk = key->rk;
    uint8_t rcon = 1;

    memcpy(key->raw, raw, ESB_AES_KEY_LEN);

    for (int i = 0; i < 4; i++) {
        rk[i] = get_be32(&raw[4 * i]);
    }

    for (int i = 4; i < 44; i++) {
        uint32_t t = rk[i - 1];

        if ((i % 4) == 0) {
            t = sub_word((t << 8) | (t >> 24)) ^ ((uint32_t)rcon << 24);
            rcon = (uint8_t)((rcon << 1) ^ ((rcon & 0x80) ? 0x1B : 0));
        }
        rk[i] = rk[i - 4] ^ t;
    }
}

#define TE_ROUND(a, b, c, d, k)                                                                    \
    (te0[(a) >> 24] ^ ror32(te0[((b) >> 16) & 0xFF], 8) ^ ror32(te0[((c) >> 8) & 0xFF], 16) ^      \
     ror32(te0[(d)&0xFF], 24) ^ (k))

#define LAST_ROUND(a, b, c, d, k)                                                                  \
    ((((uint32_t)sbox[(a) >> 24] << 24) | ((uint32_t)sbox[((b) >> 16) & 0xFF] << 16) |             \
      ((uint32_t)sbox[((c) >> 8) & 0xFF] << 8) | sbox[(d)&0xFF]) ^                                 \
     (k))

void esb_aes_encrypt_sw(const struct esb_aes_key *key, const uint8_t in[ESB_AES_BLOCK_LEN],
                        uint8_t out[ESB_AES_BLOCK_LEN]) {
    const uint32_t *rk = key->rk;
    uint32_t s0 = get_be32(&in[0]) ^ rk[0];
    uint32_t s1 = get_be32(&in[4]) ^ rk[1];
    uint32_t s2 = get_be32(&in[8]) ^ rk[2];
    uint32_t s3 = get_be32(&in[12]) ^ rk[3];
    uint32_t t0, t1, t2, t3;

    for (int r = 1; r < 10; r++) {
        rk += 4;
        t0 = TE_ROUND(s0, s1, s2, s3, rk[0]);
        t1 = TE_ROUND(s1, s2, s3, s0, rk[1]);
        t2 = TE_ROUND(s2, s3, s0, s1, rk[2]);
        t3 = TE_ROUND(s3, s0, s1, s2, rk[3]);
        s0 = t0;
        s1 = t1;
        s2 = t2;
        s3 = t3;
    }

    rk += 4;
    put_be32(&out[0], LAST_ROUND(s0, s1, s2, s3, rk[0]));
    put_be32(&out[4], LAST_ROUND(s1, s2, s3, s0, rk[1]));
    put_be32(&out[8], LAST_ROUND(s2, s3, s0, s1, rk[2]));
    put_be32(&out[12], LAST_ROUND(s3, s0, s1, s2, rk[3]));
}

#if defined(CONFIG_ZMK_SPLIT_ESB_ENCRYPTION_HW_AES)

/* Layout fixed by the ECB peripheral: key, cleartext, ciphertext */
static struct {
    uint8_t key[ESB_AES_KEY_LEN];
    uint8_t in[ESB_AES_BLOCK_LEN];
    uint8_t out[ESB_AES_BLOCK_LEN];
} ecb_data;

/* A block takes about 7 us. Each loop iteration is several CPU cycles, so
 * this is more than a millisecond: only ever reached if the peripheral is
 * broken or held by someone else. */
#define ECB_WAIT_LOOPS 20000

static bool encrypt_hw(const struct esb_aes_key *key, const uint8_t in[ESB_AES_BLOCK_LEN],
                       uint8_t out[ESB_AES_BLOCK_LEN]) {
    uint32_t loops = ECB_WAIT_LOOPS;
    bool ok;

    /* One peripheral and one data block, used from threads and interrupts */
    unsigned int lock = ESB_CRYPTO_LOCK();

    memcpy(ecb_data.key, key->raw, sizeof(ecb_data.key));
    memcpy(ecb_data.in, in, sizeof(ecb_data.in));

    NRF_ECB->ECBDATAPTR = (uint32_t)&ecb_data;
    NRF_ECB->EVENTS_ENDECB = 0;
    NRF_ECB->EVENTS_ERRORECB = 0;
    NRF_ECB->TASKS_STARTECB = 1;

    while (!NRF_ECB->EVENTS_ENDECB && !NRF_ECB->EVENTS_ERRORECB && --loops) {
    }

    ok = NRF_ECB->EVENTS_ENDECB && !NRF_ECB->EVENTS_ERRORECB;
    if (!ok) {
        NRF_ECB->TASKS_STOPECB = 1;
    } else {
        memcpy(out, ecb_data.out, ESB_AES_BLOCK_LEN);
    }

    ESB_CRYPTO_UNLOCK(lock);

    return ok;
}

#endif /* CONFIG_ZMK_SPLIT_ESB_ENCRYPTION_HW_AES */

bool esb_aes_is_hw(void) { return hw_ok; }

void esb_aes_encrypt(const struct esb_aes_key *key, const uint8_t in[ESB_AES_BLOCK_LEN],
                     uint8_t out[ESB_AES_BLOCK_LEN]) {
#if defined(CONFIG_ZMK_SPLIT_ESB_ENCRYPTION_HW_AES)
    if (hw_ok) {
        if (encrypt_hw(key, in, out)) {
            return;
        }
        hw_ok = false;
    }
#endif
    esb_aes_encrypt_sw(key, in, out);
}

int esb_aes_init(void) {
    /* FIPS-197 appendix C.1 */
    static const uint8_t kat_key[16] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
                                        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f};
    static const uint8_t kat_in[16] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
                                       0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff};
    static const uint8_t kat_out[16] = {0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30,
                                        0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4, 0xc5, 0x5a};
    struct esb_aes_key key;
    uint8_t out[ESB_AES_BLOCK_LEN];

    hw_ok = false;
    build_tables();

    esb_aes_set_key(&key, kat_key);
    esb_aes_encrypt_sw(&key, kat_in, out);
    if (memcmp(out, kat_out, sizeof(out)) != 0) {
        return -1;
    }

#if defined(CONFIG_ZMK_SPLIT_ESB_ENCRYPTION_HW_AES)
    memset(out, 0, sizeof(out));
    hw_ok = encrypt_hw(&key, kat_in, out) && memcmp(out, kat_out, sizeof(out)) == 0;
#endif

    return 0;
}
