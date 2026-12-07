/*
 * Copyright (c) 2026 The ZMK Contributors
 *
 * SPDX-License-Identifier: MIT
 */

/*
 * Host tests of the link security layer (src/split/esb/crypto): AES and CCM
 * against published test vectors, and the handshake / session / replay logic
 * against an attacker who records and replays, alters and forges frames.
 *
 *   make -C tests/crypto
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "link.h"

static int checks, failures;

#define CHECK(cond)                                                                                \
    do {                                                                                           \
        checks++;                                                                                  \
        if (!(cond)) {                                                                             \
            failures++;                                                                            \
            printf("  FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);                               \
        }                                                                                          \
    } while (0)

#define CHECK_EQ(a, b)                                                                             \
    do {                                                                                           \
        long _a = (long)(a), _b = (long)(b);                                                       \
        checks++;                                                                                  \
        if (_a != _b) {                                                                            \
            failures++;                                                                            \
            printf("  FAIL %s:%d: %s == %ld, expected %s == %ld\n", __FILE__, __LINE__, #a, _a,   \
                   #b, _b);                                                                        \
        }                                                                                          \
    } while (0)

static void unhex(const char *hex, uint8_t *out, size_t len) {
    for (size_t i = 0; i < len; i++) {
        unsigned int v;
        sscanf(&hex[2 * i], "%2x", &v);
        out[i] = (uint8_t)v;
    }
}

/* ------------------------------------------------------------------ AES */

static void test_aes(void) {
    static const struct {
        const char *key, *in, *out;
    } vec[] = {
        /* FIPS-197 appendix B and C.1 */
        {"2b7e151628aed2a6abf7158809cf4f3c", "3243f6a8885a308d313198a2e0370734",
         "3925841d02dc09fbdc118597196a0b32"},
        {"000102030405060708090a0b0c0d0e0f", "00112233445566778899aabbccddeeff",
         "69c4e0d86a7b0430d8cdb78070b4c55a"},
        /* NIST SP 800-38A F.1.1 (ECB-AES128.Encrypt) */
        {"2b7e151628aed2a6abf7158809cf4f3c", "6bc1bee22e409f96e93d7e117393172a",
         "3ad77bb40d7a3660a89ecaf32466ef97"},
        {"2b7e151628aed2a6abf7158809cf4f3c", "ae2d8a571e03ac9c9eb76fac45af8e51",
         "f5d3d58503b9699de785895a96fdbaaf"},
        {"2b7e151628aed2a6abf7158809cf4f3c", "30c81c46a35ce411e5fbc1191a0a52ef",
         "43b1cd7f598ece23881b00e3ed030688"},
        {"2b7e151628aed2a6abf7158809cf4f3c", "f69f2445df4f9b17ad2b417be66c3710",
         "7b0c785e27e8ad3f8223207104725dd4"},
    };

    printf("AES-128 known answers\n");
    CHECK_EQ(esb_aes_init(), 0);
    CHECK(!esb_aes_is_hw());

    for (size_t i = 0; i < sizeof(vec) / sizeof(vec[0]); i++) {
        uint8_t key[16], in[16], want[16], out[16];
        struct esb_aes_key k;

        unhex(vec[i].key, key, 16);
        unhex(vec[i].in, in, 16);
        unhex(vec[i].out, want, 16);
        esb_aes_set_key(&k, key);
        esb_aes_encrypt(&k, in, out);
        CHECK(memcmp(out, want, 16) == 0);
        /* in place */
        esb_aes_encrypt(&k, in, in);
        CHECK(memcmp(in, want, 16) == 0);
    }
}

/* ------------------------------------------------------------------ CCM */

static void test_ccm(void) {
    /* RFC 3610, section 8, packet vectors 1-4, 7, 10: key C0..CF, the packet
     * is 00 01 02 ..., the first hdr bytes are authenticated only. */
    static const struct {
        const char *nonce;
        int total, hdr, tag;
        const char *out;
    } vec[] = {
        {"00000003020100a0a1a2a3a4a5", 31, 8, 8,
         "0001020304050607588c979a61c663d2f066d0c2c0f989806d5f6b61dac38417e8d12cfdf926e0"},
        {"00000004030201a0a1a2a3a4a5", 32, 8, 8,
         "000102030405060772c91a36e135f8cf291ca894085c87e3cc15c439c9e43a3ba091d56e10400916"},
        {"00000005040302a0a1a2a3a4a5", 33, 8, 8,
         "000102030405060751b1e5f44a197d1da46b0f8e2d282ae871e838bb64da8596574adaa76fbd9fb0c5"},
        {"00000006050403a0a1a2a3a4a5", 31, 12, 8,
         "000102030405060708090a0ba28c6865939a9a79faaa5c4c2a9d4a91cdac8c96c861b9c9e61ef1"},
        {"00000009080706a0a1a2a3a4a5", 31, 8, 10,
         "00010203040506070135d1b2c95f41d5d1d4fec185d166b8094e999dfed96c048c56602c97acbb7490"},
        {"0000000c0b0a09a0a1a2a3a4a5", 31, 12, 10,
         "000102030405060708090a0b07342594157785152b074098330abb141b947b566aa9406b4d999988dd"},
    };
    struct esb_aes_key k;
    uint8_t key[16];

    printf("AES-CCM, RFC 3610 packet vectors\n");

    for (int i = 0; i < 16; i++) {
        key[i] = (uint8_t)(0xC0 + i);
    }
    esb_aes_set_key(&k, key);

    for (size_t i = 0; i < sizeof(vec) / sizeof(vec[0]); i++) {
        uint8_t nonce[13], pkt[64], want[64], out[64], back[64];
        int len = vec[i].total - vec[i].hdr;
        int tag = vec[i].tag;

        unhex(vec[i].nonce, nonce, 13);
        unhex(vec[i].out, want, (size_t)(vec[i].total + tag));
        for (int b = 0; b < vec[i].total; b++) {
            pkt[b] = (uint8_t)b;
        }

        memcpy(out, pkt, (size_t)vec[i].hdr);
        CHECK_EQ(esb_ccm_seal(&k, nonce, pkt, (size_t)vec[i].hdr, &pkt[vec[i].hdr], (size_t)len,
                              &out[vec[i].hdr], &out[vec[i].total], (size_t)tag),
                 0);
        CHECK(memcmp(out, want, (size_t)(vec[i].total + tag)) == 0);

        CHECK_EQ(esb_ccm_open(&k, nonce, pkt, (size_t)vec[i].hdr, &out[vec[i].hdr], (size_t)len,
                              &out[vec[i].total], (size_t)tag, back),
                 0);
        CHECK(memcmp(back, &pkt[vec[i].hdr], (size_t)len) == 0);

        /* Any single bit flipped in header, ciphertext or tag is detected */
        for (int bit = 0; bit < (vec[i].total + tag) * 8; bit++) {
            uint8_t bad[64];

            memcpy(bad, out, sizeof(bad));
            bad[bit / 8] ^= (uint8_t)(1 << (bit % 8));
            if (esb_ccm_open(&k, nonce, bad, (size_t)vec[i].hdr, &bad[vec[i].hdr], (size_t)len,
                             &bad[vec[i].total], (size_t)tag, back) == 0) {
                CHECK(!"bit flip accepted");
            }
        }
        checks++;
    }

    /* Without aad, all tag lengths, lengths around the block size, in place */
    for (int tag = 4; tag <= 16; tag += 2) {
        for (int len = 0; len <= 40; len++) {
            uint8_t nonce[13] = {1, 2, 3}, msg[40], buf[40], t[16];

            for (int b = 0; b < len; b++) {
                msg[b] = (uint8_t)(b * 7 + tag);
            }
            memcpy(buf, msg, sizeof(buf));
            CHECK_EQ(esb_ccm_seal(&k, nonce, NULL, 0, buf, (size_t)len, buf, t, (size_t)tag), 0);
            CHECK(len == 0 || memcmp(buf, msg, (size_t)len) != 0);
            CHECK_EQ(esb_ccm_open(&k, nonce, NULL, 0, buf, (size_t)len, t, (size_t)tag, buf), 0);
            CHECK(memcmp(buf, msg, (size_t)len) == 0);
        }
    }

    {
        uint8_t nonce[13] = {0}, buf[8] = {0}, t[16];

        CHECK(esb_ccm_seal(&k, nonce, NULL, 0, buf, 8, buf, t, 3) != 0);
        CHECK(esb_ccm_seal(&k, nonce, NULL, 0, buf, 8, buf, t, 5) != 0);
        CHECK(esb_ccm_seal(&k, nonce, NULL, 0, buf, 8, buf, t, 18) != 0);
    }
}

/* ------------------------------------------------- handshake and sessions */

#define TAG 8
#define FRAME_MAX 64

static const uint8_t KEY_A[16] = {0x8e, 0x73, 0xb0, 0xf7, 0xda, 0x0e, 0x64, 0x52,
                                  0xc8, 0x10, 0xf3, 0x2b, 0x80, 0x90, 0x79, 0xe5};
static const uint8_t KEY_B[16] = {0x60, 0x3d, 0xeb, 0x10, 0x15, 0xca, 0x71, 0xbe,
                                  0x2b, 0x73, 0xae, 0xf0, 0x85, 0x7d, 0x77, 0x81};

/* A device as it comes out of a (re)boot: keys from flash, a new random
 * seed, no other state. */
struct periph_dev {
    struct esb_link_keys keys;
    struct esb_link_rng rng;
    struct esb_link_periph p;
};

struct central_dev {
    struct esb_link_keys keys;
    struct esb_link_rng rng;
    struct esb_link_central c;
    struct esb_link_peer peer[2];
};

static unsigned int boot_count;

static void boot_seed(uint8_t seed[16]) {
    /* stands in for the hardware random number generator */
    for (int i = 0; i < 16; i++) {
        seed[i] = (uint8_t)rand();
    }
    boot_count++;
}

static void periph_boot(struct periph_dev *d, const uint8_t *key, uint8_t tag) {
    uint8_t seed[16];

    boot_seed(seed);
    CHECK_EQ(esb_link_keys_init(&d->keys, key, tag), 0);
    esb_link_rng_init(&d->rng, &d->keys, seed);
    esb_link_periph_init(&d->p, &d->keys, &d->rng);
}

static void central_boot(struct central_dev *d, const uint8_t *key, uint8_t tag) {
    uint8_t seed[16];

    boot_seed(seed);
    CHECK_EQ(esb_link_keys_init(&d->keys, key, tag), 0);
    esb_link_rng_init(&d->rng, &d->keys, seed);
    esb_link_central_init(&d->c, &d->keys, &d->rng);
    esb_link_peer_init(&d->peer[0]);
    esb_link_peer_init(&d->peer[1]);
}

/* Everything that was ever on air, for the attacker */
struct recorded {
    uint8_t frame[FRAME_MAX];
    size_t len;
    bool to_central;
};
static struct recorded tape[4096];
static size_t tape_len;

static void record(const uint8_t *frame, size_t len, bool to_central) {
    if (tape_len < sizeof(tape) / sizeof(tape[0])) {
        memcpy(tape[tape_len].frame, frame, len);
        tape[tape_len].len = len;
        tape[tape_len].to_central = to_central;
        tape_len++;
    }
}

static uint32_t now_ms;

/* Deliver a frame to the central; a reply (if any) is left in reply */
static int to_central(struct central_dev *c, int pipe, const uint8_t *frame, size_t len,
                      uint8_t *out, size_t *out_len, uint8_t *reply, size_t *reply_len) {
    return esb_link_central_rx(&c->c, &c->peer[pipe], now_ms, frame, len, out, FRAME_MAX, out_len,
                               reply, reply_len);
}

/* Run a complete handshake over a perfect link */
static void handshake(struct periph_dev *p, struct central_dev *c, int pipe) {
    uint8_t hello[FRAME_MAX], reply[FRAME_MAX], out[FRAME_MAX];
    size_t hello_len, reply_len, out_len;

    /* not within ESB_LINK_PENDING_HOLD_MS of some other (replayed) HELLO */
    now_ms += 50;

    hello_len = esb_link_periph_hello(&p->p, hello, true);
    CHECK_EQ(hello_len, ESB_LINK_HELLO_LEN);
    record(hello, hello_len, true);

    CHECK_EQ(to_central(c, pipe, hello, hello_len, out, &out_len, reply, &reply_len),
             ESB_LINK_CONTROL);
    CHECK_EQ(reply_len, ESB_LINK_CHALLENGE_LEN);
    record(reply, reply_len, false);

    CHECK_EQ(esb_link_periph_rx(&p->p, reply, reply_len, out, FRAME_MAX, &out_len),
             ESB_LINK_ESTABLISHED);
    CHECK_EQ(p->p.state, ESB_LINK_PERIPH_ESTABLISHED);
}

/* Peripheral sends msg; returns what the central makes of it */
static int send_p2c(struct periph_dev *p, struct central_dev *c, int pipe, const char *msg,
                    uint8_t *frame_out, size_t *frame_len_out) {
    uint8_t frame[FRAME_MAX], out[FRAME_MAX], reply[FRAME_MAX];
    size_t frame_len = 0, out_len, reply_len;
    int ret;

    ret = esb_link_periph_seal(&p->p, (const uint8_t *)msg, strlen(msg), frame, sizeof(frame),
                               &frame_len, NULL);
    if (ret != 0) {
        return ret;
    }
    record(frame, frame_len, true);
    if (frame_out) {
        memcpy(frame_out, frame, frame_len);
        *frame_len_out = frame_len;
    }

    ret = to_central(c, pipe, frame, frame_len, out, &out_len, reply, &reply_len);
    if (ret == ESB_LINK_DATA) {
        CHECK_EQ(out_len, strlen(msg));
        CHECK(memcmp(out, msg, out_len) == 0);
    }
    return ret;
}

static int send_c2p(struct central_dev *c, struct periph_dev *p, int pipe, const char *msg,
                    uint8_t *frame_out, size_t *frame_len_out) {
    uint8_t frame[FRAME_MAX], out[FRAME_MAX];
    size_t frame_len = 0, out_len;
    int ret;

    ret = esb_link_central_seal(&c->c, &c->peer[pipe], (const uint8_t *)msg, strlen(msg), frame,
                                sizeof(frame), &frame_len);
    if (ret != 0) {
        return ret;
    }
    record(frame, frame_len, false);
    if (frame_out) {
        memcpy(frame_out, frame, frame_len);
        *frame_len_out = frame_len;
    }

    ret = esb_link_periph_rx(&p->p, frame, frame_len, out, FRAME_MAX, &out_len);
    if (ret == ESB_LINK_DATA) {
        CHECK_EQ(out_len, strlen(msg));
        CHECK(memcmp(out, msg, out_len) == 0);
    }
    return ret;
}

/* The attacker plays the whole tape to both sides. Returns how many frames
 * were accepted as data, by either side. Frames the attacker gets back from
 * the central (CHALLENGE, NAK) are played to the peripheral, too: if the
 * central has lost the session the peripheral is still in (reboot of the
 * central), such a NAK rightly makes the peripheral drop it. */
static int replay_tape(struct periph_dev *p, struct central_dev *c, int pipe, size_t upto) {
    int accepted = 0;

    for (int round = 0; round < 2; round++) {
        for (size_t i = 0; i < upto; i++) {
            uint8_t out[FRAME_MAX], reply[FRAME_MAX];
            size_t out_len, reply_len = 0;

            now_ms += 7;
            if (c && to_central(c, pipe, tape[i].frame, tape[i].len, out, &out_len, reply,
                                &reply_len) == ESB_LINK_DATA) {
                accepted++;
            }
            if (p) {
                enum esb_link_periph_state before = p->p.state;

                if (esb_link_periph_rx(&p->p, tape[i].frame, tape[i].len, out, FRAME_MAX,
                                       &out_len) == ESB_LINK_DATA) {
                    accepted++;
                }
                if (reply_len &&
                    esb_link_periph_rx(&p->p, reply, reply_len, out, FRAME_MAX, &out_len) ==
                        ESB_LINK_DATA) {
                    accepted++;
                }
                /* Replayed frames never make a peripheral believe it has a
                 * session it did not have before */
                CHECK(p->p.state == before || p->p.state != ESB_LINK_PERIPH_ESTABLISHED);
            }
        }
    }
    return accepted;
}

static void test_basic(void) {
    struct periph_dev p;
    struct central_dev c;
    uint8_t frame[FRAME_MAX], out[FRAME_MAX], reply[FRAME_MAX];
    size_t frame_len, out_len, reply_len;

    printf("handshake, data in both directions, counters\n");
    tape_len = 0;
    periph_boot(&p, KEY_A, TAG);
    central_boot(&c, KEY_A, TAG);

    /* No session: nothing can be sent, nothing is accepted */
    CHECK_EQ(esb_link_periph_seal(&p.p, (const uint8_t *)"x", 1, frame, sizeof(frame), &frame_len,
                                  NULL),
             ESB_LINK_ERR_NO_SESSION);
    CHECK_EQ(esb_link_central_seal(&c.c, &c.peer[0], (const uint8_t *)"x", 1, frame,
                                   sizeof(frame), &frame_len),
             ESB_LINK_ERR_NO_SESSION);

    handshake(&p, &c, 0);

    /* The central has not seen data yet: the session is only pending there */
    CHECK(!c.peer[0].cur.valid);
    CHECK(c.peer[0].pend.valid);
    CHECK_EQ(esb_link_central_seal(&c.c, &c.peer[0], (const uint8_t *)"x", 1, frame,
                                   sizeof(frame), &frame_len),
             ESB_LINK_ERR_NO_SESSION);

    CHECK_EQ(send_p2c(&p, &c, 0, "key state 1", frame, &frame_len), ESB_LINK_DATA);
    CHECK(c.peer[0].cur.valid);
    CHECK(!c.peer[0].pend.valid);
    CHECK(c.peer[0].cur.gen != 0);
    CHECK_EQ(frame_len, strlen("key state 1") + ESB_LINK_DATA_OVERHEAD(TAG));
    CHECK_EQ(frame[0], ESB_LINK_FRAME_DATA);
    /* The payload is not readable on air */
    CHECK(memmem(frame, frame_len, "key", 3) == NULL);

    /* Replay of that very frame: authentic, but not accepted twice */
    CHECK_EQ(to_central(&c, 0, frame, frame_len, out, &out_len, reply, &reply_len),
             ESB_LINK_ERR_REPLAY);
    CHECK_EQ(out_len, 0);
    CHECK_EQ(reply_len, 0); /* and no NAK: the session is fine */

    for (int i = 0; i < 300; i++) {
        CHECK_EQ(send_p2c(&p, &c, 0, "another one", NULL, NULL), ESB_LINK_DATA);
    }
    CHECK_EQ(c.peer[0].cur.rx_ctr, 301);

    /* An old one again, and the same on the other pipe */
    CHECK_EQ(to_central(&c, 0, frame, frame_len, out, &out_len, reply, &reply_len),
             ESB_LINK_ERR_REPLAY);
    CHECK_EQ(to_central(&c, 1, frame, frame_len, out, &out_len, reply, &reply_len),
             ESB_LINK_ERR_AUTH);
    CHECK_EQ(reply_len, ESB_LINK_NAK_LEN);

    /* Central to peripheral */
    CHECK_EQ(send_c2p(&c, &p, 0, "hid indicators", frame, &frame_len), ESB_LINK_DATA);
    CHECK_EQ(esb_link_periph_rx(&p.p, frame, frame_len, out, FRAME_MAX, &out_len),
             ESB_LINK_ERR_REPLAY);
    CHECK_EQ(send_c2p(&c, &p, 0, "invoke behavior", NULL, NULL), ESB_LINK_DATA);
    CHECK_EQ(esb_link_periph_rx(&p.p, frame, frame_len, out, FRAME_MAX, &out_len),
             ESB_LINK_ERR_REPLAY);

    /* Reflection: a frame of one direction is not valid in the other one */
    CHECK_EQ(to_central(&c, 0, frame, frame_len, out, &out_len, reply, &reply_len),
             ESB_LINK_ERR_AUTH);
    CHECK_EQ(send_p2c(&p, &c, 0, "p2c", frame, &frame_len), ESB_LINK_DATA);
    CHECK_EQ(esb_link_periph_rx(&p.p, frame, frame_len, out, FRAME_MAX, &out_len),
             ESB_LINK_ERR_AUTH);

    /* Still fine after all that */
    CHECK_EQ(send_p2c(&p, &c, 0, "still works", NULL, NULL), ESB_LINK_DATA);
    CHECK_EQ(send_c2p(&c, &p, 0, "still works", NULL, NULL), ESB_LINK_DATA);
}

static void test_retry_memo(void) {
    struct periph_dev p;
    struct central_dev c;
    struct esb_link_seal_memo memo = {0};
    uint8_t f1[FRAME_MAX], f2[FRAME_MAX], out[FRAME_MAX], reply[FRAME_MAX];
    size_t l1, l2, out_len, reply_len;

    printf("application level retries of one message\n");
    periph_boot(&p, KEY_A, TAG);
    central_boot(&c, KEY_A, TAG);
    handshake(&p, &c, 0);

    /* Sent, the central got it, the ACK was lost: the retry is the same
     * frame and is dropped by the central. */
    CHECK_EQ(esb_link_periph_seal(&p.p, (const uint8_t *)"press", 5, f1, sizeof(f1), &l1, &memo),
             0);
    CHECK_EQ(to_central(&c, 0, f1, l1, out, &out_len, reply, &reply_len), ESB_LINK_DATA);
    CHECK_EQ(esb_link_periph_seal(&p.p, (const uint8_t *)"press", 5, f2, sizeof(f2), &l2, &memo),
             0);
    CHECK(l1 == l2 && memcmp(f1, f2, l1) == 0);
    CHECK_EQ(to_central(&c, 0, f2, l2, out, &out_len, reply, &reply_len), ESB_LINK_ERR_REPLAY);
    CHECK_EQ(reply_len, 0);

    /* Next message (memo cleared): lost on air twice, third try arrives */
    memset(&memo, 0, sizeof(memo));
    CHECK_EQ(esb_link_periph_seal(&p.p, (const uint8_t *)"release", 7, f1, sizeof(f1), &l1, &memo),
             0);
    CHECK_EQ(esb_link_periph_seal(&p.p, (const uint8_t *)"release", 7, f2, sizeof(f2), &l2, &memo),
             0);
    CHECK_EQ(esb_link_periph_seal(&p.p, (const uint8_t *)"release", 7, f2, sizeof(f2), &l2, &memo),
             0);
    CHECK(l1 == l2 && memcmp(f1, f2, l1) == 0);
    CHECK_EQ(p.p.s.tx_ctr, 2);
    CHECK_EQ(to_central(&c, 0, f2, l2, out, &out_len, reply, &reply_len), ESB_LINK_DATA);
    CHECK(out_len == 7 && memcmp(out, "release", 7) == 0);

    /* The session changes between two tries of a message: the retry gets a
     * counter of the new session and is accepted there. */
    memset(&memo, 0, sizeof(memo));
    CHECK_EQ(esb_link_periph_seal(&p.p, (const uint8_t *)"press2", 6, f1, sizeof(f1), &l1, &memo),
             0);
    handshake(&p, &c, 0);
    CHECK_EQ(esb_link_periph_seal(&p.p, (const uint8_t *)"press2", 6, f2, sizeof(f2), &l2, &memo),
             0);
    CHECK(memcmp(f1, f2, l1) != 0);
    CHECK_EQ(p.p.s.tx_ctr, 1);
    CHECK_EQ(to_central(&c, 0, f2, l2, out, &out_len, reply, &reply_len), ESB_LINK_DATA);
    /* ... and the one of the old session is dead */
    CHECK_EQ(to_central(&c, 0, f1, l1, out, &out_len, reply, &reply_len), ESB_LINK_ERR_AUTH);
}

static void test_tamper(void) {
    struct periph_dev p;
    struct central_dev c;
    uint8_t hello[FRAME_MAX], chal[FRAME_MAX], frame[FRAME_MAX], out[FRAME_MAX], reply[FRAME_MAX];
    size_t hello_len, chal_len, frame_len, out_len, reply_len;
    int ret;

    printf("bit flips, truncation, garbage\n");
    periph_boot(&p, KEY_A, TAG);
    central_boot(&c, KEY_A, TAG);

    /* HELLO */
    hello_len = esb_link_periph_hello(&p.p, hello, true);
    for (size_t bit = 0; bit < hello_len * 8; bit++) {
        uint8_t bad[FRAME_MAX];

        memcpy(bad, hello, hello_len);
        bad[bit / 8] ^= (uint8_t)(1 << (bit % 8));
        ret = to_central(&c, 0, bad, hello_len, out, &out_len, reply, &reply_len);
        CHECK(ret == ESB_LINK_ERR_AUTH || ret == ESB_LINK_ERR_FORMAT);
        CHECK_EQ(reply_len, 0);
    }
    CHECK(!c.peer[0].pend.valid);
    CHECK_EQ(to_central(&c, 0, hello, hello_len - 1, out, &out_len, reply, &reply_len),
             ESB_LINK_ERR_FORMAT);
    CHECK_EQ(to_central(&c, 0, hello, hello_len, out, &out_len, chal, &chal_len),
             ESB_LINK_CONTROL);
    CHECK_EQ(chal_len, ESB_LINK_CHALLENGE_LEN);

    /* CHALLENGE */
    for (size_t bit = 0; bit < chal_len * 8; bit++) {
        uint8_t bad[FRAME_MAX];

        memcpy(bad, chal, chal_len);
        bad[bit / 8] ^= (uint8_t)(1 << (bit % 8));
        ret = esb_link_periph_rx(&p.p, bad, chal_len, out, FRAME_MAX, &out_len);
        CHECK(ret == ESB_LINK_ERR_AUTH || ret == ESB_LINK_ERR_FORMAT ||
              /* the type byte turned it into a NAK-like or DATA-like frame */
              ret == ESB_LINK_ERR_NO_SESSION || ret == ESB_LINK_CONTROL);
        CHECK_EQ(p.p.state, ESB_LINK_PERIPH_WAIT_CHALLENGE);
    }
    CHECK_EQ(esb_link_periph_rx(&p.p, chal, chal_len, out, FRAME_MAX, &out_len),
             ESB_LINK_ESTABLISHED);

    /* DATA, peripheral to central */
    CHECK_EQ(send_p2c(&p, &c, 0, "first", NULL, NULL), ESB_LINK_DATA);
    CHECK_EQ(esb_link_periph_seal(&p.p, (const uint8_t *)"0123456789abcdef0123", 20, frame,
                                  sizeof(frame), &frame_len, NULL),
             0);
    for (size_t bit = 0; bit < frame_len * 8; bit++) {
        uint8_t bad[FRAME_MAX];

        memcpy(bad, frame, frame_len);
        bad[bit / 8] ^= (uint8_t)(1 << (bit % 8));
        now_ms += 100;
        ret = to_central(&c, 0, bad, frame_len, out, &out_len, reply, &reply_len);
        CHECK(ret == ESB_LINK_ERR_AUTH || ret == ESB_LINK_ERR_FORMAT);
        CHECK_EQ(out_len, 0);
    }
    for (size_t cut = 0; cut < frame_len; cut++) {
        ret = to_central(&c, 0, frame, cut, out, &out_len, reply, &reply_len);
        CHECK(ret == ESB_LINK_ERR_AUTH || ret == ESB_LINK_ERR_FORMAT);
    }
    {
        /* longer than it was */
        uint8_t bad[FRAME_MAX] = {0};

        memcpy(bad, frame, frame_len);
        ret = to_central(&c, 0, bad, frame_len + 1, out, &out_len, reply, &reply_len);
        CHECK_EQ(ret, ESB_LINK_ERR_AUTH);
    }
    /* None of that has hurt the session: the untouched frame is accepted */
    CHECK_EQ(to_central(&c, 0, frame, frame_len, out, &out_len, reply, &reply_len), ESB_LINK_DATA);
    CHECK(out_len == 20 && memcmp(out, "0123456789abcdef0123", 20) == 0);

    /* DATA, central to peripheral */
    CHECK_EQ(esb_link_central_seal(&c.c, &c.peer[0], (const uint8_t *)"command", 7, frame,
                                   sizeof(frame), &frame_len),
             0);
    for (size_t bit = 0; bit < frame_len * 8; bit++) {
        uint8_t bad[FRAME_MAX];

        memcpy(bad, frame, frame_len);
        bad[bit / 8] ^= (uint8_t)(1 << (bit % 8));
        ret = esb_link_periph_rx(&p.p, bad, frame_len, out, FRAME_MAX, &out_len);
        CHECK(ret == ESB_LINK_ERR_AUTH || ret == ESB_LINK_ERR_FORMAT || ret == ESB_LINK_CONTROL);
        CHECK_EQ(p.p.state, ESB_LINK_PERIPH_ESTABLISHED);
    }
    CHECK_EQ(esb_link_periph_rx(&p.p, frame, frame_len, out, FRAME_MAX, &out_len), ESB_LINK_DATA);

    /* Random garbage of every length, to both sides */
    for (int i = 0; i < 20000; i++) {
        uint8_t junk[FRAME_MAX];
        size_t len = (size_t)(rand() % 49);

        for (size_t b = 0; b < len; b++) {
            junk[b] = (uint8_t)rand();
        }
        if (len && (i % 4) == 0) {
            junk[0] = (uint8_t)(ESB_LINK_FRAME_HELLO + rand() % 4);
        }
        ret = to_central(&c, 1, junk, len, out, &out_len, reply, &reply_len);
        CHECK(ret < 0);
        ret = esb_link_periph_rx(&p.p, junk, len, out, FRAME_MAX, &out_len);
        /* neither data, nor a session, nor the loss of one */
        CHECK(ret != ESB_LINK_DATA && ret != ESB_LINK_ESTABLISHED && ret != ESB_LINK_NEED_SESSION);
        CHECK_EQ(p.p.state, ESB_LINK_PERIPH_ESTABLISHED);
    }
    CHECK_EQ(send_p2c(&p, &c, 0, "alive", NULL, NULL), ESB_LINK_DATA);

    /* Output buffer too small for the payload */
    CHECK_EQ(esb_link_periph_seal(&p.p, (const uint8_t *)"0123456789", 10, frame, sizeof(frame),
                                  &frame_len, NULL),
             0);
    CHECK_EQ(esb_link_central_rx(&c.c, &c.peer[0], now_ms, frame, frame_len, out, 9, &out_len,
                                 reply, &reply_len),
             ESB_LINK_ERR_SIZE);
    CHECK_EQ(esb_link_periph_seal(&p.p, (const uint8_t *)"0123456789", 10, frame,
                                  10 + ESB_LINK_DATA_OVERHEAD(TAG) - 1, &frame_len, NULL),
             ESB_LINK_ERR_SIZE);
}

static void test_wrong_key(void) {
    struct periph_dev p, p_other;
    struct central_dev c;
    uint8_t hello[FRAME_MAX], frame[FRAME_MAX], out[FRAME_MAX], reply[FRAME_MAX], chal[FRAME_MAX];
    size_t hello_len, frame_len, out_len, reply_len, chal_len;

    printf("wrong key\n");
    periph_boot(&p, KEY_A, TAG);
    periph_boot(&p_other, KEY_B, TAG);
    central_boot(&c, KEY_A, TAG);

    /* A device with another key does not even get an answer */
    hello_len = esb_link_periph_hello(&p_other.p, hello, true);
    CHECK_EQ(to_central(&c, 0, hello, hello_len, out, &out_len, reply, &reply_len),
             ESB_LINK_ERR_AUTH);
    CHECK_EQ(reply_len, 0);

    /* ... and does not accept the CHALLENGE meant for someone else */
    hello_len = esb_link_periph_hello(&p.p, hello, true);
    CHECK_EQ(to_central(&c, 0, hello, hello_len, out, &out_len, chal, &chal_len),
             ESB_LINK_CONTROL);
    CHECK_EQ(esb_link_periph_rx(&p_other.p, chal, chal_len, out, FRAME_MAX, &out_len),
             ESB_LINK_ERR_AUTH);
    CHECK_EQ(p_other.p.state, ESB_LINK_PERIPH_WAIT_CHALLENGE);

    /* Even with a session forced upon it (same nonces, other key) its data
     * is rejected */
    CHECK_EQ(esb_link_periph_rx(&p.p, chal, chal_len, out, FRAME_MAX, &out_len),
             ESB_LINK_ESTABLISHED);
    p_other.p.s = p.p.s;
    {
        /* what K_sess of KEY_B makes of the same Np | Nc */
        uint8_t block[16];

        memcpy(block, p.p.s.np, 8);
        memcpy(&block[8], p.p.s.nc, 8);
        esb_aes_encrypt(&p_other.keys.sess, block, block);
        esb_aes_set_key(&p_other.p.s.key, block);
    }
    p_other.p.state = ESB_LINK_PERIPH_ESTABLISHED;
    CHECK_EQ(esb_link_periph_seal(&p_other.p, (const uint8_t *)"evil", 4, frame, sizeof(frame),
                                  &frame_len, NULL),
             0);
    CHECK_EQ(to_central(&c, 0, frame, frame_len, out, &out_len, reply, &reply_len),
             ESB_LINK_ERR_AUTH);
    CHECK_EQ(out_len, 0);

    /* The one with the right key is fine */
    CHECK_EQ(send_p2c(&p, &c, 0, "good", NULL, NULL), ESB_LINK_DATA);

    /* Tag length is part of the deal as well */
    periph_boot(&p_other, KEY_A, 4);
    hello_len = esb_link_periph_hello(&p_other.p, hello, true);
    CHECK_EQ(to_central(&c, 1, hello, hello_len, out, &out_len, chal, &chal_len),
             ESB_LINK_CONTROL);
    CHECK_EQ(esb_link_periph_rx(&p_other.p, chal, chal_len, out, FRAME_MAX, &out_len),
             ESB_LINK_ESTABLISHED);
    CHECK_EQ(esb_link_periph_seal(&p_other.p, (const uint8_t *)"short tag", 9, frame,
                                  sizeof(frame), &frame_len, NULL),
             0);
    CHECK_EQ(to_central(&c, 1, frame, frame_len, out, &out_len, reply, &reply_len),
             ESB_LINK_ERR_AUTH);
}

static void test_central_reboot(void) {
    struct periph_dev p;
    struct central_dev c;
    uint8_t frame[FRAME_MAX], out[FRAME_MAX], reply[FRAME_MAX];
    size_t frame_len, out_len, reply_len, old_tape;

    printf("central (dongle) reboot: recovery, replay of the previous session\n");
    tape_len = 0;
    periph_boot(&p, KEY_A, TAG);
    central_boot(&c, KEY_A, TAG);
    handshake(&p, &c, 0);
    for (int i = 0; i < 50; i++) {
        CHECK_EQ(send_p2c(&p, &c, 0, "typed before the reboot", NULL, NULL), ESB_LINK_DATA);
        CHECK_EQ(send_c2p(&c, &p, 0, "command before reboot", NULL, NULL), ESB_LINK_DATA);
    }
    old_tape = tape_len;

    /* ---- the dongle is unplugged and plugged in again ---- */
    central_boot(&c, KEY_A, TAG);

    /* The attacker replays everything recorded so far, twice, to the
     * central alone: no key stroke is accepted. */
    CHECK_EQ(replay_tape(NULL, &c, 0, old_tape), 0);
    CHECK(!c.peer[0].cur.valid);
    now_ms += 1000;

    /* The peripheral does not know yet. Its next packet is rejected and
     * answered with a NAK ... */
    now_ms += 1000;
    CHECK_EQ(esb_link_periph_seal(&p.p, (const uint8_t *)"press", 5, frame, sizeof(frame),
                                  &frame_len, NULL),
             0);
    record(frame, frame_len, true);
    CHECK_EQ(to_central(&c, 0, frame, frame_len, out, &out_len, reply, &reply_len),
             ESB_LINK_ERR_AUTH);
    CHECK_EQ(reply_len, ESB_LINK_NAK_LEN);
    CHECK_EQ(reply[0], ESB_LINK_FRAME_NAK);

    /* ... rate limited ... */
    {
        uint8_t reply2[FRAME_MAX];
        size_t reply2_len;

        now_ms += ESB_LINK_NAK_INTERVAL_MS - 1;
        CHECK_EQ(to_central(&c, 0, frame, frame_len, out, &out_len, reply2, &reply2_len),
                 ESB_LINK_ERR_AUTH);
        CHECK_EQ(reply2_len, 0);
        now_ms += 1;
        CHECK_EQ(to_central(&c, 0, frame, frame_len, out, &out_len, reply2, &reply2_len),
                 ESB_LINK_ERR_AUTH);
        CHECK_EQ(reply2_len, ESB_LINK_NAK_LEN);
    }

    /* ... upon which the peripheral sets up a new session, and all is well */
    CHECK_EQ(esb_link_periph_rx(&p.p, reply, reply_len, out, FRAME_MAX, &out_len),
             ESB_LINK_NEED_SESSION);
    CHECK_EQ(p.p.state, ESB_LINK_PERIPH_IDLE);
    CHECK_EQ(esb_link_periph_seal(&p.p, (const uint8_t *)"press", 5, frame, sizeof(frame),
                                  &frame_len, NULL),
             ESB_LINK_ERR_NO_SESSION);
    handshake(&p, &c, 0);
    CHECK_EQ(send_p2c(&p, &c, 0, "key state after the reboot", NULL, NULL), ESB_LINK_DATA);
    CHECK_EQ(send_c2p(&c, &p, 0, "command after reboot", NULL, NULL), ESB_LINK_DATA);

    /* The old tape again, now against the new session, to both sides */
    CHECK_EQ(replay_tape(&p, &c, 0, old_tape), 0);

    /* The replayed HELLOs left a pending session at the central, the NAKs
     * for the replayed data (of the old session) did not impress the
     * peripheral: the link is intact */
    CHECK_EQ(p.p.state, ESB_LINK_PERIPH_ESTABLISHED);
    CHECK_EQ(send_p2c(&p, &c, 0, "and on it goes", NULL, NULL), ESB_LINK_DATA);
    CHECK_EQ(send_c2p(&c, &p, 0, "and on it goes", NULL, NULL), ESB_LINK_DATA);
}

static void test_periph_reboot(void) {
    struct periph_dev p;
    struct central_dev c;
    uint8_t out[FRAME_MAX], reply[FRAME_MAX], hello[FRAME_MAX];
    size_t out_len, reply_len, hello_len, old_tape;
    uint8_t old_key[16], old_np[8];

    printf("peripheral reboot: recovery, replay of the previous session\n");
    tape_len = 0;
    periph_boot(&p, KEY_A, TAG);
    central_boot(&c, KEY_A, TAG);
    handshake(&p, &c, 0);
    for (int i = 0; i < 50; i++) {
        CHECK_EQ(send_p2c(&p, &c, 0, "typed before the reboot", NULL, NULL), ESB_LINK_DATA);
        CHECK_EQ(send_c2p(&c, &p, 0, "command before reboot", NULL, NULL), ESB_LINK_DATA);
    }
    old_tape = tape_len;
    memcpy(old_key, p.p.s.key.raw, 16);
    memcpy(old_np, p.p.s.np, 8);

    /* ---- the half is switched off and on (or wakes from deep sleep) ---- */
    periph_boot(&p, KEY_A, TAG);

    /* Before it has said anything, the attacker replays the old session to
     * both. The central still has that session: everything in it is old. The
     * new peripheral has none: commands are ignored, the old CHALLENGE does
     * not fit a HELLO it never sent. */
    CHECK_EQ(replay_tape(&p, &c, 0, old_tape), 0);
    CHECK_EQ(p.p.state, ESB_LINK_PERIPH_IDLE);

    /* The same while its handshake is under way: the recorded CHALLENGE (or
     * any CHALLENGE the central gives the attacker for the recorded HELLO)
     * is not an answer to the new HELLO. */
    hello_len = esb_link_periph_hello(&p.p, hello, true);
    CHECK(memcmp(&hello[1], old_np, 8) != 0);
    CHECK_EQ(replay_tape(&p, &c, 0, old_tape), 0);
    CHECK_EQ(p.p.state, ESB_LINK_PERIPH_WAIT_CHALLENGE);

    /* Its own handshake goes through (the replayed HELLO had replaced the
     * pending session at the central, the repeated HELLO puts it right) */
    now_ms += 100;
    CHECK_EQ(to_central(&c, 0, hello, hello_len, out, &out_len, reply, &reply_len),
             ESB_LINK_CONTROL);
    CHECK_EQ(reply_len, ESB_LINK_CHALLENGE_LEN);
    CHECK_EQ(esb_link_periph_rx(&p.p, reply, reply_len, out, FRAME_MAX, &out_len),
             ESB_LINK_ESTABLISHED);
    CHECK(memcmp(old_key, p.p.s.key.raw, 16) != 0);
    CHECK_EQ(send_p2c(&p, &c, 0, "key state after the reboot", NULL, NULL), ESB_LINK_DATA);
    CHECK_EQ(send_c2p(&c, &p, 0, "command after reboot", NULL, NULL), ESB_LINK_DATA);

    /* And the old tape against the new session */
    CHECK_EQ(replay_tape(&p, &c, 0, old_tape), 0);
    CHECK_EQ(p.p.state, ESB_LINK_PERIPH_ESTABLISHED);
    CHECK_EQ(send_p2c(&p, &c, 0, "and on it goes", NULL, NULL), ESB_LINK_DATA);
    CHECK_EQ(send_c2p(&c, &p, 0, "and on it goes", NULL, NULL), ESB_LINK_DATA);
}

static void test_both_reboot_many(void) {
    struct periph_dev p;
    struct central_dev c;
    size_t marks[40];
    static uint8_t seen_np[40][8], seen_nc[40][8], seen_key[40][16];

    printf("40 sessions with reboots of either side, whole history replayed each time\n");
    tape_len = 0;
    periph_boot(&p, KEY_A, TAG);
    central_boot(&c, KEY_A, TAG);

    for (int s = 0; s < 40; s++) {
        switch (s % 4) {
        case 0:
            break; /* re-key without a reboot */
        case 1:
            periph_boot(&p, KEY_A, TAG);
            break;
        case 2:
            central_boot(&c, KEY_A, TAG);
            break;
        case 3:
            periph_boot(&p, KEY_A, TAG);
            central_boot(&c, KEY_A, TAG);
            break;
        }

        /* Everything ever recorded, before and after the new handshake */
        CHECK_EQ(replay_tape(&p, &c, 0, tape_len), 0);
        handshake(&p, &c, 0);
        marks[s] = tape_len;
        CHECK_EQ(send_p2c(&p, &c, 0, "same plaintext every time", NULL, NULL), ESB_LINK_DATA);
        CHECK_EQ(send_c2p(&c, &p, 0, "same plaintext every time", NULL, NULL), ESB_LINK_DATA);
        CHECK_EQ(replay_tape(&p, &c, 0, tape_len), 0);
        CHECK_EQ(send_p2c(&p, &c, 0, "same plaintext every time", NULL, NULL), ESB_LINK_DATA);

        /* Nonces and session keys never repeat */
        memcpy(seen_np[s], p.p.s.np, 8);
        memcpy(seen_nc[s], p.p.s.nc, 8);
        memcpy(seen_key[s], p.p.s.key.raw, 16);
        for (int o = 0; o < s; o++) {
            CHECK(memcmp(seen_np[s], seen_np[o], 8) != 0);
            CHECK(memcmp(seen_nc[s], seen_nc[o], 8) != 0);
            CHECK(memcmp(seen_key[s], seen_key[o], 16) != 0);
        }
    }

    /* The first data frame of every session carries the same plaintext with
     * the same counter (1): on air they must all be different. */
    for (int a = 0; a < 40; a++) {
        for (int b = 0; b < a; b++) {
            CHECK(tape[marks[a]].len == tape[marks[b]].len);
            CHECK(memcmp(&tape[marks[a]].frame[ESB_LINK_DATA_HDR_LEN],
                         &tape[marks[b]].frame[ESB_LINK_DATA_HDR_LEN],
                         tape[marks[a]].len - ESB_LINK_DATA_HDR_LEN) != 0);
        }
    }
}

static void test_handshake_details(void) {
    struct periph_dev p;
    struct central_dev c;
    uint8_t hello[FRAME_MAX], hello2[FRAME_MAX], chal[FRAME_MAX], chal2[FRAME_MAX];
    uint8_t out[FRAME_MAX], reply[FRAME_MAX], frame[FRAME_MAX];
    size_t hello_len, chal_len, chal2_len, out_len, reply_len, frame_len;
    uint32_t gen;

    printf("handshake details: polling, pending sessions, forged HELLO / NAK\n");
    periph_boot(&p, KEY_A, TAG);
    central_boot(&c, KEY_A, TAG);
    now_ms += 1000;

    /* The HELLO is repeated to poll for the CHALLENGE: same frame, and the
     * central answers it again only after a while, with the same CHALLENGE */
    hello_len = esb_link_periph_hello(&p.p, hello, true);
    CHECK_EQ(esb_link_periph_hello(&p.p, hello2, false), hello_len);
    CHECK(memcmp(hello, hello2, hello_len) == 0);

    CHECK_EQ(to_central(&c, 0, hello, hello_len, out, &out_len, chal, &chal_len),
             ESB_LINK_CONTROL);
    CHECK_EQ(chal_len, ESB_LINK_CHALLENGE_LEN);
    now_ms += 2;
    CHECK_EQ(to_central(&c, 0, hello, hello_len, out, &out_len, chal2, &chal2_len),
             ESB_LINK_CONTROL);
    CHECK_EQ(chal2_len, 0);
    now_ms += ESB_LINK_CHALLENGE_REPEAT_MS;
    CHECK_EQ(to_central(&c, 0, hello, hello_len, out, &out_len, chal2, &chal2_len),
             ESB_LINK_CONTROL);
    CHECK(chal2_len == chal_len && memcmp(chal, chal2, chal_len) == 0);

    /* A fresh HELLO is a new handshake: other Np, other Nc. But it does not
     * push aside a handshake the central has only just answered ... */
    CHECK_EQ(esb_link_periph_hello(&p.p, hello2, true), hello_len);
    CHECK(memcmp(hello, hello2, hello_len) != 0);
    CHECK((uint32_t)(now_ms - c.peer[0].pend_ms) < ESB_LINK_PENDING_HOLD_MS);
    CHECK_EQ(to_central(&c, 0, hello2, hello_len, out, &out_len, chal2, &chal2_len),
             ESB_LINK_CONTROL);
    CHECK_EQ(chal2_len, 0);
    CHECK(memcmp(c.peer[0].pend.np, &hello[1], 8) == 0);
    /* ... only one that has been around for a while */
    now_ms += ESB_LINK_PENDING_HOLD_MS;
    CHECK_EQ(to_central(&c, 0, hello2, hello_len, out, &out_len, chal2, &chal2_len),
             ESB_LINK_CONTROL);
    CHECK(chal2_len == chal_len && memcmp(chal, chal2, chal_len) != 0);

    /* The CHALLENGE of the abandoned handshake is not accepted any more */
    CHECK_EQ(esb_link_periph_rx(&p.p, chal, chal_len, out, FRAME_MAX, &out_len),
             ESB_LINK_ERR_AUTH);
    CHECK_EQ(esb_link_periph_rx(&p.p, chal2, chal2_len, out, FRAME_MAX, &out_len),
             ESB_LINK_ESTABLISHED);
    /* A second copy of it changes nothing */
    CHECK_EQ(esb_link_periph_rx(&p.p, chal2, chal2_len, out, FRAME_MAX, &out_len),
             ESB_LINK_CONTROL);
    CHECK_EQ(send_p2c(&p, &c, 0, "one", NULL, NULL), ESB_LINK_DATA);
    CHECK_EQ(send_c2p(&c, &p, 0, "one", NULL, NULL), ESB_LINK_DATA);
    gen = c.peer[0].cur.gen;

    /* Attacker replays a HELLO (even the one of the current session) while
     * the link is up: the central answers, but the established session
     * stays, in both directions. */
    now_ms += 100;
    CHECK_EQ(to_central(&c, 0, hello2, hello_len, out, &out_len, reply, &reply_len),
             ESB_LINK_CONTROL);
    CHECK_EQ(reply_len, ESB_LINK_CHALLENGE_LEN);
    CHECK(c.peer[0].pend.valid);
    /* The peripheral ignores the CHALLENGE that results from it */
    CHECK_EQ(esb_link_periph_rx(&p.p, reply, reply_len, out, FRAME_MAX, &out_len),
             ESB_LINK_CONTROL);
    CHECK_EQ(send_p2c(&p, &c, 0, "two", NULL, NULL), ESB_LINK_DATA);
    CHECK_EQ(send_c2p(&c, &p, 0, "two", NULL, NULL), ESB_LINK_DATA);
    CHECK_EQ(c.peer[0].cur.gen, gen);
    CHECK_EQ(p.p.s.tx_ctr, 2);

    /* NAK: the peripheral gives up its session only for the NAK the central
     * makes for a frame that the peripheral itself has sent, unaltered, in
     * the current session. */
    {
        struct central_dev other; /* a central that does not know the session */
        uint8_t nak[FRAME_MAX], bad[FRAME_MAX], old_frame[FRAME_MAX];
        size_t nak_len, old_len;
        int ret;

        central_boot(&other, KEY_A, TAG);
        now_ms += 1000;

        /* made up */
        memset(nak, 0x5a, sizeof(nak));
        nak[0] = ESB_LINK_FRAME_NAK;
        CHECK_EQ(esb_link_periph_rx(&p.p, nak, ESB_LINK_NAK_LEN, out, FRAME_MAX, &out_len),
                 ESB_LINK_ERR_AUTH);
        CHECK_EQ(esb_link_periph_rx(&p.p, nak, 1, out, FRAME_MAX, &out_len), ESB_LINK_ERR_FORMAT);

        /* for a frame of ours that was altered on its way (attacker garbles
         * it to make the central reject it) */
        CHECK_EQ(esb_link_periph_seal(&p.p, (const uint8_t *)"four", 4, frame, sizeof(frame),
                                      &frame_len, NULL),
                 0);
        memcpy(old_frame, frame, frame_len);
        old_len = frame_len;
        for (size_t bit = 0; bit < frame_len * 8; bit += 5) {
            memcpy(bad, frame, frame_len);
            bad[bit / 8] ^= (uint8_t)(1 << (bit % 8));
            now_ms += ESB_LINK_NAK_INTERVAL_MS;
            ret = to_central(&c, 0, bad, frame_len, out, &out_len, nak, &nak_len);
            CHECK(ret == ESB_LINK_ERR_AUTH || ret == ESB_LINK_ERR_FORMAT);
            if (nak_len) {
                CHECK_EQ(esb_link_periph_rx(&p.p, nak, nak_len, out, FRAME_MAX, &out_len),
                         ESB_LINK_ERR_AUTH);
            }
        }
        CHECK_EQ(p.p.state, ESB_LINK_PERIPH_ESTABLISHED);
        /* the frame itself is fine and gets no NAK */
        CHECK_EQ(to_central(&c, 0, frame, frame_len, out, &out_len, nak, &nak_len), ESB_LINK_DATA);
        CHECK_EQ(nak_len, 0);
        CHECK_EQ(to_central(&c, 0, frame, frame_len, out, &out_len, nak, &nak_len),
                 ESB_LINK_ERR_REPLAY);
        CHECK_EQ(nak_len, 0);

        /* the real thing: a central without the session rejects that frame.
         * Also if the NAK shows up some frames later (it travels in the ACK
         * of a later packet). */
        CHECK_EQ(to_central(&other, 0, frame, frame_len, out, &out_len, nak, &nak_len),
                 ESB_LINK_ERR_AUTH);
        CHECK_EQ(nak_len, ESB_LINK_NAK_LEN);
        for (int i = 0; i < ESB_LINK_SENT_FRAMES - 1; i++) {
            CHECK_EQ(send_p2c(&p, &c, 0, "more", NULL, NULL), ESB_LINK_DATA);
        }
        CHECK_EQ(esb_link_periph_rx(&p.p, nak, nak_len, out, FRAME_MAX, &out_len),
                 ESB_LINK_NEED_SESSION);
        CHECK_EQ(p.p.state, ESB_LINK_PERIPH_IDLE);

        /* a NAK during the handshake is ignored */
        (void)esb_link_periph_hello(&p.p, hello, true);
        CHECK_EQ(esb_link_periph_rx(&p.p, nak, nak_len, out, FRAME_MAX, &out_len),
                 ESB_LINK_CONTROL);
        CHECK_EQ(p.p.state, ESB_LINK_PERIPH_WAIT_CHALLENGE);

        /* New session. The session id at the central changes with the first
         * data frame. */
        handshake(&p, &c, 0);
        CHECK_EQ(c.peer[0].cur.gen, gen);
        CHECK_EQ(send_p2c(&p, &c, 0, "three", NULL, NULL), ESB_LINK_DATA);
        CHECK(c.peer[0].cur.gen != gen);
        CHECK_EQ(send_c2p(&c, &p, 0, "three", NULL, NULL), ESB_LINK_DATA);

        /* The NAK of the old session again, and a new NAK for the old frame:
         * neither concerns the new session */
        CHECK_EQ(esb_link_periph_rx(&p.p, nak, nak_len, out, FRAME_MAX, &out_len),
                 ESB_LINK_ERR_AUTH);
        now_ms += 1000;
        CHECK_EQ(to_central(&c, 0, old_frame, old_len, out, &out_len, nak, &nak_len),
                 ESB_LINK_ERR_AUTH);
        CHECK_EQ(nak_len, ESB_LINK_NAK_LEN);
        CHECK_EQ(esb_link_periph_rx(&p.p, nak, nak_len, out, FRAME_MAX, &out_len),
                 ESB_LINK_ERR_AUTH);
        CHECK_EQ(p.p.state, ESB_LINK_PERIPH_ESTABLISHED);

        /* A NAK that is too old (more than ESB_LINK_SENT_FRAMES frames ago)
         * is not recognized any more; the next one is */
        CHECK_EQ(esb_link_periph_seal(&p.p, (const uint8_t *)"five", 4, frame, sizeof(frame),
                                      &frame_len, NULL),
                 0);
        now_ms += 1000;
        CHECK_EQ(to_central(&other, 0, frame, frame_len, out, &out_len, nak, &nak_len),
                 ESB_LINK_ERR_AUTH);
        for (int i = 0; i < ESB_LINK_SENT_FRAMES; i++) {
            CHECK_EQ(esb_link_periph_seal(&p.p, (const uint8_t *)"six", 3, frame, sizeof(frame),
                                          &frame_len, NULL),
                     0);
        }
        CHECK_EQ(esb_link_periph_rx(&p.p, nak, nak_len, out, FRAME_MAX, &out_len),
                 ESB_LINK_ERR_AUTH);
        now_ms += 1000;
        CHECK_EQ(to_central(&other, 0, frame, frame_len, out, &out_len, nak, &nak_len),
                 ESB_LINK_ERR_AUTH);
        CHECK_EQ(esb_link_periph_rx(&p.p, nak, nak_len, out, FRAME_MAX, &out_len),
                 ESB_LINK_NEED_SESSION);
        handshake(&p, &c, 0);
        CHECK_EQ(send_p2c(&p, &c, 0, "seven", NULL, NULL), ESB_LINK_DATA);
    }

    /* Two peripherals: independent sessions, no cross talk */
    {
        struct periph_dev p2;
        uint8_t f[FRAME_MAX];
        size_t fl;

        periph_boot(&p2, KEY_A, TAG);
        handshake(&p2, &c, 1);
        CHECK_EQ(send_p2c(&p2, &c, 1, "right half", f, &fl), ESB_LINK_DATA);
        CHECK_EQ(send_p2c(&p, &c, 0, "left half", frame, &frame_len), ESB_LINK_DATA);
        CHECK_EQ(send_c2p(&c, &p2, 1, "to right", NULL, NULL), ESB_LINK_DATA);
        /* frames of one pipe injected on the other */
        CHECK_EQ(to_central(&c, 0, f, fl, out, &out_len, reply, &reply_len), ESB_LINK_ERR_AUTH);
        CHECK_EQ(to_central(&c, 1, frame, frame_len, out, &out_len, reply, &reply_len),
                 ESB_LINK_ERR_AUTH);
        CHECK_EQ(send_p2c(&p, &c, 0, "left half", NULL, NULL), ESB_LINK_DATA);
        CHECK_EQ(send_p2c(&p2, &c, 1, "right half", NULL, NULL), ESB_LINK_DATA);
    }
}

/* The session key depends on the nonces of both sides: if the random number
 * generator of one of them fails (same seed at every boot), the other one
 * still makes every session unique. */
static void test_one_sided_randomness(void) {
    static const uint8_t fixed_seed[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};

    printf("random numbers of one side repeat\n");

    for (int broken_central = 0; broken_central < 2; broken_central++) {
        uint8_t key[2][16], np[2][8], nc[2][8], first[2][FRAME_MAX];
        size_t len = 0;

        for (int boot = 0; boot < 2; boot++) {
            struct periph_dev p;
            struct central_dev c;

            periph_boot(&p, KEY_A, TAG);
            central_boot(&c, KEY_A, TAG);
            if (broken_central) {
                esb_link_rng_init(&c.rng, &c.keys, fixed_seed);
            } else {
                esb_link_rng_init(&p.rng, &p.keys, fixed_seed);
            }
            handshake(&p, &c, 0);
            CHECK_EQ(send_p2c(&p, &c, 0, "same text", first[boot], &len), ESB_LINK_DATA);
            memcpy(key[boot], p.p.s.key.raw, 16);
            memcpy(np[boot], p.p.s.np, 8);
            memcpy(nc[boot], p.p.s.nc, 8);
        }

        /* The broken side did repeat its nonce, the other one did not ... */
        CHECK((memcmp(nc[0], nc[1], 8) == 0) == (broken_central == 1));
        CHECK((memcmp(np[0], np[1], 8) == 0) == (broken_central == 0));
        /* ... and key and ciphertext are different all the same */
        CHECK(memcmp(key[0], key[1], 16) != 0);
        CHECK(memcmp(first[0], first[1], len) != 0);
    }
}

static void test_counter_wrap(void) {
    struct periph_dev p;
    struct central_dev c;
    uint8_t frame[FRAME_MAX], out[FRAME_MAX], reply[FRAME_MAX], last[FRAME_MAX];
    size_t frame_len, out_len, reply_len, last_len;
    uint8_t key1[16];

    printf("counter wrap\n");
    periph_boot(&p, KEY_A, TAG);
    central_boot(&c, KEY_A, TAG);
    handshake(&p, &c, 0);
    CHECK_EQ(send_p2c(&p, &c, 0, "start", NULL, NULL), ESB_LINK_DATA);
    memcpy(key1, p.p.s.key.raw, 16);

    /* Peripheral: fast forward to the last two counters of the session */
    p.p.s.tx_ctr = ESB_LINK_CTR_MAX - 2;
    CHECK_EQ(send_p2c(&p, &c, 0, "last but one", NULL, NULL), ESB_LINK_DATA);
    CHECK_EQ(send_p2c(&p, &c, 0, "last", last, &last_len), ESB_LINK_DATA);
    CHECK_EQ(c.peer[0].cur.rx_ctr, ESB_LINK_CTR_MAX);

    /* No counter left: it does not wrap to 0 or 1, the session is over */
    CHECK_EQ(esb_link_periph_seal(&p.p, (const uint8_t *)"wrap", 4, frame, sizeof(frame),
                                  &frame_len, NULL),
             ESB_LINK_ERR_NO_SESSION);
    CHECK_EQ(p.p.state, ESB_LINK_PERIPH_IDLE);
    /* The central accepts nothing more in it, whatever the counter says */
    CHECK_EQ(to_central(&c, 0, last, last_len, out, &out_len, reply, &reply_len),
             ESB_LINK_ERR_REPLAY);
    {
        /* a frame that claims counter 0 */
        uint8_t zero[FRAME_MAX];

        memcpy(zero, last, last_len);
        memset(&zero[1], 0, 4);
        CHECK_EQ(to_central(&c, 0, zero, last_len, out, &out_len, reply, &reply_len),
                 ESB_LINK_ERR_AUTH);
    }

    /* New session, new key, counting from 1 */
    handshake(&p, &c, 0);
    CHECK(memcmp(key1, p.p.s.key.raw, 16) != 0);
    CHECK_EQ(send_p2c(&p, &c, 0, "after the wrap", frame, &frame_len), ESB_LINK_DATA);
    CHECK_EQ(p.p.s.tx_ctr, 1);
    CHECK(frame[1] == 0 && frame[2] == 0 && frame[3] == 0 && frame[4] == 1);

    /* Central: the same for its direction */
    CHECK_EQ(send_c2p(&c, &p, 0, "cmd", NULL, NULL), ESB_LINK_DATA);
    c.peer[0].cur.tx_ctr = ESB_LINK_CTR_MAX - 1;
    CHECK_EQ(send_c2p(&c, &p, 0, "last cmd", NULL, NULL), ESB_LINK_DATA);
    CHECK_EQ(esb_link_central_seal(&c.c, &c.peer[0], (const uint8_t *)"wrap", 4, frame,
                                   sizeof(frame), &frame_len),
             ESB_LINK_ERR_NO_SESSION);
    /* The central has dropped the session; the peripheral finds out with its
     * next packet (NAK) and sets up a new one. */
    CHECK(!c.peer[0].cur.valid);
    now_ms += 1000;
    CHECK_EQ(esb_link_periph_seal(&p.p, (const uint8_t *)"data", 4, frame, sizeof(frame),
                                  &frame_len, NULL),
             0);
    CHECK_EQ(to_central(&c, 0, frame, frame_len, out, &out_len, reply, &reply_len),
             ESB_LINK_ERR_AUTH);
    CHECK_EQ(reply_len, ESB_LINK_NAK_LEN);
    CHECK_EQ(esb_link_periph_rx(&p.p, reply, reply_len, out, FRAME_MAX, &out_len),
             ESB_LINK_NEED_SESSION);
    handshake(&p, &c, 0);
    CHECK_EQ(send_p2c(&p, &c, 0, "data", NULL, NULL), ESB_LINK_DATA);
    CHECK_EQ(send_c2p(&c, &p, 0, "cmd again", NULL, NULL), ESB_LINK_DATA);
}

static void test_tag_lengths(void) {
    printf("tag lengths 4..16\n");
    for (uint8_t tag = 4; tag <= 16; tag += 2) {
        struct periph_dev p;
        struct central_dev c;
        uint8_t frame[FRAME_MAX];
        size_t frame_len;

        periph_boot(&p, KEY_A, tag);
        central_boot(&c, KEY_A, tag);
        handshake(&p, &c, 0);
        CHECK_EQ(send_p2c(&p, &c, 0, "0123456789a", frame, &frame_len), ESB_LINK_DATA);
        CHECK_EQ(frame_len, 11 + 5 + tag);
        CHECK_EQ(send_c2p(&c, &p, 0, "0123456789abcdef0123456789abcdef", NULL, NULL),
                 ESB_LINK_DATA);
    }
    {
        struct esb_link_keys k;

        CHECK(esb_link_keys_init(&k, KEY_A, 3) != 0);
        CHECK(esb_link_keys_init(&k, KEY_A, 7) != 0);
        CHECK(esb_link_keys_init(&k, KEY_A, 18) != 0);
    }
}

/* Transcript of one session for tests/crypto/check_interop.py, which redoes
 * all of it with an independent AES / CCM implementation. */
static void dump_hex(FILE *f, const char *name, const uint8_t *d, size_t len) {
    fprintf(f, "%s ", name);
    for (size_t i = 0; i < len; i++) {
        fprintf(f, "%02x", d[i]);
    }
    fprintf(f, "\n");
}

static void write_transcript(const char *path) {
    struct periph_dev p;
    struct central_dev c;
    uint8_t hello[FRAME_MAX], chal[FRAME_MAX], frame[FRAME_MAX], out[FRAME_MAX];
    size_t hello_len, chal_len, frame_len, out_len;
    FILE *f = fopen(path, "w");

    if (!f) {
        return;
    }
    periph_boot(&p, KEY_A, TAG);
    central_boot(&c, KEY_A, TAG);
    dump_hex(f, "key", KEY_A, 16);
    fprintf(f, "tag %d\n", TAG);
    hello_len = esb_link_periph_hello(&p.p, hello, true);
    dump_hex(f, "hello", hello, hello_len);
    to_central(&c, 0, hello, hello_len, out, &out_len, chal, &chal_len);
    dump_hex(f, "challenge", chal, chal_len);
    esb_link_periph_rx(&p.p, chal, chal_len, out, FRAME_MAX, &out_len);
    for (int i = 0; i < 5; i++) {
        uint8_t msg[40];
        size_t len = (size_t)(1 + i * 9);

        for (size_t b = 0; b < len; b++) {
            msg[b] = (uint8_t)(i * 16 + b);
        }
        esb_link_periph_seal(&p.p, msg, len, frame, sizeof(frame), &frame_len, NULL);
        dump_hex(f, "p2c_plain", msg, len);
        dump_hex(f, "p2c_frame", frame, frame_len);
        to_central(&c, 0, frame, frame_len, out, &out_len, chal, &chal_len);
        esb_link_central_seal(&c.c, &c.peer[0], msg, len, frame, sizeof(frame), &frame_len);
        dump_hex(f, "c2p_plain", msg, len);
        dump_hex(f, "c2p_frame", frame, frame_len);
    }
    {
        /* a central that does not know the session rejects a frame */
        struct central_dev other;

        central_boot(&other, KEY_A, TAG);
        esb_link_periph_seal(&p.p, (const uint8_t *)"rejected", 8, frame, sizeof(frame), &frame_len,
                             NULL);
        dump_hex(f, "nak_for", frame, frame_len);
        now_ms += 1000;
        to_central(&other, 0, frame, frame_len, out, &out_len, chal, &chal_len);
        dump_hex(f, "nak", chal, chal_len);
    }
    fclose(f);
}

int main(int argc, char **argv) {
    srand(12345);

    test_aes();
    test_ccm();
    test_basic();
    test_retry_memo();
    test_tamper();
    test_wrong_key();
    test_central_reboot();
    test_periph_reboot();
    test_both_reboot_many();
    test_handshake_details();
    test_one_sided_randomness();
    test_counter_wrap();
    test_tag_lengths();

    if (argc > 1) {
        write_transcript(argv[1]);
    }

    printf("%d checks, %d failed\n", checks, failures);
    return failures ? 1 : 0;
}
