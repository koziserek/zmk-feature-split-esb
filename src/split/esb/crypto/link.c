/*
 * Copyright (c) 2026 The ZMK Contributors
 *
 * SPDX-License-Identifier: MIT
 */

#include "link.h"

/* Direction byte of the CCM nonce: the two directions of a session share
 * the key but can never produce the same nonce. */
#define DIR_P2C 0x01
#define DIR_C2P 0x02

static inline uint32_t get_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

static inline void put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

/* ---- keys ---- */

static void derive_key(const struct esb_aes_key *master, const char label[ESB_AES_BLOCK_LEN + 1],
                       struct esb_aes_key *out) {
    uint8_t k[ESB_AES_KEY_LEN];

    esb_aes_encrypt(master, (const uint8_t *)label, k);
    esb_aes_set_key(out, k);
    memset(k, 0, sizeof(k));
}

int esb_link_keys_init(struct esb_link_keys *keys, const uint8_t key[ESB_LINK_KEY_LEN],
                       uint8_t tag_len) {
    struct esb_aes_key master;

    if (tag_len < 4 || tag_len > 16 || (tag_len % 2) != 0) {
        return ESB_LINK_ERR_SIZE;
    }

    esb_aes_set_key(&master, key);
    /* Labels are exactly one AES block long */
    derive_key(&master, "ZMK-ESB1 hello  ", &keys->hello);
    derive_key(&master, "ZMK-ESB1 chal   ", &keys->chal);
    derive_key(&master, "ZMK-ESB1 nak    ", &keys->nak);
    derive_key(&master, "ZMK-ESB1 session", &keys->sess);
    derive_key(&master, "ZMK-ESB1 rng    ", &keys->rng);
    memset(&master, 0, sizeof(master));

    keys->tag_len = tag_len;

    return 0;
}

/* ---- nonce generator ---- */

void esb_link_rng_init(struct esb_link_rng *rng, const struct esb_link_keys *keys,
                       const uint8_t seed[ESB_AES_BLOCK_LEN]) {
    rng->keys = keys;
    memcpy(rng->v, seed, sizeof(rng->v));
}

void esb_link_rng_get(struct esb_link_rng *rng, uint8_t *out, size_t len) {
    uint8_t block[ESB_AES_BLOCK_LEN];

    while (len) {
        size_t n = len < sizeof(block) ? len : sizeof(block);

        esb_aes_encrypt(&rng->keys->rng, rng->v, block);
        memcpy(out, block, n);
        out += n;
        len -= n;

        /* 128 bit counter */
        for (int i = ESB_AES_BLOCK_LEN - 1; i >= 0; i--) {
            if (++rng->v[i] != 0) {
                break;
            }
        }
    }
}

/* ---- handshake primitives ---- */

static void hello_mac(const struct esb_link_keys *keys, const uint8_t *np,
                      uint8_t mac[ESB_LINK_MAC_LEN]) {
    uint8_t block[ESB_AES_BLOCK_LEN] = {0};

    memcpy(block, np, ESB_LINK_NONCE_LEN);
    esb_aes_encrypt(&keys->hello, block, block);
    memcpy(mac, block, ESB_LINK_MAC_LEN);
}

static void challenge_mac(const struct esb_link_keys *keys, const uint8_t *np, const uint8_t *nc,
                          uint8_t mac[ESB_LINK_MAC_LEN]) {
    uint8_t block[ESB_AES_BLOCK_LEN];

    memcpy(block, np, ESB_LINK_NONCE_LEN);
    memcpy(&block[ESB_LINK_NONCE_LEN], nc, ESB_LINK_NONCE_LEN);
    esb_aes_encrypt(&keys->chal, block, block);
    memcpy(mac, block, ESB_LINK_MAC_LEN);
}

/* MAC of a whole (rejected) frame: CBC-MAC with the length in front, which is
 * what CCM computes for associated data. The key is used for nothing else,
 * so the constant nonce is no problem (nothing is encrypted with it). */
static void nak_mac(const struct esb_link_keys *keys, const uint8_t *frame, size_t len,
                    uint8_t mac[ESB_LINK_MAC_LEN]) {
    static const uint8_t nonce[ESB_CCM_NONCE_LEN];

    if (esb_ccm_seal(&keys->nak, nonce, frame, len, NULL, 0, NULL, mac, ESB_LINK_MAC_LEN) != 0) {
        memset(mac, 0, ESB_LINK_MAC_LEN);
    }
}

static void session_start(const struct esb_link_keys *keys, struct esb_link_session *s,
                          const uint8_t *np, const uint8_t *nc, uint32_t gen) {
    uint8_t block[ESB_AES_BLOCK_LEN];

    memcpy(s->np, np, ESB_LINK_NONCE_LEN);
    memcpy(s->nc, nc, ESB_LINK_NONCE_LEN);
    memcpy(block, np, ESB_LINK_NONCE_LEN);
    memcpy(&block[ESB_LINK_NONCE_LEN], nc, ESB_LINK_NONCE_LEN);
    esb_aes_encrypt(&keys->sess, block, block);
    esb_aes_set_key(&s->key, block);
    memset(block, 0, sizeof(block));

    s->tx_ctr = 0;
    s->rx_ctr = 0;
    s->gen = gen;
    s->valid = true;
}

static uint32_t next_gen(uint32_t *counter) {
    if (++(*counter) == 0) {
        ++(*counter);
    }
    return *counter;
}

/* ---- data frames ---- */

static void data_nonce(uint8_t nonce[ESB_CCM_NONCE_LEN], uint8_t dir, uint32_t ctr) {
    memset(nonce, 0, ESB_CCM_NONCE_LEN);
    nonce[0] = dir;
    put_be32(&nonce[1], ctr);
}

/* Must not be interrupted by a change of *s (callers lock interrupts) */
static int session_seal(struct esb_link_session *s, uint8_t tag_len, uint8_t dir, const uint8_t *in,
                        size_t len, uint8_t *out, size_t out_cap, size_t *out_len,
                        struct esb_link_seal_memo *memo) {
    uint8_t nonce[ESB_CCM_NONCE_LEN];
    uint32_t ctr;

    if (!s->valid) {
        return ESB_LINK_ERR_NO_SESSION;
    }

    if (len == 0 || len > ESB_CCM_MAX_LEN || out_cap < len + ESB_LINK_DATA_OVERHEAD(tag_len)) {
        return ESB_LINK_ERR_SIZE;
    }

    if (memo && memo->ctr != 0 && memo->gen == s->gen) {
        /* Retry of a message that was sealed in this session before: same
         * counter, same key, same plaintext => the very same frame. */
        ctr = memo->ctr;
    } else {
        if (s->tx_ctr == ESB_LINK_CTR_MAX) {
            /* Counters of this session are used up: it must be replaced. */
            s->valid = false;
            return ESB_LINK_ERR_NO_SESSION;
        }
        ctr = ++s->tx_ctr;
        if (memo) {
            memo->gen = s->gen;
            memo->ctr = ctr;
        }
    }

    out[0] = ESB_LINK_FRAME_DATA;
    put_be32(&out[1], ctr);
    data_nonce(nonce, dir, ctr);

    if (esb_ccm_seal(&s->key, nonce, NULL, 0, in, len, &out[ESB_LINK_DATA_HDR_LEN],
                     &out[ESB_LINK_DATA_HDR_LEN + len], tag_len) != 0) {
        return ESB_LINK_ERR_SIZE;
    }

    *out_len = len + ESB_LINK_DATA_OVERHEAD(tag_len);

    return 0;
}

/* Authenticate and decrypt a data frame. Does not look at the replay state:
 * returns the counter of the frame instead. */
static int session_open(const struct esb_link_session *s, uint8_t tag_len, uint8_t dir,
                        const uint8_t *frame, size_t len, uint8_t *out, size_t out_cap,
                        size_t *out_len, uint32_t *ctr) {
    uint8_t nonce[ESB_CCM_NONCE_LEN];
    size_t pt_len;

    if (len <= ESB_LINK_DATA_OVERHEAD(tag_len)) {
        return ESB_LINK_ERR_FORMAT;
    }
    pt_len = len - ESB_LINK_DATA_OVERHEAD(tag_len);
    if (pt_len > out_cap) {
        return ESB_LINK_ERR_SIZE;
    }

    if (!s->valid) {
        return ESB_LINK_ERR_NO_SESSION;
    }

    *ctr = get_be32(&frame[1]);
    data_nonce(nonce, dir, *ctr);

    if (*ctr == 0 || esb_ccm_open(&s->key, nonce, NULL, 0, &frame[ESB_LINK_DATA_HDR_LEN], pt_len,
                                  &frame[ESB_LINK_DATA_HDR_LEN + pt_len], tag_len, out) != 0) {
        return ESB_LINK_ERR_AUTH;
    }

    *out_len = pt_len;

    return 0;
}

/* ---- peripheral ---- */

void esb_link_periph_init(struct esb_link_periph *p, const struct esb_link_keys *keys,
                          struct esb_link_rng *rng) {
    memset(p, 0, sizeof(*p));
    p->keys = keys;
    p->rng = rng;
}

void esb_link_periph_reset(struct esb_link_periph *p) {
    unsigned int lock = ESB_CRYPTO_LOCK();

    p->state = ESB_LINK_PERIPH_IDLE;
    p->s.valid = false;

    ESB_CRYPTO_UNLOCK(lock);
}

size_t esb_link_periph_hello(struct esb_link_periph *p, uint8_t *frame, bool fresh) {
    if (fresh || p->state != ESB_LINK_PERIPH_WAIT_CHALLENGE) {
        uint8_t np[ESB_LINK_NONCE_LEN];
        unsigned int lock;

        esb_link_rng_get(p->rng, np, sizeof(np));

        lock = ESB_CRYPTO_LOCK();
        p->s.valid = false;
        memcpy(p->np, np, sizeof(p->np));
        p->state = ESB_LINK_PERIPH_WAIT_CHALLENGE;
        ESB_CRYPTO_UNLOCK(lock);
    }

    frame[0] = ESB_LINK_FRAME_HELLO;
    memcpy(&frame[1], p->np, ESB_LINK_NONCE_LEN);
    hello_mac(p->keys, p->np, &frame[1 + ESB_LINK_NONCE_LEN]);

    return ESB_LINK_HELLO_LEN;
}

int esb_link_periph_seal(struct esb_link_periph *p, const uint8_t *in, size_t len, uint8_t *out,
                         size_t out_cap, size_t *out_len, struct esb_link_seal_memo *memo) {
    int ret;

    if (p->state != ESB_LINK_PERIPH_ESTABLISHED) {
        return ESB_LINK_ERR_NO_SESSION;
    }

    ret = session_seal(&p->s, p->keys->tag_len, DIR_P2C, in, len, out, out_cap, out_len, memo);
    if (ret == ESB_LINK_ERR_NO_SESSION) {
        p->state = ESB_LINK_PERIPH_IDLE;
    } else if (ret == 0 && *out_len <= ESB_LINK_SENT_FRAME_MAX) {
        /* Remember it for a NAK (a retry is the same frame: keep one copy) */
        uint8_t last = (uint8_t)((p->sent_next + ESB_LINK_SENT_FRAMES - 1) % ESB_LINK_SENT_FRAMES);

        if (p->sent[last].len != *out_len || memcmp(p->sent[last].frame, out, *out_len) != 0) {
            memcpy(p->sent[p->sent_next].frame, out, *out_len);
            p->sent[p->sent_next].len = (uint8_t)*out_len;
            p->sent_next = (uint8_t)((p->sent_next + 1) % ESB_LINK_SENT_FRAMES);
        }
    }

    return ret;
}

/* Is this the NAK for a frame we have sent in the current session? */
static bool periph_nak_is_ours(struct esb_link_periph *p, const uint8_t *nak) {
    bool ours = false;

    for (int i = 0; i < ESB_LINK_SENT_FRAMES; i++) {
        uint8_t frame[ESB_LINK_SENT_FRAME_MAX];
        uint8_t mac[ESB_LINK_MAC_LEN];
        unsigned int lock;
        uint8_t len;

        /* The seal function (interrupt) may be writing this very entry */
        lock = ESB_CRYPTO_LOCK();
        len = p->sent[i].len;
        memcpy(frame, p->sent[i].frame, len);
        ESB_CRYPTO_UNLOCK(lock);

        if (!len) {
            continue;
        }
        nak_mac(p->keys, frame, len, mac);
        if (esb_ct_memcmp(mac, &nak[1], ESB_LINK_MAC_LEN) == 0) {
            ours = true;
        }
    }
    return ours;
}

static int periph_rx_challenge(struct esb_link_periph *p, const uint8_t *frame, size_t len) {
    const uint8_t *nc = &frame[1];
    uint8_t mac[ESB_LINK_MAC_LEN];
    struct esb_link_session s;
    unsigned int lock;

    if (len != ESB_LINK_CHALLENGE_LEN) {
        return ESB_LINK_ERR_FORMAT;
    }

    if (p->state != ESB_LINK_PERIPH_WAIT_CHALLENGE) {
        /* Not asked for: a repeated answer to a HELLO of ours, or a replay */
        return ESB_LINK_CONTROL;
    }

    /* Only an answer to the HELLO of *this* handshake (our current Np) by
     * someone who has the key is accepted. */
    challenge_mac(p->keys, p->np, nc, mac);
    if (esb_ct_memcmp(mac, &frame[1 + ESB_LINK_NONCE_LEN], ESB_LINK_MAC_LEN) != 0) {
        return ESB_LINK_ERR_AUTH;
    }

    session_start(p->keys, &s, p->np, nc, next_gen(&p->gen_counter));

    lock = ESB_CRYPTO_LOCK();
    p->s = s;
    /* NAKs for frames of earlier sessions are of no interest any more */
    for (int i = 0; i < ESB_LINK_SENT_FRAMES; i++) {
        p->sent[i].len = 0;
    }
    p->state = ESB_LINK_PERIPH_ESTABLISHED;
    ESB_CRYPTO_UNLOCK(lock);

    memset(&s, 0, sizeof(s));

    return ESB_LINK_ESTABLISHED;
}

int esb_link_periph_rx(struct esb_link_periph *p, const uint8_t *frame, size_t len, uint8_t *out,
                       size_t out_cap, size_t *out_len) {
    uint32_t ctr;
    int ret;

    *out_len = 0;

    if (len < 1) {
        return ESB_LINK_ERR_FORMAT;
    }

    switch (frame[0]) {
    case ESB_LINK_FRAME_CHALLENGE:
        return periph_rx_challenge(p, frame, len);

    case ESB_LINK_FRAME_NAK:
        if (len != ESB_LINK_NAK_LEN) {
            return ESB_LINK_ERR_FORMAT;
        }
        if (p->state != ESB_LINK_PERIPH_ESTABLISHED) {
            return ESB_LINK_CONTROL;
        }
        /* Only if the central really failed to authenticate what we sent
         * in this session (not a forgery, not the answer to a packet that
         * somebody else sent or altered, not one of an earlier session). */
        if (!periph_nak_is_ours(p, frame)) {
            return ESB_LINK_ERR_AUTH;
        }
        esb_link_periph_reset(p);
        return ESB_LINK_NEED_SESSION;

    case ESB_LINK_FRAME_DATA:
        if (p->state != ESB_LINK_PERIPH_ESTABLISHED) {
            return ESB_LINK_ERR_NO_SESSION;
        }
        ret = session_open(&p->s, p->keys->tag_len, DIR_C2P, frame, len, out, out_cap, out_len,
                           &ctr);
        if (ret != 0) {
            return ret;
        }
        if (ctr <= p->s.rx_ctr) {
            memset(out, 0, *out_len);
            *out_len = 0;
            return ESB_LINK_ERR_REPLAY;
        }
        p->s.rx_ctr = ctr;
        return ESB_LINK_DATA;

    default:
        return ESB_LINK_ERR_FORMAT;
    }
}

/* ---- central ---- */

void esb_link_central_init(struct esb_link_central *c, const struct esb_link_keys *keys,
                           struct esb_link_rng *rng) {
    memset(c, 0, sizeof(*c));
    c->keys = keys;
    c->rng = rng;
}

void esb_link_peer_init(struct esb_link_peer *peer) { memset(peer, 0, sizeof(*peer)); }

static int central_rx_hello(struct esb_link_central *c, struct esb_link_peer *peer,
                            uint32_t now_ms, const uint8_t *frame, size_t len, uint8_t *reply,
                            size_t *reply_len) {
    const uint8_t *np = &frame[1];
    uint8_t mac[ESB_LINK_MAC_LEN];

    if (len != ESB_LINK_HELLO_LEN) {
        return ESB_LINK_ERR_FORMAT;
    }

    hello_mac(c->keys, np, mac);
    if (esb_ct_memcmp(mac, &frame[1 + ESB_LINK_NONCE_LEN], ESB_LINK_MAC_LEN) != 0) {
        return ESB_LINK_ERR_AUTH;
    }

    if (peer->pend.valid && memcmp(peer->pend.np, np, ESB_LINK_NONCE_LEN) == 0) {
        /* The peripheral repeats its HELLO to collect our answer (an ACK
         * payload only goes out with the ACK of the *next* packet). Same
         * handshake, same answer - but only now and then: usually the first
         * one is still waiting to be picked up by this very packet. */
        if (peer->chal_sent &&
            (uint32_t)(now_ms - peer->last_chal_ms) < ESB_LINK_CHALLENGE_REPEAT_MS) {
            return ESB_LINK_CONTROL;
        }
    } else if (peer->pend.valid && (uint32_t)(now_ms - peer->pend_ms) < ESB_LINK_PENDING_HOLD_MS) {
        /* Another handshake has just been answered. Let that one finish: if
         * this HELLO is real, it is repeated soon. */
        return ESB_LINK_CONTROL;
    } else {
        /* New handshake: new Nc, hence a new session key. The established
         * session (if any) stays in use until the peripheral proves with a
         * data frame that it has the new one: a HELLO may be a replay. */
        uint8_t nc[ESB_LINK_NONCE_LEN];

        esb_link_rng_get(c->rng, nc, sizeof(nc));
        session_start(c->keys, &peer->pend, np, nc, 0);
        peer->pend_ms = now_ms;
    }

    reply[0] = ESB_LINK_FRAME_CHALLENGE;
    memcpy(&reply[1], peer->pend.nc, ESB_LINK_NONCE_LEN);
    challenge_mac(c->keys, peer->pend.np, peer->pend.nc, &reply[1 + ESB_LINK_NONCE_LEN]);
    *reply_len = ESB_LINK_CHALLENGE_LEN;

    peer->chal_sent = true;
    peer->last_chal_ms = now_ms;

    return ESB_LINK_CONTROL;
}

static int central_rx_data(struct esb_link_central *c, struct esb_link_peer *peer, uint32_t now_ms,
                           const uint8_t *frame, size_t len, uint8_t *out, size_t out_cap,
                           size_t *out_len, uint8_t *reply, size_t *reply_len) {
    uint8_t tag_len = c->keys->tag_len;
    uint32_t ctr;
    int ret;

    ret = session_open(&peer->cur, tag_len, DIR_P2C, frame, len, out, out_cap, out_len, &ctr);
    if (ret == ESB_LINK_ERR_FORMAT || ret == ESB_LINK_ERR_SIZE) {
        return ret;
    }

    if (ret == 0) {
        if (ctr <= peer->cur.rx_ctr) {
            /* Authentic but old: an application level retry after a lost
             * ACK, or a replay. Either way it has been handled before. */
            memset(out, 0, *out_len);
            *out_len = 0;
            return ESB_LINK_ERR_REPLAY;
        }
        peer->cur.rx_ctr = ctr;
        return ESB_LINK_DATA;
    }

    /* Not of the established session. First data of the one being set up? */
    ret = session_open(&peer->pend, tag_len, DIR_P2C, frame, len, out, out_cap, out_len, &ctr);
    if (ret == 0) {
        unsigned int lock;

        peer->pend.rx_ctr = ctr;
        peer->pend.gen = next_gen(&c->gen_counter);

        lock = ESB_CRYPTO_LOCK();
        peer->cur = peer->pend;
        ESB_CRYPTO_UNLOCK(lock);

        memset(&peer->pend, 0, sizeof(peer->pend));
        peer->chal_sent = false;

        return ESB_LINK_DATA;
    }

    /* Unknown session (we have been reset, or the peripheral missed that we
     * dropped it), wrong key or forgery: tell the peripheral to start over. */
    if (!peer->nak_sent || (uint32_t)(now_ms - peer->last_nak_ms) >= ESB_LINK_NAK_INTERVAL_MS) {
        reply[0] = ESB_LINK_FRAME_NAK;
        nak_mac(c->keys, frame, len, &reply[1]);
        *reply_len = ESB_LINK_NAK_LEN;
        peer->nak_sent = true;
        peer->last_nak_ms = now_ms;
    }

    return ESB_LINK_ERR_AUTH;
}

int esb_link_central_rx(struct esb_link_central *c, struct esb_link_peer *peer, uint32_t now_ms,
                        const uint8_t *frame, size_t len, uint8_t *out, size_t out_cap,
                        size_t *out_len, uint8_t *reply, size_t *reply_len) {
    *out_len = 0;
    *reply_len = 0;

    if (len < 1) {
        return ESB_LINK_ERR_FORMAT;
    }

    switch (frame[0]) {
    case ESB_LINK_FRAME_HELLO:
        return central_rx_hello(c, peer, now_ms, frame, len, reply, reply_len);
    case ESB_LINK_FRAME_DATA:
        return central_rx_data(c, peer, now_ms, frame, len, out, out_cap, out_len, reply,
                               reply_len);
    default:
        return ESB_LINK_ERR_FORMAT;
    }
}

int esb_link_central_seal(struct esb_link_central *c, struct esb_link_peer *peer,
                          const uint8_t *in, size_t len, uint8_t *out, size_t out_cap,
                          size_t *out_len) {
    return session_seal(&peer->cur, c->keys->tag_len, DIR_C2P, in, len, out, out_cap, out_len,
                        NULL);
}
