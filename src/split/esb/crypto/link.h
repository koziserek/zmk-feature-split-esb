/*
 * Copyright (c) 2026 The ZMK Contributors
 *
 * SPDX-License-Identifier: MIT
 */

#pragma once

#include "aes.h"
#include "ccm.h"

/*
 * Link security for the ESB split transport: encryption, authentication and
 * replay protection of everything a peripheral (ESB PTX) and the central
 * (ESB PRX, answers in ACK payloads) send to each other.
 *
 * All devices share one 128 bit link key K. It is only ever used to derive
 * five independent sub keys, K_x = AES_K(label_x):
 *   K_hello, K_chal, K_nak  authenticate the handshake frames
 *   K_sess                  derives the session keys
 *   K_rng                   turns one hardware random seed into the nonces
 *
 * Handshake (2 frames, started by the peripheral whenever it has no session):
 *
 *   P -> C  HELLO      Np | AES_K_hello(Np | 0)[0..7]
 *   C -> P  CHALLENGE  Nc | AES_K_chal(Np | Nc)[0..7]
 *
 *   Np: 64 bit nonce, new for every handshake of the peripheral
 *   Nc: 64 bit nonce, new for every HELLO with a new Np the central sees
 *   session key Ks = AES_K_sess(Np | Nc)
 *
 * Data, both directions:
 *
 *   DATA  ctr (32 bit) | AES-CCM_Ks(nonce = direction | ctr, payload) | tag
 *
 *   Each direction counts from 1 within a session. The receiver only accepts
 *   a counter that is higher than the last one it accepted in this session.
 *
 * Why this is replay proof across reboots of either side:
 *  - The central only accepts data under a session key it derived from an Nc
 *    it has just made up itself. Packets recorded in any earlier session
 *    (before a reboot of the central or of the peripheral, or before a
 *    re-key) are under another key and fail authentication; a recorded HELLO
 *    can be replayed, but it only gets a new Nc, to which the recorded data
 *    does not fit.
 *  - The peripheral never encrypts under a key it used before a reboot: Ks
 *    depends on its own fresh Np, so a (key, counter) pair is never reused,
 *    whatever an attacker replays to it.
 *  - The central keeps the established session of a peripheral until a first
 *    valid data packet of a newly negotiated one arrives, so replayed or
 *    forged handshake frames can not cut off a working link.
 *
 * If the central can not authenticate a data packet (it has been reset and
 * lost the session) it answers
 *
 *   C -> P  NAK        CBC-MAC_K_nak(the rejected frame)[0..7]
 *
 * and the peripheral starts a handshake - but only if that is the MAC of one
 * of the last frames it has sent in its current session, unaltered. So a NAK
 * can not be forged, and replaying or garbling packets at the central (which
 * does make it send NAKs) does not make a peripheral give up a session that
 * is fine.
 *
 * Nothing here is thread safe by itself. Calls for one peripheral / one
 * central object must not run concurrently, except that the seal functions
 * may interrupt the rx functions (they are meant to be called with
 * interrupts locked, from the transmit path).
 */

#define ESB_LINK_KEY_LEN 16
#define ESB_LINK_NONCE_LEN 8
#define ESB_LINK_MAC_LEN 8

/* First byte of every frame */
#define ESB_LINK_FRAME_HELLO 0xE1
#define ESB_LINK_FRAME_CHALLENGE 0xE2
#define ESB_LINK_FRAME_NAK 0xE3
#define ESB_LINK_FRAME_DATA 0xE4

#define ESB_LINK_HELLO_LEN (1 + ESB_LINK_NONCE_LEN + ESB_LINK_MAC_LEN)
#define ESB_LINK_CHALLENGE_LEN (1 + ESB_LINK_NONCE_LEN + ESB_LINK_MAC_LEN)
#define ESB_LINK_NAK_LEN (1 + ESB_LINK_MAC_LEN)
#define ESB_LINK_CTRL_MAX_LEN ESB_LINK_HELLO_LEN

/* DATA frame: type | ctr (4, big endian) | ciphertext | tag */
#define ESB_LINK_DATA_HDR_LEN 5
#define ESB_LINK_DATA_OVERHEAD(tag_len) ((size_t)ESB_LINK_DATA_HDR_LEN + (size_t)(tag_len))

#define ESB_LINK_CTR_MAX 0xFFFFFFFFu

/* The central answers a repeated HELLO (the peripheral polls for the
 * CHALLENGE) at most this often, and sends a NAK at most this often. */
#define ESB_LINK_CHALLENGE_REPEAT_MS 10
#define ESB_LINK_NAK_INTERVAL_MS 5
/* A handshake the central has just answered is not pushed aside by another
 * HELLO (a replayed one, most likely) for this long: time to complete it. */
#define ESB_LINK_PENDING_HOLD_MS 15

/* The peripheral remembers this many of the frames it sent last, each up to
 * this long, to recognize the NAK for one of them. */
#define ESB_LINK_SENT_FRAMES 8
#define ESB_LINK_SENT_FRAME_MAX 64

enum esb_link_result {
    /* A data frame was accepted, its payload is in out */
    ESB_LINK_DATA = 0,
    /* A handshake frame was consumed, nothing else to do */
    ESB_LINK_CONTROL = 1,
    /* Peripheral: a session has just been established */
    ESB_LINK_ESTABLISHED = 2,
    /* Peripheral: the central does not know our session, start a handshake */
    ESB_LINK_NEED_SESSION = 3,

    ESB_LINK_ERR_FORMAT = -1,     /* not a frame of this protocol */
    ESB_LINK_ERR_AUTH = -2,       /* wrong key, forged or corrupted */
    ESB_LINK_ERR_REPLAY = -3,     /* authentic, but seen before */
    ESB_LINK_ERR_NO_SESSION = -4, /* no session (yet) */
    ESB_LINK_ERR_SIZE = -5,       /* does not fit */
};

struct esb_link_keys {
    struct esb_aes_key hello;
    struct esb_aes_key chal;
    struct esb_aes_key nak;
    struct esb_aes_key sess;
    struct esb_aes_key rng;
    uint8_t tag_len;
};

/* tag_len: length of the CCM tag of data frames: 4, 6, 8, ... 16 */
int esb_link_keys_init(struct esb_link_keys *keys, const uint8_t key[ESB_LINK_KEY_LEN],
                       uint8_t tag_len);

/* Nonce generator: AES-CTR under K_rng, starting at a hardware random seed */
struct esb_link_rng {
    const struct esb_link_keys *keys;
    uint8_t v[ESB_AES_BLOCK_LEN];
};

void esb_link_rng_init(struct esb_link_rng *rng, const struct esb_link_keys *keys,
                       const uint8_t seed[ESB_AES_BLOCK_LEN]);
void esb_link_rng_get(struct esb_link_rng *rng, uint8_t *out, size_t len);

struct esb_link_session {
    bool valid;
    uint32_t gen;    /* unique (per device and boot) id of this session, never 0 */
    uint32_t tx_ctr; /* last counter used for sending */
    uint32_t rx_ctr; /* last counter accepted */
    uint8_t np[ESB_LINK_NONCE_LEN];
    uint8_t nc[ESB_LINK_NONCE_LEN];
    struct esb_aes_key key;
};

/*
 * Remembers the counter a message was sealed with, so that an application
 * level retry of the very same message is sent as the very same frame (the
 * receiver then drops it as a replay if the first copy did arrive) as long
 * as the session has not changed. Zero it for every new message.
 */
struct esb_link_seal_memo {
    uint32_t gen;
    uint32_t ctr;
};

/* ---- peripheral ---- */

enum esb_link_periph_state {
    ESB_LINK_PERIPH_IDLE = 0,
    ESB_LINK_PERIPH_WAIT_CHALLENGE,
    ESB_LINK_PERIPH_ESTABLISHED,
};

struct esb_link_periph {
    const struct esb_link_keys *keys;
    struct esb_link_rng *rng;
    enum esb_link_periph_state state;
    uint32_t gen_counter;
    uint8_t np[ESB_LINK_NONCE_LEN];
    struct esb_link_session s;
    /* The last data frames sent in the current session (ring) */
    struct {
        uint8_t len; /* 0: empty */
        uint8_t frame[ESB_LINK_SENT_FRAME_MAX];
    } sent[ESB_LINK_SENT_FRAMES];
    uint8_t sent_next;
};

void esb_link_periph_init(struct esb_link_periph *p, const struct esb_link_keys *keys,
                          struct esb_link_rng *rng);

/*
 * Write a HELLO frame (ESB_LINK_HELLO_LEN bytes) and return its length.
 * fresh: start a new handshake (drops the session, new Np). Otherwise the
 * HELLO of the handshake in progress is repeated, to poll for the CHALLENGE.
 */
size_t esb_link_periph_hello(struct esb_link_periph *p, uint8_t *frame, bool fresh);

/* Drop the session and any handshake in progress */
void esb_link_periph_reset(struct esb_link_periph *p);

/* out needs room for len + ESB_LINK_DATA_OVERHEAD(tag_len). memo may be NULL.
 * Returns 0, ESB_LINK_ERR_NO_SESSION or ESB_LINK_ERR_SIZE. */
int esb_link_periph_seal(struct esb_link_periph *p, const uint8_t *in, size_t len, uint8_t *out,
                         size_t out_cap, size_t *out_len, struct esb_link_seal_memo *memo);

/* Handle a frame received from the central (ACK payload) */
int esb_link_periph_rx(struct esb_link_periph *p, const uint8_t *frame, size_t len, uint8_t *out,
                       size_t out_cap, size_t *out_len);

/* ---- central ---- */

/* What the central knows about one peripheral (one ESB pipe) */
struct esb_link_peer {
    struct esb_link_session cur;  /* established */
    struct esb_link_session pend; /* CHALLENGE sent, no data seen yet */
    bool chal_sent;
    bool nak_sent;
    uint32_t pend_ms; /* when pend was created */
    uint32_t last_chal_ms;
    uint32_t last_nak_ms;
};

struct esb_link_central {
    const struct esb_link_keys *keys;
    struct esb_link_rng *rng;
    uint32_t gen_counter;
};

void esb_link_central_init(struct esb_link_central *c, const struct esb_link_keys *keys,
                           struct esb_link_rng *rng);
void esb_link_peer_init(struct esb_link_peer *peer);

/*
 * Handle a frame received from a peripheral.
 * If *reply_len is not 0 on return (whatever the result), reply holds a frame
 * (at most ESB_LINK_CTRL_MAX_LEN bytes) that is to be sent to the peripheral.
 * A change of peer->cur.gen tells that the peripheral has a new session.
 */
int esb_link_central_rx(struct esb_link_central *c, struct esb_link_peer *peer, uint32_t now_ms,
                        const uint8_t *frame, size_t len, uint8_t *out, size_t out_cap,
                        size_t *out_len, uint8_t *reply, size_t *reply_len);

int esb_link_central_seal(struct esb_link_central *c, struct esb_link_peer *peer,
                          const uint8_t *in, size_t len, uint8_t *out, size_t out_cap,
                          size_t *out_len);
