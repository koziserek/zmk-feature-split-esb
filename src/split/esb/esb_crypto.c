/*
 * Copyright (c) 2026 The ZMK Contributors
 *
 * SPDX-License-Identifier: MIT
 */

#include <zephyr/kernel.h>
#include <zephyr/device.h>
#include <zephyr/sys/atomic.h>
#include <zephyr/logging/log.h>

#if IS_ENABLED(CONFIG_ENTROPY_GENERATOR)
#include <zephyr/drivers/entropy.h>
#else
#include <nrfx.h>
#endif

LOG_MODULE_DECLARE(zmk, CONFIG_ZMK_SPLIT_ESB_LOG_LEVEL);

#include "app_esb.h"
#include "esb_crypto.h"

static struct esb_link_keys keys;
static struct esb_link_rng rng;
/* false: no key / AES broken / no random numbers. Nothing is sent or accepted. */
static bool ready;

/* ---- key ---- */

#if !IS_ENABLED(CONFIG_ZMK_SPLIT_ESB_ENCRYPTION_NO_KEY_COMPILE_TEST)
/* (CMake has checked this already, with a friendlier message) */
BUILD_ASSERT(sizeof(CONFIG_ZMK_SPLIT_ESB_ENCRYPTION_KEY) == 2 * ESB_LINK_KEY_LEN + 1,
             "CONFIG_ZMK_SPLIT_ESB_ENCRYPTION_KEY must be 32 hex digits (128 bit)");
#endif

static int hex_digit(char c) {
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

static int load_key(uint8_t key[ESB_LINK_KEY_LEN]) {
    static const char hex[] = CONFIG_ZMK_SPLIT_ESB_ENCRYPTION_KEY;

    /* A build without a key (CONFIG_ZMK_SPLIT_ESB_ENCRYPTION_NO_KEY_COMPILE_TEST,
     * for CI compile checks) has no way to talk. */
    if (IS_ENABLED(CONFIG_ZMK_SPLIT_ESB_ENCRYPTION_NO_KEY_COMPILE_TEST) ||
        sizeof(hex) != 2 * ESB_LINK_KEY_LEN + 1) {
        return -ENOKEY;
    }

    for (int i = 0; i < ESB_LINK_KEY_LEN; i++) {
        int hi = hex_digit(hex[2 * i]);
        int lo = hex_digit(hex[2 * i + 1]);

        if (hi < 0 || lo < 0) {
            return -EINVAL;
        }
        key[i] = (uint8_t)((hi << 4) | lo);
    }
    return 0;
}

/* ---- hardware random seed ---- */

#if IS_ENABLED(CONFIG_ENTROPY_GENERATOR)

static int hw_random(uint8_t *buf, size_t len) {
    const struct device *dev = DEVICE_DT_GET(DT_CHOSEN(zephyr_entropy));

    if (!device_is_ready(dev)) {
        return -ENODEV;
    }
    return entropy_get_entropy(dev, buf, len);
}

#else

/* Nobody else uses the RNG peripheral when the entropy driver is disabled
 * (it is not one of the peripherals MPSL or ESB claim). Bias corrected
 * bytes take about 120 us each. */
static int hw_random(uint8_t *buf, size_t len) {
    int ret = 0;

    NRF_RNG->CONFIG = RNG_CONFIG_DERCEN_Msk;
    NRF_RNG->EVENTS_VALRDY = 0;
    NRF_RNG->TASKS_START = 1;

    for (size_t i = 0; i < len && ret == 0; i++) {
        uint32_t loops = 1000000;

        while (!NRF_RNG->EVENTS_VALRDY && --loops) {
        }
        if (!loops) {
            ret = -EIO;
        }
        buf[i] = (uint8_t)NRF_RNG->VALUE;
        NRF_RNG->EVENTS_VALRDY = 0;
    }

    NRF_RNG->TASKS_STOP = 1;

    return ret;
}

#endif /* IS_ENABLED(CONFIG_ENTROPY_GENERATOR) */

static int load_seed(uint8_t seed[ESB_AES_BLOCK_LEN]) {
    bool stuck = true;
    int ret = hw_random(seed, ESB_AES_BLOCK_LEN);

    if (ret) {
        return ret;
    }

    for (int i = 1; i < ESB_AES_BLOCK_LEN; i++) {
        stuck = stuck && seed[i] == seed[0];
    }
    return stuck ? -EIO : 0;
}

/* ---- role specific state ---- */

#if IS_ENABLED(CONFIG_ZMK_SPLIT_ROLE_CENTRAL)

static struct esb_link_central central;
static struct esb_link_peer peers[CONFIG_ESB_PIPE_COUNT];

static void role_init(void) {
    esb_link_central_init(&central, &keys, &rng);
    for (int i = 0; i < ARRAY_SIZE(peers); i++) {
        esb_link_peer_init(&peers[i]);
    }
}

#else

static struct esb_link_periph periph;

static const uint8_t tx_pipe = CONFIG_ZMK_SPLIT_ESB_PERIPHERAL_ID % CONFIG_ESB_PIPE_COUNT;

/* The CHALLENGE travels in the ACK payload of the packet *after* the HELLO
 * (the central has to compute it first), so the HELLO is repeated to collect
 * it: every HS_POLL_MS, at most HS_MAX_HELLOS times per handshake. */
#define HS_POLL_MS 2
#define HS_MAX_HELLOS 12
/* If the radio never reports what became of a HELLO (it is switched off) */
#define HS_TX_TIMEOUT_MS 50

static atomic_t hs_active;
static atomic_t hs_tx_failed;
static uint8_t hs_hellos;

static void hs_work_cb(struct k_work *work);

static K_WORK_DELAYABLE_DEFINE(hs_work, hs_work_cb);

static void role_init(void) { esb_link_periph_init(&periph, &keys, &rng); }

/* This handshake is over without a session.
 * purge: also drop everything that waits for one. */
static void hs_fail(const char *why, bool purge) {
    LOG_WRN("ESB link: handshake failed (%s)", why);

    esb_link_periph_reset(&periph);
    if (purge) {
        zmk_split_esb_purge_tx();
    }
    hs_hellos = 0;
    atomic_set(&hs_tx_failed, 0);
    atomic_set(&hs_active, 0);

    /* If something is (still) waiting to be sent, this starts the next
     * handshake right away; otherwise the next thing to send does. */
    zmk_split_esb_kick_tx();
}

static void hs_work_cb(struct k_work *work) {
    uint8_t frame[ESB_LINK_HELLO_LEN];
    size_t len;

    if (!atomic_get(&hs_active)) {
        return;
    }

    if (atomic_cas(&hs_tx_failed, 1, 0)) {
        /* Not even an ACK: the central is off, out of range, or the channel
         * is jammed right now. app_esb.c has counted this as a failed attempt
         * to send the packet that waits at the head of the TX queue, so the
         * queue drains at the same pace as without encryption (a key event
         * survives a short outage, nothing is kept for a long one). */
        hs_fail("no answer from the central", false);
        return;
    }

    if (hs_hellos >= HS_MAX_HELLOS) {
        /* The central is there but does not answer the HELLO: it has another
         * key (or somebody interferes with the handshake). Whatever is queued
         * would be stale by the time this is sorted out. */
        hs_fail("central does not complete it: other key?", true);
        return;
    }

    len = esb_link_periph_hello(&periph, frame, hs_hellos == 0);
    hs_hellos++;

    /* Before the frame is sent: zmk_split_esb_crypto_ctrl_tx_done() moves it */
    k_work_reschedule(&hs_work, K_MSEC(HS_TX_TIMEOUT_MS));

    zmk_split_esb_send_ctrl(tx_pipe, frame, len);
}

void zmk_split_esb_crypto_request_session(void) {
    if (!ready) {
        return;
    }

    if (atomic_cas(&hs_active, 0, 1)) {
        k_work_reschedule(&hs_work, K_NO_WAIT);
    }
}

void zmk_split_esb_crypto_ctrl_tx_done(bool success) {
    if (!atomic_get(&hs_active)) {
        return;
    }

    if (success) {
        /* The central is there. Come back for its answer. */
        k_work_reschedule(&hs_work, K_MSEC(HS_POLL_MS));
    } else {
        atomic_set(&hs_tx_failed, 1);
        k_work_reschedule(&hs_work, K_NO_WAIT);
    }
}

#endif /* IS_ENABLED(CONFIG_ZMK_SPLIT_ROLE_CENTRAL) */

/* ---- init ---- */

int zmk_split_esb_crypto_init(void) {
    uint8_t buf[ESB_AES_BLOCK_LEN];
    int ret;

    ready = false;

    ret = esb_aes_init();
    if (ret) {
        LOG_ERR("ESB link: AES self test failed, link disabled");
        return ret;
    }

    BUILD_ASSERT(sizeof(buf) >= ESB_LINK_KEY_LEN);
    ret = load_key(buf);
    if (ret) {
        LOG_ERR("ESB link: firmware was built without a valid link key, link disabled");
        return ret;
    }
    ret = esb_link_keys_init(&keys, buf, CONFIG_ZMK_SPLIT_ESB_ENCRYPTION_TAG_LEN);
    memset(buf, 0, sizeof(buf));
    if (ret) {
        LOG_ERR("ESB link: bad tag length, link disabled");
        return -EINVAL;
    }

    ret = load_seed(buf);
    if (ret) {
        LOG_ERR("ESB link: no random numbers (%d), link disabled", ret);
        return ret;
    }
    esb_link_rng_init(&rng, &keys, buf);
    memset(buf, 0, sizeof(buf));

    role_init();
    ready = true;

    LOG_INF("ESB link: AES-128-CCM, %d byte tag, %s AES", CONFIG_ZMK_SPLIT_ESB_ENCRYPTION_TAG_LEN,
            esb_aes_is_hw() ? "hardware" : "software");

    return 0;
}

/* ---- TX ---- */

int zmk_split_esb_crypto_seal(uint8_t pipe, const uint8_t *in, size_t len, uint8_t *out,
                              size_t out_cap, size_t *out_len, struct esb_link_seal_memo *memo) {
    int ret;

    if (!ready) {
        return -ENOKEY;
    }

#if IS_ENABLED(CONFIG_ZMK_SPLIT_ROLE_CENTRAL)
    if (pipe >= ARRAY_SIZE(peers)) {
        return -EINVAL;
    }
    ret = esb_link_central_seal(&central, &peers[pipe], in, len, out, out_cap, out_len);
#else
    ARG_UNUSED(pipe);
    ret = esb_link_periph_seal(&periph, in, len, out, out_cap, out_len, memo);
    if (ret == ESB_LINK_ERR_NO_SESSION) {
        zmk_split_esb_crypto_request_session();
    }
#endif

    switch (ret) {
    case 0:
        return 0;
    case ESB_LINK_ERR_NO_SESSION:
        return -ENOTCONN;
    default:
        return -EMSGSIZE;
    }
}

/* ---- RX ---- */

int zmk_split_esb_crypto_rx(uint8_t pipe, const uint8_t *frame, size_t len, uint8_t *out,
                            size_t out_cap, size_t *out_len) {
    int ret;

    *out_len = 0;

    if (!ready) {
        return -EAGAIN;
    }

#if IS_ENABLED(CONFIG_ZMK_SPLIT_ROLE_CENTRAL)
    uint8_t reply[ESB_LINK_CTRL_MAX_LEN];
    size_t reply_len = 0;
    uint32_t session;

    if (pipe >= ARRAY_SIZE(peers)) {
        return -EAGAIN;
    }

    session = peers[pipe].cur.gen;
    ret = esb_link_central_rx(&central, &peers[pipe], k_uptime_get_32(), frame, len, out, out_cap,
                              out_len, reply, &reply_len);

    if (reply_len) {
        zmk_split_esb_send_ctrl(pipe, reply, reply_len);
    }

    if (peers[pipe].cur.gen != session) {
        LOG_INF("ESB link: new session with the peripheral on pipe %d", pipe);
    }

    switch (ret) {
    case ESB_LINK_DATA:
        return 0;
    case ESB_LINK_ERR_AUTH:
        LOG_WRN("ESB link: pipe %d: packet of an unknown session or with a bad tag dropped%s",
                pipe, reply_len ? ", asking for a new session" : "");
        break;
    case ESB_LINK_ERR_REPLAY:
        LOG_DBG("ESB link: pipe %d: repeated packet dropped", pipe);
        break;
    case ESB_LINK_ERR_FORMAT:
    case ESB_LINK_ERR_SIZE:
        LOG_WRN("ESB link: pipe %d: malformed packet (%d bytes) dropped", pipe, (int)len);
        break;
    default:
        break;
    }
#else
    ARG_UNUSED(pipe);

    ret = esb_link_periph_rx(&periph, frame, len, out, out_cap, out_len);

    switch (ret) {
    case ESB_LINK_DATA:
        return 0;
    case ESB_LINK_ESTABLISHED:
        LOG_INF("ESB link: session established (%d HELLO)", hs_hellos);
        hs_hellos = 0;
        atomic_set(&hs_tx_failed, 0);
        atomic_set(&hs_active, 0);
        k_work_cancel_delayable(&hs_work);
        /* Send what was held back, then the current state */
        zmk_split_esb_kick_tx();
        zmk_split_esb_crypto_resync();
        break;
    case ESB_LINK_NEED_SESSION:
        LOG_WRN("ESB link: the central does not know our session, starting a new one");
        /* The central has been reset. What is still queued dates from before
         * it noticed us again (possibly from a long time without the central,
         * which would now be typed all at once); packets sent in the meantime
         * were acknowledged by its radio but rejected. Start from a clean
         * slate: the current state, and what happens from now on. */
        zmk_split_esb_purge_tx();
        zmk_split_esb_crypto_resync();
        zmk_split_esb_crypto_request_session();
        break;
    case ESB_LINK_ERR_AUTH:
    case ESB_LINK_ERR_REPLAY:
    case ESB_LINK_ERR_NO_SESSION:
        LOG_DBG("ESB link: packet from the central dropped (%d)", ret);
        break;
    case ESB_LINK_ERR_FORMAT:
    case ESB_LINK_ERR_SIZE:
        LOG_WRN("ESB link: malformed packet (%d bytes) dropped", (int)len);
        break;
    default:
        break;
    }
#endif

    return -EAGAIN;
}

#if IS_ENABLED(CONFIG_ZMK_SPLIT_ROLE_CENTRAL)

uint32_t zmk_split_esb_crypto_session_id(uint8_t pipe) {
    if (!ready || pipe >= ARRAY_SIZE(peers)) {
        return 0;
    }
    return peers[pipe].cur.gen;
}

#endif
