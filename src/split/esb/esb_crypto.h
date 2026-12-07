/*
 * Copyright (c) 2026 The ZMK Contributors
 *
 * SPDX-License-Identifier: MIT
 */

#pragma once

#include <zephyr/kernel.h>

#include "crypto/link.h"

/*
 * Glue between the ESB split transport and the link security layer in
 * crypto/ (see crypto/link.h for the protocol).
 *
 *  - TX: app_esb.c seals every payload right before it is handed to the ESB
 *    stack (zmk_split_esb_crypto_seal()), so what waits in the TX queue is
 *    still plaintext and survives a change of the session.
 *  - RX: common.c hands every received ESB payload to
 *    zmk_split_esb_crypto_rx() (system workqueue), which either returns the
 *    plaintext of a data frame or consumes a handshake frame.
 *  - A peripheral without a session holds its data back and runs the
 *    handshake (HELLO frames are sent ahead of the TX queue).
 */

/* Bytes a data frame is longer than its plaintext */
#define ZMK_SPLIT_ESB_CRYPTO_OVERHEAD                                                              \
    ESB_LINK_DATA_OVERHEAD(CONFIG_ZMK_SPLIT_ESB_ENCRYPTION_TAG_LEN)

/* Must be called before the radio is started. Never fails the boot: without
 * a usable key / AES / random source the link stays closed. */
int zmk_split_esb_crypto_init(void);

/*
 * Encrypt one payload for the peer on `pipe`. Call with interrupts locked.
 *  0          out / out_len hold the frame to send
 *  -ENOTCONN  no session (yet). A peripheral has started the handshake and
 *             calls zmk_split_esb_kick_tx() when it is done: keep the payload.
 *  other      can not be sent, drop the payload
 */
int zmk_split_esb_crypto_seal(uint8_t pipe, const uint8_t *in, size_t len, uint8_t *out,
                              size_t out_cap, size_t *out_len, struct esb_link_seal_memo *memo);

/*
 * Handle one received ESB payload (thread context, system workqueue only).
 * Returns 0 if it was a valid data frame (plaintext in out), -EAGAIN if it
 * was consumed (handshake) or rejected.
 */
int zmk_split_esb_crypto_rx(uint8_t pipe, const uint8_t *frame, size_t len, uint8_t *out,
                            size_t out_cap, size_t *out_len);

#if IS_ENABLED(CONFIG_ZMK_SPLIT_ROLE_CENTRAL)

/* Changes whenever the peripheral on `pipe` has a new session (0: none yet) */
uint32_t zmk_split_esb_crypto_session_id(uint8_t pipe);

#else

/* Make sure a session gets established (no-op if there is one or a handshake
 * is running). May be called from interrupts. */
void zmk_split_esb_crypto_request_session(void);

/* Result of the transmission of a frame given to zmk_split_esb_send_ctrl().
 * Called by app_esb.c from the ESB event interrupt. */
void zmk_split_esb_crypto_ctrl_tx_done(bool success);

/* Implemented by peripheral.c: queue the current state of this peripheral
 * (key state) for the central, which has missed what was sent recently.
 * Called on the system workqueue
 *  - when the central turns out to have lost the session, after the TX queue
 *    has been emptied: the queued state then keeps the handshake going (it
 *    is retried as often as that packet may be) and is the first thing the
 *    central gets;
 *  - whenever a session has been established. */
void zmk_split_esb_crypto_resync(void);

#endif /* IS_ENABLED(CONFIG_ZMK_SPLIT_ROLE_CENTRAL) */
