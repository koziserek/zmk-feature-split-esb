/*
 * Copyright (c) 2025 The ZMK Contributors
 *
 * SPDX-License-Identifier: MIT
 */

#pragma once

#include <zephyr/sys/ring_buffer.h>
#include <zephyr/device.h>

#include <zmk/split/transport/types.h>
#include "app_esb.h"

#if IS_ENABLED(CONFIG_ZMK_SPLIT_ESB_ENCRYPTION)
#include "esb_crypto.h"
#endif

#define ZMK_SPLIT_ESB_ENVELOPE_MAGIC_PREFIX "ZmKe"

struct esb_msg_prefix {
    uint8_t magic_prefix[sizeof(ZMK_SPLIT_ESB_ENVELOPE_MAGIC_PREFIX) - 1];
    uint8_t payload_size;
} __packed;

struct esb_command_payload {
    uint8_t source;
    struct zmk_split_transport_central_command cmd;
} __packed;

struct esb_command_envelope {
    struct esb_msg_prefix prefix;
    struct esb_command_payload payload;
} __packed;

struct esb_event_payload {
    uint8_t source;
    struct zmk_split_transport_peripheral_event event;
} __packed;

struct esb_event_envelope {
    struct esb_msg_prefix prefix;
    struct esb_event_payload payload;
} __packed;

#if IS_ENABLED(CONFIG_ZMK_SPLIT_ESB_MSG_POSTFIX_CRC)
struct esb_msg_postfix {
    uint32_t crc;
} __packed;
#endif

#if IS_ENABLED(CONFIG_ZMK_SPLIT_ESB_KEY_STATE_SYNC)
/*
 * Key state message (peripheral -> central), private to this transport.
 *
 * Instead of an edge ("position N went down/up", which leaves a key stuck on
 * the central for good if a single packet is lost, duplicated or reordered),
 * key changes are sent as a level: the complete bitmap of the keys the
 * peripheral currently holds, plus a sequence number.
 *  - seq:    incremented per message (app level retries of the same message
 *            keep it), so the central can drop duplicates and stale packets.
 *  - bitmap: bit N set <=> key position N is held on this peripheral. The
 *            central diffs it against what it believes is held and raises the
 *            missing press/release events, so any later message repairs
 *            whatever an earlier lost one left behind.
 *  - position/pressed: the key change that triggered the message, or
 *            ZMK_SPLIT_ESB_KEY_STATE_NO_POSITION for a periodic resync.
 *
 * `type` sits at the same offset as esb_event_payload.event.type and uses a
 * value outside of enum zmk_split_transport_peripheral_event_type (small
 * enough to fit even a 1 byte enum) to tell the two envelopes apart.
 */
#define ZMK_SPLIT_ESB_EVENT_TYPE_KEY_STATE 0x7F
#define ZMK_SPLIT_ESB_KEY_STATE_NO_POSITION 0xFF
#define ZMK_SPLIT_ESB_KEY_STATE_BITMAP_LEN ((CONFIG_ZMK_SPLIT_ESB_AUTO_HEAL_KEY_POS_MAX + 7) / 8)

struct esb_key_state_payload {
    uint8_t source;
    enum zmk_split_transport_peripheral_event_type type;
    uint16_t seq;
    uint8_t position;
    uint8_t pressed;
    uint8_t bitmap[ZMK_SPLIT_ESB_KEY_STATE_BITMAP_LEN];
} __packed;

struct esb_key_state_envelope {
    struct esb_msg_prefix prefix;
    struct esb_key_state_payload payload;
} __packed;

BUILD_ASSERT(CONFIG_ZMK_SPLIT_ESB_AUTO_HEAL_KEY_POS_MAX > 0 &&
                 CONFIG_ZMK_SPLIT_ESB_AUTO_HEAL_KEY_POS_MAX <= ZMK_SPLIT_ESB_KEY_STATE_NO_POSITION,
             "CONFIG_ZMK_SPLIT_ESB_AUTO_HEAL_KEY_POS_MAX must be in 1..255");
BUILD_ASSERT(sizeof(struct esb_key_state_envelope)
#if IS_ENABLED(CONFIG_ZMK_SPLIT_ESB_MSG_POSTFIX_CRC)
                     + sizeof(uint32_t)
#endif
                 <= CONFIG_ESB_MAX_PAYLOAD_LENGTH,
             "Key state bitmap does not fit one ESB payload: lower "
             "CONFIG_ZMK_SPLIT_ESB_AUTO_HEAL_KEY_POS_MAX or disable "
             "CONFIG_ZMK_SPLIT_ESB_KEY_STATE_SYNC");
#endif /* IS_ENABLED(CONFIG_ZMK_SPLIT_ESB_KEY_STATE_SYNC) */

struct esb_msg_meta {
    uint16_t msg_id;
    uint8_t max_retry;
} __packed;

#if IS_ENABLED(CONFIG_ZMK_SPLIT_ESB_MSG_POSTFIX_CRC)
#define ESB_MSG_EXTRA_SIZE (sizeof(struct esb_msg_prefix) + sizeof(struct esb_msg_postfix) + sizeof(struct esb_msg_meta))
#else
#define ESB_MSG_EXTRA_SIZE (sizeof(struct esb_msg_prefix) + sizeof(struct esb_msg_meta))
#endif

typedef void (*zmk_split_esb_process_rx_callback_t)(uint8_t pipe);

struct zmk_split_esb_state {
    uint8_t tx_pipe;
    zmk_split_esb_process_rx_callback_t process_rx_callback;
    struct ring_buf *tx_buf;
    struct ring_buf *rx_bufs;
};

void zmk_split_esb_tx(struct zmk_split_esb_state *state);

void zmk_split_esb_cb(app_esb_event_t *event, struct zmk_split_esb_state *state);

/*
 * Fetch the next message received on `pipe` (rx_buf is the RX ring buffer of
 * that pipe) as an envelope: prefix + payload.
 */
int zmk_split_esb_get_item(uint8_t pipe, struct ring_buf *rx_buf, uint8_t *env, size_t env_size);

#if IS_ENABLED(CONFIG_ZMK_SPLIT_ESB_ENCRYPTION)
/*
 * With CONFIG_ZMK_SPLIT_ESB_ENCRYPTION the format on air is different:
 *
 *   plain:      magic prefix (4) | payload size (1) | payload | crc32 (4)
 *   encrypted:  frame type (1) | counter (4) | AES-CCM(payload) | tag
 *
 * The magic prefix and the CRC are not sent (the tag does their job, far
 * better), which makes up for most of the overhead. Everything above this
 * layer still sees the same envelopes: the prefix is stripped before sealing
 * and put back after a frame has been authenticated and decrypted.
 *
 * The RX ring buffers hold the received frames as they came, each preceded
 * by a length byte; they are decrypted when they are fetched
 * (zmk_split_esb_get_item(), system workqueue).
 */
#define ZMK_SPLIT_ESB_RX_PENDING(rx_buf) (!ring_buf_is_empty(rx_buf))

BUILD_ASSERT(sizeof(struct esb_event_payload) + ZMK_SPLIT_ESB_CRYPTO_OVERHEAD <=
                 CONFIG_ESB_MAX_PAYLOAD_LENGTH,
             "Encrypted peripheral events do not fit one ESB payload: raise "
             "CONFIG_ESB_MAX_PAYLOAD_LENGTH or lower CONFIG_ZMK_SPLIT_ESB_ENCRYPTION_TAG_LEN");
BUILD_ASSERT(sizeof(struct esb_command_payload) + ZMK_SPLIT_ESB_CRYPTO_OVERHEAD <=
                 CONFIG_ESB_MAX_PAYLOAD_LENGTH,
             "Encrypted central commands do not fit one ESB payload: raise "
             "CONFIG_ESB_MAX_PAYLOAD_LENGTH or lower CONFIG_ZMK_SPLIT_ESB_ENCRYPTION_TAG_LEN");
#if IS_ENABLED(CONFIG_ZMK_SPLIT_ESB_KEY_STATE_SYNC)
BUILD_ASSERT(sizeof(struct esb_key_state_payload) + ZMK_SPLIT_ESB_CRYPTO_OVERHEAD <=
                 CONFIG_ESB_MAX_PAYLOAD_LENGTH,
             "Encrypted key state does not fit one ESB payload: raise "
             "CONFIG_ESB_MAX_PAYLOAD_LENGTH or lower CONFIG_ZMK_SPLIT_ESB_AUTO_HEAL_KEY_POS_MAX");
#endif
#else
#define ZMK_SPLIT_ESB_RX_PENDING(rx_buf) (ring_buf_size_get(rx_buf) > ESB_MSG_EXTRA_SIZE)
#endif /* IS_ENABLED(CONFIG_ZMK_SPLIT_ESB_ENCRYPTION) */
