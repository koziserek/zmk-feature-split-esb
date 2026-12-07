/*
 * Copyright (c) 2025 The ZMK Contributors
 *
 * SPDX-License-Identifier: MIT
 */

#include "common.h"
#include "app_esb.h"

#include <zephyr/sys/crc.h>
#include <zephyr/drivers/uart.h>
#include <zephyr/drivers/gpio.h>
#include <zephyr/logging/log.h>

LOG_MODULE_DECLARE(zmk, CONFIG_ZMK_SPLIT_ESB_LOG_LEVEL);

void zmk_split_esb_tx(struct zmk_split_esb_state *state) {
    // What follows the envelope of every message in the TX ring buffer
    const size_t trailer_len = sizeof(struct esb_msg_meta)
#if IS_ENABLED(CONFIG_ZMK_SPLIT_ESB_MSG_POSTFIX_CRC)
                               + sizeof(struct esb_msg_postfix)
#endif
        ;

    // Hand over exactly one framed message (prefix + payload [+ crc] + meta)
    // per ESB payload. This used to take *everything* in the ring buffer as
    // one message, which glued messages together (with the meta of the first
    // one in the middle, so the central dropped the rest) or cut them short
    // whenever this ran between the writes of a message. It is called from
    // threads and from the ESB event interrupt, hence the irq_lock around the
    // ring buffer access.
    while (true) {
        uint8_t buf[CONFIG_ESB_MAX_PAYLOAD_LENGTH + sizeof(struct esb_msg_meta)];
        struct esb_msg_prefix prefix;

        unsigned int key = irq_lock();

        if (ring_buf_size_get(state->tx_buf) < sizeof(prefix) + trailer_len) {
            // Empty, or a message is still being written (its writer calls us)
            irq_unlock(key);
            return;
        }

        ring_buf_peek(state->tx_buf, (uint8_t *)&prefix, sizeof(prefix));
        size_t msg_len = sizeof(prefix) + prefix.payload_size + trailer_len;

        if (memcmp(&prefix.magic_prefix, &ZMK_SPLIT_ESB_ENVELOPE_MAGIC_PREFIX,
                   sizeof(prefix.magic_prefix)) != 0 ||
            msg_len > sizeof(buf)) {
            ring_buf_reset(state->tx_buf);
            irq_unlock(key);
            LOG_WRN("TX buffer out of sync, resetting");
            return;
        }

        if (ring_buf_size_get(state->tx_buf) < msg_len) {
            // Message is still being written (its writer calls us when done)
            irq_unlock(key);
            return;
        }

        ring_buf_get(state->tx_buf, buf, msg_len);

        irq_unlock(key);

        size_t meta_offset = msg_len - sizeof(struct esb_msg_meta);
        struct esb_msg_meta meta;
        memcpy(&meta, &buf[meta_offset], sizeof(meta));

        app_esb_data_t tx_data = {
            .pipe = state->tx_pipe,
#if IS_ENABLED(CONFIG_ZMK_SPLIT_ESB_ENCRYPTION)
            // Only the payload is sealed and sent (see common.h)
            .data = buf + sizeof(struct esb_msg_prefix),
            .len = prefix.payload_size,
#else
            .data = buf,
            .len = meta_offset,
#endif
            .msg_id = meta.msg_id,
            .max_retry = meta.max_retry
        };
        zmk_split_esb_send(&tx_data); // callback > zmk_split_esb_cb()
    }
}

static K_SEM_DEFINE(esb_cb_sem, 1, 1);

void zmk_split_esb_cb(app_esb_event_t *event, struct zmk_split_esb_state *state) {
    switch(event->evt_type) {
        case APP_ESB_EVT_TX_SUCCESS:
            // LOG_DBG("ESB TX sent");
            if (!ring_buf_is_empty(state->tx_buf)) {
                zmk_split_esb_tx(state);
            }
            break;
        case APP_ESB_EVT_TX_FAIL:
            // LOG_WRN("ESB TX failed");
            if (!ring_buf_is_empty(state->tx_buf)) {
                zmk_split_esb_tx(state);
            }
            break;
        case APP_ESB_EVT_RX:
            // LOG_DBG("ESB RX received: {%d} %d", event->pipe, event->data_length);

            struct ring_buf *rx_buf = &state->rx_bufs[event->pipe];

#if IS_ENABLED(CONFIG_ZMK_SPLIT_ESB_ENCRYPTION)
            // Store the frame as it is, with its length in front. It is
            // authenticated and decrypted in zmk_split_esb_get_item().
            if (!event->data_length || event->data_length > CONFIG_ESB_MAX_PAYLOAD_LENGTH) {
                break;
            }
            if (ring_buf_space_get(rx_buf) < event->data_length + 1) {
                LOG_WRN("No room to receive (have %d but only space for %d/%d)",
                        event->data_length + 1, ring_buf_space_get(rx_buf),
                        ring_buf_capacity_get(rx_buf));
                break;
            }
            uint8_t frame_len = event->data_length;
            ring_buf_put(rx_buf, &frame_len, 1);
            ring_buf_put(rx_buf, event->buf, frame_len);
            if (state->process_rx_callback) {
                state->process_rx_callback(event->pipe);
            }
#else
            if (ring_buf_space_get(rx_buf) < event->data_length) {
                LOG_WRN("No room to receive (have %d but only space for %d/%d)",
                        event->data_length, ring_buf_space_get(rx_buf), 
                        ring_buf_capacity_get(rx_buf));
                break;
            }

            size_t received = ring_buf_put(rx_buf, event->buf, event->data_length);
            if (received < event->data_length) {
                LOG_ERR("RX overrun! %d < %d", received, event->data_length);
                break;
            }

            // LOG_DBG("RX + %3d and now buffer is %3d", received, ring_buf_size_get(&rx_buf));
            if (state->process_rx_callback) {
                state->process_rx_callback(event->pipe);
            }
#endif /* IS_ENABLED(CONFIG_ZMK_SPLIT_ESB_ENCRYPTION) */

            break;
        default:
            LOG_ERR("Unknown APP ESB event!");
            break;
    }
}

#if IS_ENABLED(CONFIG_ZMK_SPLIT_ESB_ENCRYPTION)

int zmk_split_esb_get_item(uint8_t pipe, struct ring_buf *rx_buf, uint8_t *env, size_t env_size) {
    struct esb_msg_prefix prefix = {.magic_prefix = ZMK_SPLIT_ESB_ENVELOPE_MAGIC_PREFIX};

    if (env_size < sizeof(prefix)) {
        return -EINVAL;
    }

    while (!ring_buf_is_empty(rx_buf)) {
        uint8_t frame[CONFIG_ESB_MAX_PAYLOAD_LENGTH];
        uint8_t frame_len = 0;
        size_t payload_len = 0;

        // Length and frame are put in one go by zmk_split_esb_cb() (ESB event
        // interrupt), so a frame is never there in part.
        ring_buf_get(rx_buf, &frame_len, 1);
        if (!frame_len || frame_len > sizeof(frame) ||
            ring_buf_get(rx_buf, frame, frame_len) != frame_len) {
            LOG_WRN("RX buffer out of sync, resetting");
            ring_buf_reset(rx_buf);
            return -EAGAIN;
        }

        // Handshake frames are consumed in there; frames that are not
        // authentic or repeated are dropped.
        memset(env, 0, env_size);
        if (zmk_split_esb_crypto_rx(pipe, frame, frame_len, env + sizeof(prefix),
                                    MIN(env_size - sizeof(prefix), UINT8_MAX),
                                    &payload_len) != 0) {
            continue;
        }

        prefix.payload_size = payload_len;
        memcpy(env, &prefix, sizeof(prefix));
        return 0;
    }

    return -EAGAIN;
}

#else

int zmk_split_esb_get_item(uint8_t pipe, struct ring_buf *rx_buf, uint8_t *env, size_t env_size) {
    ARG_UNUSED(pipe);
    // RX buffer only has prefix + postfix
    while (ring_buf_size_get(rx_buf) > (sizeof(struct esb_msg_prefix) 
#if IS_ENABLED(CONFIG_ZMK_SPLIT_ESB_MSG_POSTFIX_CRC)
            + sizeof(struct esb_msg_postfix)
#endif
    )) {
        struct esb_msg_prefix prefix;

        __ASSERT_EVAL(
            (void)ring_buf_peek(rx_buf, (uint8_t *)&prefix, sizeof(prefix)),
            uint32_t peek_read = ring_buf_peek(rx_buf, (uint8_t *)&prefix, sizeof(prefix)),
            peek_read == sizeof(prefix), "Somehow read less than we expect from the RX buffer");

        if (memcmp(&prefix.magic_prefix, &ZMK_SPLIT_ESB_ENVELOPE_MAGIC_PREFIX,
                   sizeof(prefix.magic_prefix)) != 0) {
            LOG_WRN("Multiple prefix mismatches, resetting buffer");
            ring_buf_reset(rx_buf);

            // // LOG_WRN("Prefix mismatch, skipping 1 byte to realign");
            // // Drop a single byte to let the stream re-align
            // uint8_t dummy;
            // ring_buf_get(rx_buf, &dummy, 1);

            return -EINVAL;
        }

        size_t payload_to_read = sizeof(prefix) + prefix.payload_size;

        if (payload_to_read > env_size) {
            LOG_WRN("Invalid message with payload %d bigger than expected max %d", 
                payload_to_read, env_size);
            ring_buf_reset(rx_buf);
            return -EINVAL;
        }

        if (ring_buf_size_get(rx_buf) < (payload_to_read 
#if IS_ENABLED(CONFIG_ZMK_SPLIT_ESB_MSG_POSTFIX_CRC)
            + sizeof(struct esb_msg_postfix)
#endif
        )) {
            return -EAGAIN;
        }

        // Now that prefix matches, read it out so we can read the rest of the payload.
        __ASSERT_EVAL((void)ring_buf_get(rx_buf, env, payload_to_read),
                      uint32_t read = ring_buf_get(rx_buf, env, payload_to_read),
                      read == payload_to_read,
                      "Somehow read less than we expect from the RX buffer");

#if IS_ENABLED(CONFIG_ZMK_SPLIT_ESB_MSG_POSTFIX_CRC)
        struct esb_msg_postfix postfix;
        __ASSERT_EVAL((void)ring_buf_get(rx_buf, (uint8_t *)&postfix, sizeof(postfix)),
                      uint32_t read = ring_buf_get(rx_buf, (uint8_t *)&postfix, sizeof(postfix)),
                      read == sizeof(postfix),
                      "Somehow read less of the postfix than we expect from the RX buffer");

        // LOG_HEXDUMP_DBG(&postfix, sizeof(postfix), "postfix");

        uint32_t crc = crc32_ieee(env, payload_to_read);

        if (crc != postfix.crc) {
            LOG_WRN("Data corruption in received peripheral event, resetting buffer (%d vs %d)",
                    crc, postfix.crc);
            return -EINVAL;
        }
#endif

        return 0;
    }

    return -EAGAIN;
}

#endif /* IS_ENABLED(CONFIG_ZMK_SPLIT_ESB_ENCRYPTION) */
