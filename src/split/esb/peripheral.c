/*
 * Copyright (c) 2025 The ZMK Contributors
 *
 * SPDX-License-Identifier: MIT
 */

#include <zephyr/types.h>
#include <zephyr/init.h>

#include <zephyr/settings/settings.h>
#include <zephyr/sys/crc.h>
#include <zephyr/sys/ring_buffer.h>

#include <zephyr/logging/log.h>

LOG_MODULE_DECLARE(zmk, CONFIG_ZMK_SPLIT_ESB_LOG_LEVEL);

#include <zmk/stdlib.h>
#include <zmk/behavior.h>
#include <zmk/sensors.h>
#include <zmk/split/transport/peripheral.h>
#include <zmk/split/transport/types.h>
#include <zmk/event_manager.h>
#include <zmk/events/position_state_changed.h>
#include <zmk/events/sensor_event.h>
#include <zmk/pointing/input_split.h>
#include <zmk/hid_indicators_types.h>
#include <zmk/physical_layouts.h>

#include "app_esb.h"
#include "common.h"

#if IS_ENABLED(CONFIG_ZMK_SPLIT_ESB_MSG_POSTFIX_CRC)
#define TX_BUFFER_SIZE (sizeof(struct esb_event_envelope) + sizeof(struct esb_msg_postfix) + sizeof(struct esb_msg_meta))
#define RX_BUFFER_SIZE (sizeof(struct esb_command_envelope) + sizeof(struct esb_msg_postfix))
#else
#define TX_BUFFER_SIZE (sizeof(struct esb_event_envelope) + sizeof(struct esb_msg_meta))
#define RX_BUFFER_SIZE (sizeof(struct esb_command_envelope))
#endif

RING_BUF_DECLARE(tx_buf, TX_BUFFER_SIZE * CONFIG_ZMK_SPLIT_ESB_EVENT_BUFFER_ITEMS);

#define RX_RING_BUF_SIZE (RX_BUFFER_SIZE * CONFIG_ZMK_SPLIT_ESB_CMD_BUFFER_ITEMS)
struct ring_buf rx_bufs[CONFIG_ESB_PIPE_COUNT];
uint8_t rx_bufs_data[CONFIG_ESB_PIPE_COUNT][RX_RING_BUF_SIZE];

static const uint8_t peripheral_id = CONFIG_ZMK_SPLIT_ESB_PERIPHERAL_ID;

static void process_rx_cb(uint8_t pipe);

static struct zmk_split_esb_state state = {
    .tx_pipe = CONFIG_ZMK_SPLIT_ESB_PERIPHERAL_ID % CONFIG_ESB_PIPE_COUNT,
    .process_rx_callback = process_rx_cb,
    .tx_buf = &tx_buf,
    .rx_bufs = rx_bufs,
};

static void begin_tx(void) {
    zmk_split_esb_tx(&state);
}

void zmk_split_esb_on_ptx_esb_callback(app_esb_event_t *event) {
    zmk_split_esb_cb(event, &state);
}

static ssize_t get_payload_data_size(const struct zmk_split_transport_peripheral_event *evt) {
    switch (evt->type) {
    case ZMK_SPLIT_TRANSPORT_PERIPHERAL_EVENT_TYPE_INPUT_EVENT:
        return sizeof(evt->data.input_event);
    case ZMK_SPLIT_TRANSPORT_PERIPHERAL_EVENT_TYPE_KEY_POSITION_EVENT:
        return sizeof(evt->data.key_position_event);
    case ZMK_SPLIT_TRANSPORT_PERIPHERAL_EVENT_TYPE_SENSOR_EVENT:
        return sizeof(evt->data.sensor_event);
    case ZMK_SPLIT_TRANSPORT_PERIPHERAL_EVENT_TYPE_BATTERY_EVENT:
        return sizeof(evt->data.battery_event);
    default:
        return -ENOTSUP;
    }
}

static uint8_t get_retry_count(const struct zmk_split_transport_peripheral_event *evt) {
    switch (evt->type) {
    case ZMK_SPLIT_TRANSPORT_PERIPHERAL_EVENT_TYPE_INPUT_EVENT:
        return CONFIG_ZMK_SPLIT_ESB_RETRY_INPUT_EVENT;
    case ZMK_SPLIT_TRANSPORT_PERIPHERAL_EVENT_TYPE_KEY_POSITION_EVENT:
        return CONFIG_ZMK_SPLIT_ESB_RETRY_KEY_POSITION;
    case ZMK_SPLIT_TRANSPORT_PERIPHERAL_EVENT_TYPE_SENSOR_EVENT:
        return CONFIG_ZMK_SPLIT_ESB_RETRY_SENSOR_EVENT;
    case ZMK_SPLIT_TRANSPORT_PERIPHERAL_EVENT_TYPE_BATTERY_EVENT:
        return CONFIG_ZMK_SPLIT_ESB_RETRY_BATTERY_EVENT;
    default:
        return 0;
    }
}

#if IS_ENABLED(CONFIG_ZMK_SPLIT_ESB_KEY_STATE_SYNC)
#define TX_ENVELOPE_MAX_SIZE                                                                       \
    MAX(sizeof(struct esb_event_envelope), sizeof(struct esb_key_state_envelope))
#else
#define TX_ENVELOPE_MAX_SIZE sizeof(struct esb_event_envelope)
#endif

// Frame an envelope (envelope [+ crc] + meta) and queue it for TX.
static int queue_envelope(const uint8_t *env, size_t env_len, uint8_t max_retry) {
    static uint16_t evt_msg_id = 0;

    uint8_t msg[TX_ENVELOPE_MAX_SIZE + ESB_MSG_EXTRA_SIZE];
    size_t msg_len = 0;

    memcpy(msg, env, env_len);
    msg_len += env_len;
    // LOG_HEXDUMP_DBG(env, env_len, "ota payload");

#if IS_ENABLED(CONFIG_ZMK_SPLIT_ESB_MSG_POSTFIX_CRC)
    struct esb_msg_postfix postfix = {.crc = crc32_ieee(env, env_len)};
    memcpy(&msg[msg_len], &postfix, sizeof(postfix));
    msg_len += sizeof(postfix);
#endif

    // The message is put into the ring buffer in one piece and with interrupts
    // locked: zmk_split_esb_tx() also runs from the ESB event interrupt and
    // must never find half a message (it used to, and then sent a truncated
    // packet and left the rest behind to corrupt the following message).
    unsigned int key = irq_lock();

    if (ring_buf_space_get(&tx_buf) < msg_len + sizeof(struct esb_msg_meta)) {
        ring_buf_reset(&tx_buf);
        irq_unlock(key);
        LOG_WRN("No room to send event to the central, TX buffer reset");
        return -ENOSPC;
    }

    if (++evt_msg_id >= UINT16_MAX - 1000) {
        evt_msg_id = 1;
    }
    // LOG_INF("evt_msg_id: %d", evt_msg_id);

    struct esb_msg_meta meta = {.msg_id = evt_msg_id, .max_retry = max_retry};
    memcpy(&msg[msg_len], &meta, sizeof(meta));
    msg_len += sizeof(meta);

    size_t put = ring_buf_put(&tx_buf, msg, msg_len);

    irq_unlock(key);

    if (put != msg_len) {
        LOG_WRN("Failed to put the whole message (%d vs %d)", put, msg_len);
    }

    begin_tx();

    return 0;
}

#if IS_ENABLED(CONFIG_ZMK_SPLIT_ESB_KEY_STATE_SYNC)

// Key positions currently held on this peripheral (bit N <=> position N)
static uint8_t key_state_bitmap[ZMK_SPLIT_ESB_KEY_STATE_BITMAP_LEN];
static uint16_t key_state_seq;
static bool key_state_seq_valid;

// Apply a key change (if any) to the bitmap and send the complete key state.
// See struct esb_key_state_payload in common.h.
static int send_key_state(uint8_t position, uint8_t pressed, uint8_t max_retry) {
    struct esb_key_state_envelope env = {
        .prefix = {
            .magic_prefix = ZMK_SPLIT_ESB_ENVELOPE_MAGIC_PREFIX,
            .payload_size = sizeof(struct esb_key_state_payload),
        },
        .payload = {
            .source = peripheral_id,
            .type = (enum zmk_split_transport_peripheral_event_type)
                        ZMK_SPLIT_ESB_EVENT_TYPE_KEY_STATE,
            .position = position,
            .pressed = pressed,
        }};

    // Bitmap update, sequence number and snapshot must be consistent: a
    // message with a higher seq always carries the newer key state.
    unsigned int key = irq_lock();

    if (!key_state_seq_valid) {
        // Start at an arbitrary value, so that after a reset of this
        // peripheral the central does not take the new numbers for old ones.
        key_state_seq = (uint16_t)k_cycle_get_32();
        key_state_seq_valid = true;
    }

    if (position < CONFIG_ZMK_SPLIT_ESB_AUTO_HEAL_KEY_POS_MAX) {
        WRITE_BIT(key_state_bitmap[position / 8], position % 8, pressed);
    }

    env.payload.seq = ++key_state_seq;
    memcpy(env.payload.bitmap, key_state_bitmap, sizeof(env.payload.bitmap));

    irq_unlock(key);

    LOG_DBG("key state seq %d pos %d pressed %d", env.payload.seq, position, pressed);

    return queue_envelope((const uint8_t *)&env, sizeof(env), max_retry);
}

#if CONFIG_ZMK_SPLIT_ESB_KEY_STATE_RESYNC_MS > 0

static uint8_t key_state_idle_resyncs;

static void key_state_resync_work_cb(struct k_work *work);

static K_WORK_DELAYABLE_DEFINE(key_state_resync_work, key_state_resync_work_cb);

// Repeat the key state while keys are held and a few more times after the
// last one went up, so that the central recovers by itself (no further key
// press needed) when the packet of a key change never made it.
static void key_state_resync_work_cb(struct k_work *work) {
    bool held = false;
    for (int i = 0; i < ARRAY_SIZE(key_state_bitmap); i++) {
        held = held || key_state_bitmap[i];
    }

    // No app level retries: a resync must not hold up real key changes
    // queued behind it, and the next resync supersedes it anyway.
    send_key_state(ZMK_SPLIT_ESB_KEY_STATE_NO_POSITION, 0, 0);

    if (held || (key_state_idle_resyncs > 0 && --key_state_idle_resyncs > 0)) {
        k_work_schedule(&key_state_resync_work, K_MSEC(CONFIG_ZMK_SPLIT_ESB_KEY_STATE_RESYNC_MS));
    }
}

#endif /* CONFIG_ZMK_SPLIT_ESB_KEY_STATE_RESYNC_MS > 0 */

#endif /* IS_ENABLED(CONFIG_ZMK_SPLIT_ESB_KEY_STATE_SYNC) */

#if IS_ENABLED(CONFIG_ZMK_SPLIT_ESB_ENCRYPTION)

// The central has lost our session (it was reset) and has rejected what we
// sent since - packets the radio had reported as delivered -, or a new
// session is up (also after a reset of this peripheral). Tell the central
// what is held right now, so that it catches up on a key press it rejected
// (or releases what this peripheral held before its own reset).
// Called on the system workqueue.
void zmk_split_esb_crypto_resync(void) {
#if IS_ENABLED(CONFIG_ZMK_SPLIT_ESB_KEY_STATE_SYNC)
    send_key_state(ZMK_SPLIT_ESB_KEY_STATE_NO_POSITION, 0, CONFIG_ZMK_SPLIT_ESB_RETRY_KEY_POSITION);
#if CONFIG_ZMK_SPLIT_ESB_KEY_STATE_RESYNC_MS > 0
    key_state_idle_resyncs = CONFIG_ZMK_SPLIT_ESB_KEY_STATE_RESYNC_IDLE_COUNT;
    k_work_reschedule(&key_state_resync_work, K_MSEC(CONFIG_ZMK_SPLIT_ESB_KEY_STATE_RESYNC_MS));
#endif
#endif
}

#endif /* IS_ENABLED(CONFIG_ZMK_SPLIT_ESB_ENCRYPTION) */

static int
split_peripheral_esb_report_event(const struct zmk_split_transport_peripheral_event *event) {
#if IS_ENABLED(CONFIG_ZMK_SPLIT_ESB_KEY_STATE_SYNC)
    // Key changes go out as key state. Positions that do not fit the bitmap
    // fall through to the plain (not self-healing) key position event.
    if (event->type == ZMK_SPLIT_TRANSPORT_PERIPHERAL_EVENT_TYPE_KEY_POSITION_EVENT &&
        event->data.key_position_event.position < CONFIG_ZMK_SPLIT_ESB_AUTO_HEAL_KEY_POS_MAX) {
        int ret = send_key_state(event->data.key_position_event.position,
                                 event->data.key_position_event.pressed ? 1 : 0,
                                 get_retry_count(event));
#if CONFIG_ZMK_SPLIT_ESB_KEY_STATE_RESYNC_MS > 0
#if IS_ENABLED(CONFIG_ZMK_SPLIT_ESB_ENCRYPTION) && CONFIG_ZMK_SPLIT_ESB_ENCRYPTION_CONFIRM_DELAY_MS > 0
        // If the central has been reset it rejects this packet - which the
        // radio still reports as delivered - and can only say so in the ACK
        // of the *next* packet. So the first resync follows right away
        // instead of in RESYNC_MS: if a new session is needed, it is there
        // (and the key state resent, see zmk_split_esb_crypto_resync()) a
        // few ms after the key went down, not after it has gone up again.
        // One more resync at the end makes up for this one being early.
        key_state_idle_resyncs = CONFIG_ZMK_SPLIT_ESB_KEY_STATE_RESYNC_IDLE_COUNT + 1;
        k_work_reschedule(&key_state_resync_work,
                          K_MSEC(CONFIG_ZMK_SPLIT_ESB_ENCRYPTION_CONFIRM_DELAY_MS));
#else
        key_state_idle_resyncs = CONFIG_ZMK_SPLIT_ESB_KEY_STATE_RESYNC_IDLE_COUNT;
        k_work_schedule(&key_state_resync_work, K_MSEC(CONFIG_ZMK_SPLIT_ESB_KEY_STATE_RESYNC_MS));
#endif
#endif
        return ret;
    }
#endif /* IS_ENABLED(CONFIG_ZMK_SPLIT_ESB_KEY_STATE_SYNC) */

    ssize_t data_size = get_payload_data_size(event);
    if (data_size < 0) {
        LOG_WRN("Failed to determine payload data size %d", data_size);
        return data_size;
    }

    size_t payload_size = data_size
                        + sizeof(peripheral_id)
                        + sizeof(enum zmk_split_transport_peripheral_event_type);

    struct esb_event_envelope env = {.prefix = {
                                        .magic_prefix = ZMK_SPLIT_ESB_ENVELOPE_MAGIC_PREFIX,
                                        .payload_size = payload_size,
                                    },
                                    .payload = {
                                        .source = peripheral_id,
                                        .event = *event,
                                    }};

    size_t evt_env_len = sizeof(env.prefix) + payload_size;

    return queue_envelope((const uint8_t *)&env, evt_env_len, get_retry_count(event));
}

static zmk_split_transport_peripheral_status_changed_cb_t transport_status_cb;
static bool is_enabled = false;

static int split_peripheral_esb_set_enabled(bool enabled) {
    is_enabled = enabled;
#if IS_ENABLED(CONFIG_ZMK_SPLIT_ESB_USE_TIMESLOT) 
    return zmk_split_esb_set_enable(enabled);
#else
    return 0;
#endif
}

static int
split_peripheral_esb_set_status_callback(zmk_split_transport_peripheral_status_changed_cb_t cb) {
    transport_status_cb = cb;
    return 0;
}

static struct zmk_split_transport_status split_peripheral_esb_get_status(void) {
    return (struct zmk_split_transport_status){
        .available = true,
        .enabled = is_enabled,
        .connections = ZMK_SPLIT_TRANSPORT_CONNECTIONS_STATUS_ALL_CONNECTED,
    };
}

static const struct zmk_split_transport_peripheral_api peripheral_api = {
    .report_event = split_peripheral_esb_report_event,
    .set_enabled = split_peripheral_esb_set_enabled,
    .set_status_callback = split_peripheral_esb_set_status_callback,
    .get_status = split_peripheral_esb_get_status,
};

ZMK_SPLIT_TRANSPORT_PERIPHERAL_REGISTER(esb_peripheral, &peripheral_api,
                                        CONFIG_ZMK_SPLIT_ESB_PRIORITY);

static void notify_transport_status(void) {
    if (transport_status_cb) {
        transport_status_cb(&esb_peripheral, split_peripheral_esb_get_status());
    }
}

static void notify_status_work_cb(struct k_work *_work) { notify_transport_status(); }

static K_WORK_DEFINE(notify_status_work, notify_status_work_cb);

static int zmk_split_esb_peripheral_init(void) {
    for (int i = 0; i < CONFIG_ESB_PIPE_COUNT; i++) {
        ring_buf_init(&rx_bufs[i], RX_RING_BUF_SIZE, rx_bufs_data[i]);
    }
#if IS_ENABLED(CONFIG_ZMK_SPLIT_ESB_ENCRYPTION)
    // On failure the link stays closed: nothing is sent, nothing accepted
    zmk_split_esb_crypto_init();
#endif
    int ret = zmk_split_esb_init(APP_ESB_MODE_PTX, zmk_split_esb_on_ptx_esb_callback);
    if (ret < 0) {
        LOG_ERR("zmk_split_esb_init failed (ret %d)", ret);
        return ret;
    }
#if IS_ENABLED(CONFIG_ZMK_SPLIT_ESB_ENCRYPTION)
    // Set up the session with the central now, not at the first key press
    zmk_split_esb_crypto_request_session();
#endif
    k_work_submit(&notify_status_work);
    return 0;
}

SYS_INIT(zmk_split_esb_peripheral_init, APPLICATION, CONFIG_KERNEL_INIT_PRIORITY_DEFAULT);

static void process_rx_work_cb(struct k_work *work) {
    for (int pipe = 0; pipe < CONFIG_ESB_PIPE_COUNT; pipe++) {
        struct ring_buf *rx_buf = &state.rx_bufs[pipe];
        while (ZMK_SPLIT_ESB_RX_PENDING(rx_buf)) {
            struct esb_command_envelope env;
            int item_err = zmk_split_esb_get_item(pipe, rx_buf, (uint8_t *)&env,
                                                  sizeof(struct esb_command_envelope));
            switch (item_err) {
            case 0:
                if (env.payload.cmd.type == ZMK_SPLIT_TRANSPORT_CENTRAL_CMD_TYPE_POLL_EVENTS) {
                    // begin_tx(); // NOTE: Shall NOT be called from central due to ESB natural.
                    break;
                }
                if (env.payload.source != peripheral_id) {
                    LOG_WRN("Ignoring command type %d for source %d (expect %d)", 
                            env.payload.cmd.type, env.payload.source, peripheral_id);
                    break;
                }
                zmk_split_transport_peripheral_command_handler(&esb_peripheral, env.payload.cmd);
                break;
            case -EAGAIN:
                break;
            default:
                // LOG_WRN("Issue fetching an item from the RX buffer: %d", item_err);
                break;
            }
        }
    }
}

K_WORK_DEFINE(process_rx_work, process_rx_work_cb);

static void process_rx_cb(uint8_t pipe) {
    k_work_submit(&process_rx_work);
}
