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
#include <zmk/split/transport/central.h>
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
#define TX_BUFFER_SIZE (sizeof(struct esb_command_envelope) + sizeof(struct esb_msg_postfix))
#define RX_BUFFER_SIZE (sizeof(struct esb_event_envelope) + sizeof(struct esb_msg_postfix))
#else
#define TX_BUFFER_SIZE (sizeof(struct esb_command_envelope))
#define RX_BUFFER_SIZE (sizeof(struct esb_event_envelope))
#endif

RING_BUF_DECLARE(tx_buf, TX_BUFFER_SIZE * CONFIG_ZMK_SPLIT_ESB_CMD_BUFFER_ITEMS);

#define RX_RING_BUF_SIZE (RX_BUFFER_SIZE * CONFIG_ZMK_SPLIT_ESB_EVENT_BUFFER_ITEMS)
struct ring_buf rx_bufs[CONFIG_ESB_PIPE_COUNT];
uint8_t rx_bufs_data[CONFIG_ESB_PIPE_COUNT][RX_RING_BUF_SIZE];

static void process_rx_cb(uint8_t pipe);

static struct zmk_split_esb_state state = {
    .tx_pipe = 0,
    .process_rx_callback = process_rx_cb,
    .tx_buf = &tx_buf,
    .rx_bufs = rx_bufs,
};

static void begin_tx(void) {
    zmk_split_esb_tx(&state);
}

static ssize_t get_payload_data_size(const struct zmk_split_transport_central_command *cmd) {
    switch (cmd->type) {
    case ZMK_SPLIT_TRANSPORT_CENTRAL_CMD_TYPE_POLL_EVENTS:
        return 0;
    case ZMK_SPLIT_TRANSPORT_CENTRAL_CMD_TYPE_INVOKE_BEHAVIOR:
        return sizeof(cmd->data.invoke_behavior);
    case ZMK_SPLIT_TRANSPORT_CENTRAL_CMD_TYPE_SET_PHYSICAL_LAYOUT:
        return sizeof(cmd->data.set_physical_layout);
    case ZMK_SPLIT_TRANSPORT_CENTRAL_CMD_TYPE_SET_HID_INDICATORS:
        return sizeof(cmd->data.set_hid_indicators);
    default:
        return -ENOTSUP;
    }
}

static int split_central_esb_send_command(uint8_t source,
                                          struct zmk_split_transport_central_command cmd) {

    ssize_t data_size = get_payload_data_size(&cmd);
    if (data_size < 0) {
        LOG_WRN("Failed to determine payload data size %d", data_size);
        return data_size;
    }

    size_t payload_size = data_size
                        + sizeof(source)
                        + sizeof(enum zmk_split_transport_central_command_type);

    if (ring_buf_space_get(&tx_buf) < ESB_MSG_EXTRA_SIZE + payload_size) {
        LOG_WRN("No room to send command to the peripheral %d (have %d but only space for %d/%d)", 
                source, ESB_MSG_EXTRA_SIZE + payload_size, ring_buf_space_get(&tx_buf),
                ring_buf_capacity_get(&tx_buf));
        ring_buf_reset(&tx_buf);
        return -ENOSPC;
    }

    struct esb_command_envelope env = {.prefix = {
                                            .magic_prefix = ZMK_SPLIT_ESB_ENVELOPE_MAGIC_PREFIX,
                                            .payload_size = payload_size,
                                        },
                                        .payload = {
                                            .source = source,
                                            .cmd = cmd,
                                        }};

    size_t cmd_env_len = sizeof(env.prefix) + payload_size;
    // LOG_HEXDUMP_DBG(&env, cmd_env_len, "Payload");

    size_t put = ring_buf_put(&tx_buf, (uint8_t *)&env, cmd_env_len);
    if (put != cmd_env_len) {
        LOG_WRN("Failed to put the whole message (%d vs %d)", put, cmd_env_len);
    }

#if IS_ENABLED(CONFIG_ZMK_SPLIT_ESB_MSG_POSTFIX_CRC)
    struct esb_msg_postfix postfix = {.crc = crc32_ieee((void *)&env, cmd_env_len)};

    put = ring_buf_put(&tx_buf, (uint8_t *)&postfix, sizeof(postfix));
    if (put != sizeof(postfix)) {
        LOG_WRN("Failed to put the postfix (%d vs %d)", put, sizeof(postfix));
    }
#endif

    static uint16_t cmd_msg_id = 0;
    if (++cmd_msg_id >= UINT16_MAX - 1000) {
        cmd_msg_id = 1;
    }
    // LOG_INF("cmd_msg_id: %d", cmd_msg_id);

    uint8_t max_retry = CONFIG_ZMK_SPLIT_ESB_RETRY_CMD;
    struct esb_msg_meta meta = {.msg_id = cmd_msg_id, .max_retry = max_retry};

    put = ring_buf_put(&tx_buf, (uint8_t *)&meta, sizeof(meta));
    if (put != sizeof(meta)) {
        LOG_WRN("Failed to put the meta (%d vs %d)", put, sizeof(meta));
    }

    state.tx_pipe = source % CONFIG_ESB_PIPE_COUNT;

    begin_tx();

    return 0;
}

void zmk_split_esb_on_prx_esb_callback(app_esb_event_t *event) {
    zmk_split_esb_cb(event, &state);
}

static int split_central_esb_get_available_source_ids(uint8_t *sources) {
    sources[0] = 0;

    return 1;
}

static zmk_split_transport_central_status_changed_cb_t transport_status_cb;
static bool is_enabled;

static int split_central_esb_set_enabled(bool enabled) {
    is_enabled = enabled;
#if IS_ENABLED(CONFIG_ZMK_SPLIT_ESB_USE_TIMESLOT)
    return zmk_split_esb_set_enable(enabled);
#else
    return 0;
#endif
}

static int
split_central_esb_set_status_callback(zmk_split_transport_central_status_changed_cb_t cb) {
    transport_status_cb = cb;
    return 0;
}

static struct zmk_split_transport_status split_central_esb_get_status() {
    return (struct zmk_split_transport_status){
        .available = true,
        .enabled = is_enabled,
        .connections = ZMK_SPLIT_TRANSPORT_CONNECTIONS_STATUS_ALL_CONNECTED,
    };
}

static const struct zmk_split_transport_central_api central_api = {
    .send_command = split_central_esb_send_command,
    .get_available_source_ids = split_central_esb_get_available_source_ids,
    .set_enabled = split_central_esb_set_enabled,
    .set_status_callback = split_central_esb_set_status_callback,
    .get_status = split_central_esb_get_status,
};

ZMK_SPLIT_TRANSPORT_CENTRAL_REGISTER(esb_central, &central_api, CONFIG_ZMK_SPLIT_ESB_PRIORITY);

static void notify_transport_status(void) {
    if (transport_status_cb) {
        transport_status_cb(&esb_central, split_central_esb_get_status());
    }
}

static void notify_status_work_cb(struct k_work *_work) { notify_transport_status(); }

static K_WORK_DEFINE(notify_status_work, notify_status_work_cb);

static int zmk_split_esb_central_init(void) {
    for (int i = 0; i < CONFIG_ESB_PIPE_COUNT; i++) {
        ring_buf_init(&rx_bufs[i], RX_RING_BUF_SIZE, rx_bufs_data[i]);
    }
#if IS_ENABLED(CONFIG_ZMK_SPLIT_ESB_ENCRYPTION)
    // On failure the link stays closed: nothing is sent, nothing accepted
    zmk_split_esb_crypto_init();
#endif
    int ret = zmk_split_esb_init(APP_ESB_MODE_PRX, zmk_split_esb_on_prx_esb_callback);
    if (ret) {
        LOG_ERR("zmk_split_esb_init failed (err %d)", ret);
        return ret;
    }
    k_work_submit(&notify_status_work);
    return 0;
}

SYS_INIT(zmk_split_esb_central_init, APPLICATION, CONFIG_KERNEL_INIT_PRIORITY_DEFAULT);

extern const struct zmk_split_transport_central *active_transport;

#if IS_ENABLED(CONFIG_ZMK_SPLIT_ESB_KEY_STATE_SYNC)

// A packet whose seq is not newer than the last applied one (it is at most
// this far behind) is a duplicate or a stale retry and is dropped ...
#define KEY_STATE_SEQ_WINDOW 64
// ... unless the last applied packet is older than this, in which case the
// peripheral has most likely been reset and started counting anew. Must be
// longer than a peripheral keeps retrying one packet (a few hundred ms).
#define KEY_STATE_STALE_MS 1000

// What the central believes each peripheral is holding. Peripherals are told
// apart the same way their ESB pipes are assigned (id modulo pipe count).
struct key_state_peer {
    bool seen;
    uint8_t source;
    uint16_t seq;
    int64_t last_rx;      // any key state packet (liveness, for the watchdog)
    int64_t last_applied; // last packet that passed the seq check
#if IS_ENABLED(CONFIG_ZMK_SPLIT_ESB_ENCRYPTION)
    uint32_t session;     // link security session the seq belongs to
#endif
    uint8_t held[ZMK_SPLIT_ESB_KEY_STATE_BITMAP_LEN];
};

static struct key_state_peer key_state_peers[CONFIG_ESB_PIPE_COUNT];

static void key_state_raise(struct key_state_peer *peer, uint8_t position, bool pressed) {
    struct zmk_split_transport_peripheral_event ev = {
        .type = ZMK_SPLIT_TRANSPORT_PERIPHERAL_EVENT_TYPE_KEY_POSITION_EVENT,
        .data = {.key_position_event = {
                     .position = position,
                     .pressed = pressed,
                 }}};

    WRITE_BIT(peer->held[position / 8], position % 8, pressed);
    zmk_split_transport_central_peripheral_event_handler(&esb_central, peer->source, ev);
}

static bool key_state_any_held(const struct key_state_peer *peer) {
    for (int i = 0; i < ARRAY_SIZE(peer->held); i++) {
        if (peer->held[i]) {
            return true;
        }
    }
    return false;
}

#if CONFIG_ZMK_SPLIT_ESB_KEY_STATE_WATCHDOG_MS > 0

static void key_state_watchdog_work_cb(struct k_work *work);

static K_WORK_DELAYABLE_DEFINE(key_state_watchdog_work, key_state_watchdog_work_cb);

// Last resort: a peripheral that holds keys repeats its key state every
// CONFIG_ZMK_SPLIT_ESB_KEY_STATE_RESYNC_MS. If it has gone silent instead
// (out of range, flat battery, reset) nothing would ever release its keys.
// Runs on the system workqueue, like process_rx_work_cb().
static void key_state_watchdog_work_cb(struct k_work *work) {
    int64_t now = k_uptime_get();
    int64_t next = -1;

    for (int i = 0; i < ARRAY_SIZE(key_state_peers); i++) {
        struct key_state_peer *peer = &key_state_peers[i];
        if (!key_state_any_held(peer)) {
            continue;
        }

        int64_t left = peer->last_rx + CONFIG_ZMK_SPLIT_ESB_KEY_STATE_WATCHDOG_MS - now;
        if (left > 0) {
            next = (next < 0 || left < next) ? left : next;
            continue;
        }

        LOG_WRN("peripheral %d silent for %d ms, releasing its held keys", peer->source,
                CONFIG_ZMK_SPLIT_ESB_KEY_STATE_WATCHDOG_MS);
        for (int pos = 0; pos < ARRAY_SIZE(peer->held) * 8; pos++) {
            if (peer->held[pos / 8] & BIT(pos % 8)) {
                key_state_raise(peer, pos, false);
            }
        }
    }

    if (next >= 0) {
        k_work_schedule(&key_state_watchdog_work, K_MSEC(next));
    }
}

#endif /* CONFIG_ZMK_SPLIT_ESB_KEY_STATE_WATCHDOG_MS > 0 */

// Apply a key state message of a peripheral: see struct esb_key_state_payload.
static void key_state_handle(const struct esb_key_state_envelope *env) {
    const struct esb_key_state_payload *ks = &env->payload;
    const size_t header_len = offsetof(struct esb_key_state_payload, bitmap);

    if (env->prefix.payload_size < header_len) {
        LOG_WRN("key state message too short (%d)", env->prefix.payload_size);
        return;
    }

    // Tolerate a peripheral built with another bitmap size
    size_t bitmap_len = MIN(env->prefix.payload_size - header_len, sizeof(ks->bitmap));
    struct key_state_peer *peer = &key_state_peers[ks->source % CONFIG_ESB_PIPE_COUNT];
    uint16_t seq = ks->seq;
    int64_t now = k_uptime_get();

    peer->last_rx = now;

#if IS_ENABLED(CONFIG_ZMK_SPLIT_ESB_ENCRYPTION)
    // A new session means the peripheral was reset (its seq starts anywhere)
    // or we rejected packets of it for a while: whatever comes first in the
    // new session is its current key state and is applied as such. Within a
    // session the link layer has already dropped repeated and old packets.
    uint32_t session = zmk_split_esb_crypto_session_id(ks->source % CONFIG_ESB_PIPE_COUNT);
    if (peer->session != session) {
        peer->session = session;
        peer->seen = false;
    }
#endif

    // 1. Idempotence. The peripheral sends a packet again (same seq) if it
    //    did not get our ACK, even though the packet itself did arrive.
    if (peer->seen && (uint16_t)(peer->seq - seq) < KEY_STATE_SEQ_WINDOW &&
        now - peer->last_applied < KEY_STATE_STALE_MS) {
        LOG_DBG("key state seq %d of peripheral %d dropped (already at %d)", seq, ks->source,
                peer->seq);
        return;
    }

    if (peer->seen && (uint16_t)(seq - peer->seq) > 1 &&
        (uint16_t)(seq - peer->seq) < KEY_STATE_SEQ_WINDOW) {
        LOG_WRN("lost %d key state packet(s) of peripheral %d", (uint16_t)(seq - peer->seq) - 1,
                ks->source);
    }

    peer->seen = true;
    peer->source = ks->source;
    peer->seq = seq;
    peer->last_applied = now;

    // 2. A press of a key that we still hold: the packets of its release (and
    //    of whatever else happened in between) were lost. Release it first.
    if (ks->pressed && ks->position < bitmap_len * 8 &&
        (peer->held[ks->position / 8] & BIT(ks->position % 8))) {
        LOG_WRN("re-press of %d, healing lost release", ks->position);
        key_state_raise(peer, ks->position, false);
        k_sleep(K_MSEC(1));
    }

    // 3. Reconcile with the peripheral's key state: releases first, then
    //    presses. When no packet was lost this is exactly the one key change
    //    that triggered the message (or nothing at all for a resync).
    for (int pos = 0; pos < bitmap_len * 8; pos++) {
        if ((peer->held[pos / 8] & BIT(pos % 8)) && !(ks->bitmap[pos / 8] & BIT(pos % 8))) {
            if (pos != ks->position) {
                LOG_WRN("healing lost release of %d", pos);
            }
            key_state_raise(peer, pos, false);
        }
    }
    for (int pos = 0; pos < bitmap_len * 8; pos++) {
        if (!(peer->held[pos / 8] & BIT(pos % 8)) && (ks->bitmap[pos / 8] & BIT(pos % 8))) {
            if (pos != ks->position) {
                LOG_WRN("healing lost press of %d", pos);
            }
            key_state_raise(peer, pos, true);
        }
    }

#if CONFIG_ZMK_SPLIT_ESB_KEY_STATE_WATCHDOG_MS > 0
    if (key_state_any_held(peer)) {
        // No-op if already pending: the handler works off peer->last_rx
        k_work_schedule(&key_state_watchdog_work,
                        K_MSEC(CONFIG_ZMK_SPLIT_ESB_KEY_STATE_WATCHDOG_MS));
    }
#endif
}

#endif /* IS_ENABLED(CONFIG_ZMK_SPLIT_ESB_KEY_STATE_SYNC) */

// Any message a peripheral may send
union esb_rx_item {
    struct esb_event_envelope env;
#if IS_ENABLED(CONFIG_ZMK_SPLIT_ESB_KEY_STATE_SYNC)
    struct esb_key_state_envelope key_state_env;
#endif
};

static void process_rx_work_cb(struct k_work *work) {
    for (int pipe = 0; pipe < CONFIG_ESB_PIPE_COUNT; pipe++) {
        struct ring_buf *rx_buf = &state.rx_bufs[pipe];
        while (ZMK_SPLIT_ESB_RX_PENDING(rx_buf)) {
            union esb_rx_item item;
            int item_err = zmk_split_esb_get_item(pipe, rx_buf, (uint8_t *)&item, sizeof(item));
            switch (item_err) {
            case 0:
#if IS_ENABLED(CONFIG_ZMK_SPLIT_ESB_KEY_STATE_SYNC)
                if (item.env.payload.event.type ==
                    (enum zmk_split_transport_peripheral_event_type)
                        ZMK_SPLIT_ESB_EVENT_TYPE_KEY_STATE) {
                    if (&esb_central == active_transport) {
                        key_state_handle(&item.key_state_env);
                    }
                    break;
                }
#endif
                // Plain key position events: only sent by peripherals without
                // CONFIG_ZMK_SPLIT_ESB_KEY_STATE_SYNC, or for key positions
                // that do not fit the key state bitmap.
                if (&esb_central == active_transport) {

                    static uint8_t key_pos_states[(CONFIG_ZMK_SPLIT_ESB_AUTO_HEAL_KEY_POS_MAX + 8) / 8];
                    struct zmk_split_transport_peripheral_event ev = item.env.payload.event;

                    if (ev.type == ZMK_SPLIT_TRANSPORT_PERIPHERAL_EVENT_TYPE_KEY_POSITION_EVENT) {

                        uint8_t pressed = ev.data.key_position_event.pressed;
                        uint8_t position = ev.data.key_position_event.position;

                        if (position < CONFIG_ZMK_SPLIT_ESB_AUTO_HEAL_KEY_POS_MAX) {
                            if (pressed) {
                                if ((key_pos_states[position / 8] >> (position % 8)) & 1) {
                                    LOG_WRN("re-pressing detected, inject release event");
                                    struct zmk_position_state_changed state_ev = {
                                        .source = item.env.payload.source,
                                        .position = position,
                                        .state = !pressed,
                                        .timestamp = k_uptime_get()
                                    };
                                    raise_zmk_position_state_changed(state_ev);
                                    k_sleep(K_MSEC(1));
                                }
                                key_pos_states[position / 8] |= 1 << (position % 8);
                            } else {
                                if (!((key_pos_states[position / 8] >> (position % 8)) & 1)) {
                                    // Duplicate release (peripheral retried after a lost
                                    // ACK). Forwarding it would double-release the behavior,
                                    // e.g. leave &mmv speed negative => cursor drifts forever.
                                    LOG_WRN("duplicate release on %d dropped", position);
                                    break; // leaves the switch: event is not forwarded
                                }
                                key_pos_states[position / 8] &= ~(1 << (position % 8));
                            }
                        }

                    }
                }

                zmk_split_transport_central_peripheral_event_handler(
                    &esb_central, item.env.payload.source, item.env.payload.event);
                break;
            case -EAGAIN:
                break;
            case -EINVAL:
#if IS_ENABLED(CONFIG_ZMK_SPLIT_ESB_RF_CH_HOP)
                esb_rf_ch_hop();
#endif /* IS_ENABLED(CONFIG_ZMK_SPLIT_ESB_RF_CH_HOP) */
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
