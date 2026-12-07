/*
 * Copyright (c) 2022 Nordic Semiconductor ASA
 *
 * SPDX-License-Identifier: LicenseRef-Nordic-5-Clause
 */

#include "app_esb.h"
#include <zephyr/drivers/clock_control.h>
#include <zephyr/drivers/clock_control/nrf_clock_control.h>
#include <esb.h>

#include <zmk/events/activity_state_changed.h>

#if IS_ENABLED(CONFIG_ZMK_SPLIT_ESB_ENCRYPTION)
#include "esb_crypto.h"
#endif

#include <zephyr/logging/log.h>
LOG_MODULE_REGISTER(app_esb, CONFIG_ZMK_SPLIT_ESB_LOG_LEVEL);

#if IS_ENABLED(CONFIG_ZMK_SPLIT_ESB_USE_TIMESLOT)
#include "timeslot.h"
static void on_timeslot_start_stop(zmk_split_esb_timeslot_callback_type_t type);
#endif

#define DT_DRV_COMPAT zmk_esb_split
#if DT_HAS_COMPAT_STATUS_OKAY(DT_DRV_COMPAT)

#define HAS_BASE_ADDR_0 (DT_INST_NODE_HAS_PROP(0, base_addr_0))
#define HAS_BASE_ADDR_1 (DT_INST_NODE_HAS_PROP(0, base_addr_1))
#define HAS_ADDR_PREFIX (DT_INST_NODE_HAS_PROP(0, addr_prefix))

#define BASE_ADDR_0_LEN (DT_INST_PROP_LEN(0, base_addr_0))
#define BASE_ADDR_1_LEN (DT_INST_PROP_LEN(0, base_addr_1))
#define ADDR_PREFIX_LEN (DT_INST_PROP_LEN(0, addr_prefix))

#if (!HAS_BASE_ADDR_0 || BASE_ADDR_0_LEN != 4)
#error "zmk,esb-split :: base-addr-0 must include 4 bytes"
#endif

#if (!HAS_BASE_ADDR_1 || BASE_ADDR_1_LEN != 4)
#error "zmk,esb-split :: base-addr-1 must include 4 bytes"
#endif

#if (!HAS_ADDR_PREFIX || ADDR_PREFIX_LEN > CONFIG_ESB_PIPE_COUNT)
#error "zmk,esb-split :: base-addr-0 must include 8 bytes"
#endif

uint8_t esb_base_addr_0[BASE_ADDR_0_LEN] = DT_INST_PROP(0, base_addr_0);
uint8_t esb_base_addr_1[BASE_ADDR_1_LEN] = DT_INST_PROP(0, base_addr_1);
uint8_t esb_addr_prefix[ADDR_PREFIX_LEN] = DT_INST_PROP(0, addr_prefix);

#else
#error "Need to create a node with compatible of 'zmk,esb-split` with `all `address` property set."
#endif

#if IS_ENABLED(CONFIG_ZMK_SPLIT_ESB_RF_CH_HOP)

#include <zephyr/sys/util_macro.h>

#define RF_CH_IDX(n, _) (CONFIG_ZMK_SPLIT_ESB_RF_CH_HOP_CH_MIN + (n) * CONFIG_ZMK_SPLIT_ESB_RF_CH_HOP_CH_STEP)
static uint8_t esb_rf_ch[CONFIG_ZMK_SPLIT_ESB_RF_CH_HOP_CH_COUNT] = {
    LISTIFY(CONFIG_ZMK_SPLIT_ESB_RF_CH_HOP_CH_COUNT, RF_CH_IDX, (,))
};

static uint8_t esb_rf_ch_idx;

uint8_t esb_rf_ch_hop() {
    esb_rf_ch_idx = (esb_rf_ch_idx + 1) % ARRAY_SIZE(esb_rf_ch);
    LOG_DBG("rf ch: %d", esb_rf_ch[esb_rf_ch_idx]);
    esb_set_rf_channel(esb_rf_ch[esb_rf_ch_idx]);
    return esb_rf_ch[esb_rf_ch_idx];
}

#endif /* IS_ENABLED(CONFIG_ZMK_SPLIT_ESB_RF_CH_HOP) */

static app_esb_callback_t m_callback;

// Track msgq full errors
static uint32_t m_msgq_full_last_time;

// Retry table for tracking message retries (includes payload for rebuild)
struct retry_entry {
    uint16_t msg_id;
    uint8_t left;
    uint8_t max;
    struct esb_payload payload;
};
static struct retry_entry m_retry_table[CONFIG_ZMK_SPLIT_ESB_PROTO_MSGQ_ITEMS];
static uint16_t m_current_tx_msg_id;

static void clear_retry_table(void) {
    for (int i = 0; i < CONFIG_ZMK_SPLIT_ESB_PROTO_MSGQ_ITEMS; i++) {
        struct retry_entry *entry = &m_retry_table[i];
        entry->msg_id = 0;
        entry->left = 0;
        entry->max = 0;
        entry->payload.length = 0;
    }    
}

static int find_retry_by_msg_id(uint16_t msg_id) {
    for (int i = 0; i < CONFIG_ZMK_SPLIT_ESB_PROTO_MSGQ_ITEMS; i++) {
        if (m_retry_table[i].msg_id == msg_id) {
            return i;
        }
    }
    return -1;
}

static int find_empty_retry_slot(void) {
    return find_retry_by_msg_id(0);
}

static int add_retry_entry(uint16_t msg_id, uint8_t max, struct esb_payload *payload) {
    int idx = find_empty_retry_slot();
    if (idx >= 0) {
        struct retry_entry *entry = &m_retry_table[idx];
        entry->msg_id = msg_id;
        entry->left = max;
        entry->max = max;
        if (max && payload) {
            memcpy(entry->payload.data, payload->data, payload->length);
            entry->payload.length = payload->length;
            entry->payload.pipe = payload->pipe;
            entry->payload.noack = payload->noack;
        } else {
            entry->payload.length = 0;
        }
    }
    return idx;
}

static void remove_retry_entry_by_msg_id(uint16_t msg_id) {
    int idx = find_retry_by_msg_id(msg_id);
    if (idx >= 0) {
        struct retry_entry *entry = &m_retry_table[idx];
        if (entry->max > 0) {
            memset(&entry->payload, 0, sizeof(struct esb_payload));
        }
        entry->msg_id = 0;
        entry->left = 0;
        entry->max = 0;
    }
}

static uint8_t decrement_retry_by_msg_id(uint16_t msg_id) {
    int idx = find_retry_by_msg_id(msg_id);
    if (idx >= 0 && m_retry_table[idx].left > 0) {
        m_retry_table[idx].left--;
    }
    return (idx >= 0) ? m_retry_table[idx].left : 0;
}

// One queued TX packet. The msg_id travels with the payload so that the retry
// bookkeeping is always applied to the packet that is really on air.
// (It used to be tracked in a single global that was overwritten by every
// newly *queued* message, so a TX result was attributed to the wrong message
// as soon as two messages were pending: the failed one was silently dropped
// and the newer one was sent twice.)
struct tx_item {
    uint16_t msg_id;
#if IS_ENABLED(CONFIG_ZMK_SPLIT_ESB_ENCRYPTION)
    // Payload is a ready made frame of the link security layer (handshake).
    // Everything else is plaintext, sealed right before it goes on air.
    uint8_t raw;
#endif
    struct esb_payload payload;
};

// Define a buffer of payloads to store TX payloads in between timeslots
K_MSGQ_DEFINE(m_msgq_tx_payloads, sizeof(struct tx_item),
              CONFIG_ZMK_SPLIT_ESB_PROTO_MSGQ_ITEMS, 4);

// PTX only: the packet on air stays at the head of the msgq until it is ACKed
// or given up on, so a retried packet can never be overtaken by a newer one
// (a key press must not arrive after its own release).
// m_current_tx_msg_id != 0 <=> the head of the msgq has been handed to ESB.
#if IS_ENABLED(CONFIG_ZMK_SPLIT_ESB_ENCRYPTION)
// PTX only: the counter the packet at the head of the msgq was sealed with,
// so that app level retries of it go out as the very same frame (which the
// central drops as a repetition if the first copy did arrive and only its
// ACK was lost). Cleared whenever the head of the msgq changes.
static struct esb_link_seal_memo m_head_memo;

#if !IS_ENABLED(CONFIG_ZMK_SPLIT_ROLE_CENTRAL)
// PTX only: one frame of the link security handshake. It is sent ahead of the
// msgq, whose packets have to wait for the session it is about to set up.
static struct esb_payload m_ctrl_payload;
static bool m_ctrl_pending;
// The packet on air is that frame (and not the head of the msgq)
static bool m_tx_is_ctrl;
#else
// PRX only, for an ESB TX FIFO of one payload (CONFIG_ESB_TX_FIFO_SIZE=1):
// the pipe whose ACK payload occupies it (-1: free), and whether a packet
// has come in on that pipe since, i.e. whether that payload is on its way
// with an ACK and waits to be confirmed by the next packet on the pipe.
static int8_t m_prx_slot_pipe = -1;
static bool m_prx_slot_attached;
#endif
#endif /* IS_ENABLED(CONFIG_ZMK_SPLIT_ESB_ENCRYPTION) */

// Remove the head of the msgq
static void drop_msgq_head(struct tx_item *item) {
    k_msgq_get(&m_msgq_tx_payloads, item, K_NO_WAIT);
#if IS_ENABLED(CONFIG_ZMK_SPLIT_ESB_ENCRYPTION)
    memset(&m_head_memo, 0, sizeof(m_head_memo));
#endif
}

static void ptx_drop_msgq_head(void) {
    struct tx_item item;
    if (m_current_tx_msg_id) {
        drop_msgq_head(&item);
    }
}

static app_esb_mode_t m_mode;
static bool m_active = false;
static bool m_enabled = false;

static int pull_packet_from_tx_msgq(void);

static void event_handler(struct esb_evt const *event) {
    app_esb_event_t m_event;
    switch (event->evt_id) {
        case ESB_EVENT_TX_SUCCESS:
            // LOG_DBG("TX SUCCESS, tx_attempts: %d", event->tx_attempts);
#if IS_ENABLED(CONFIG_ZMK_SPLIT_ESB_ENCRYPTION) && !IS_ENABLED(CONFIG_ZMK_SPLIT_ROLE_CENTRAL)
            if (m_mode == APP_ESB_MODE_PTX && m_tx_is_ctrl) {
                // A handshake frame: the msgq and its retry bookkeeping are
                // not involved.
                m_tx_is_ctrl = false;
                zmk_split_esb_crypto_ctrl_tx_done(true);
                pull_packet_from_tx_msgq();
                break;
            }
#endif
            // Clear retry entry for the message that succeeded
            if (m_mode == APP_ESB_MODE_PTX) {
                ptx_drop_msgq_head();
            }
#if IS_ENABLED(CONFIG_ZMK_SPLIT_ESB_ENCRYPTION) && IS_ENABLED(CONFIG_ZMK_SPLIT_ROLE_CENTRAL)
            else {
                // An ACK payload has been delivered and left the ESB TX FIFO
                m_prx_slot_pipe = -1;
            }
#endif
            remove_retry_entry_by_msg_id(m_current_tx_msg_id);
            m_current_tx_msg_id = 0;
            // Forward an event to the application
            m_event.evt_type = APP_ESB_EVT_TX_SUCCESS;
            m_callback(&m_event);
            pull_packet_from_tx_msgq();
            break;
        case ESB_EVENT_TX_FAILED:
            // LOG_WRN("TX FAILED, tx_attempts: %d", event->tx_attempts);
#if IS_ENABLED(CONFIG_ZMK_SPLIT_ESB_ENCRYPTION) && !IS_ENABLED(CONFIG_ZMK_SPLIT_ROLE_CENTRAL)
            if (m_mode == APP_ESB_MODE_PTX && m_tx_is_ctrl) {
                m_tx_is_ctrl = false;
#if IS_ENABLED(CONFIG_ZMK_SPLIT_ESB_RF_CH_HOP)
                esb_rf_ch_hop();
#endif /* IS_ENABLED(CONFIG_ZMK_SPLIT_ESB_RF_CH_HOP) */
                esb_flush_tx();
                // The central did not answer. The packet at the head of the
                // msgq is what the session is needed for: this counts as a
                // failed attempt to send it, so that it is given up on after
                // the same number of tries as with a session (and not kept,
                // and delivered whenever the central shows up again).
                struct tx_item head;
                if (k_msgq_peek(&m_msgq_tx_payloads, &head) == 0 &&
                    !decrement_retry_by_msg_id(head.msg_id)) {
                    LOG_WRN("Giving up on msg %d (no session)", head.msg_id);
                    drop_msgq_head(&head);
                    remove_retry_entry_by_msg_id(head.msg_id);
                }
                zmk_split_esb_crypto_ctrl_tx_done(false);
                pull_packet_from_tx_msgq();
                break;
            }
#endif
            // Check retry count for failed message
            uint8_t retry_left = decrement_retry_by_msg_id(m_current_tx_msg_id);
            LOG_WRN("Retry left for msg %d: %d", m_current_tx_msg_id, retry_left);

            // While retries are left the failed payload simply stays at the head
            // of the msgq and is sent again by pull_packet_from_tx_msgq() below,
            // ahead of everything that was queued after it.
            bool dispose_msg = !retry_left;
            if (dispose_msg) {
                // Give up: drop it from the msgq and clear its retry entry
                LOG_WRN("Giving up on msg %d", m_current_tx_msg_id);
                ptx_drop_msgq_head();
                remove_retry_entry_by_msg_id(m_current_tx_msg_id);
            }
            // Nothing is on air any more
            m_current_tx_msg_id = 0;

#if IS_ENABLED(CONFIG_ZMK_SPLIT_ESB_RF_CH_HOP)
            esb_rf_ch_hop();
#endif /* IS_ENABLED(CONFIG_ZMK_SPLIT_ESB_RF_CH_HOP) */

            esb_flush_tx();
            // Forward an event to the application
            m_event.evt_type = APP_ESB_EVT_TX_FAIL;
            m_callback(&m_event);
            pull_packet_from_tx_msgq();
            break;
        case ESB_EVENT_RX_RECEIVED:
            // LOG_DBG("RX SUCCESS");
            struct esb_payload rx_payload;
            while (esb_read_rx_payload(&rx_payload) == 0) {
                // LOG_DBG("Chunk %d, pipe: %d, len: %d", 
                //     rx_payload.pid, rx_payload.pipe, rx_payload.length);
                uint8_t buf[CONFIG_ESB_MAX_PAYLOAD_LENGTH];
                memcpy(buf, rx_payload.data, rx_payload.length);
#if IS_ENABLED(CONFIG_ZMK_SPLIT_ESB_ENCRYPTION) && IS_ENABLED(CONFIG_ZMK_SPLIT_ROLE_CENTRAL)
                if (m_mode == APP_ESB_MODE_PRX && m_prx_slot_pipe == rx_payload.pipe) {
                    // The ACK of this packet took the queued payload along
                    m_prx_slot_attached = true;
                }
#endif
                // LOG_DBG("Packet len: %d", rx_payload.length);
                // LOG_HEXDUMP_INF(buf, rx_payload.length, "rx_payload");
                m_event.evt_type = APP_ESB_EVT_RX;
                m_event.pipe = rx_payload.pipe;
                m_event.buf = buf;
                m_event.data_length = rx_payload.length;
                m_callback(&m_event);
            }
            if (m_mode == APP_ESB_MODE_PRX) {
              pull_packet_from_tx_msgq();
            }
            break;
    }
}

static int clocks_start(void) {
    int err;
    int res;
    struct onoff_manager *clk_mgr;
    struct onoff_client clk_cli;

    clk_mgr = z_nrf_clock_control_get_onoff(CLOCK_CONTROL_NRF_SUBSYS_HF);
    if (!clk_mgr) {
        LOG_ERR("Unable to get the Clock manager");
        return -ENXIO;
    }

    sys_notify_init_spinwait(&clk_cli.notify);

    err = onoff_request(clk_mgr, &clk_cli);
    if (err < 0) {
        LOG_ERR("Clock request failed: %d", err);
        return err;
    }

    do {
        err = sys_notify_fetch_result(&clk_cli.notify, &res);
        if (!err && res) {
            LOG_ERR("Clock could not be started: %d", res);
            return res;
        }
    } while (err);

    LOG_DBG("HF clock started");
    return 0;
}

static int esb_initialize(app_esb_mode_t mode) {
    int err;
    struct esb_config config = ESB_DEFAULT_CONFIG;

    config.protocol = ESB_PROTOCOL_ESB_DPL;
    config.retransmit_delay = CONFIG_ZMK_SPLIT_ESB_PROTO_TX_RETRANSMIT_DELAY;
    config.retransmit_count = CONFIG_ZMK_SPLIT_ESB_PROTO_TX_RETRANSMIT_COUNT;
#if IS_ENABLED(CONFIG_ZMK_SPLIT_ESB_BITRATE_1MBPS)
    config.bitrate = ESB_BITRATE_1MBPS;
#else
    config.bitrate = ESB_BITRATE_2MBPS;
#endif
    config.use_fast_ramp_up = true;
    config.event_handler = event_handler;
    config.mode = (mode == APP_ESB_MODE_PTX) ? ESB_MODE_PTX : ESB_MODE_PRX;
    config.tx_mode = ESB_TXMODE_MANUAL_START;
    config.selective_auto_ack = true;
#if IS_ENABLED(CONFIG_ZMK_SPLIT_ESB_CTLR_TX_PWR_PLUS_8)
    config.tx_output_power = ESB_TX_POWER_8DBM;
#endif

    err = esb_init(&config);

#if IS_ENABLED(CONFIG_ZMK_SPLIT_ESB_RF_CH_HOP)
    esb_set_rf_channel(esb_rf_ch[esb_rf_ch_idx]);
#endif /* IS_ENABLED(CONFIG_ZMK_SPLIT_ESB_RF_CH_HOP) */

    if (err) {
        return err;
    }

    err = esb_set_base_address_0(esb_base_addr_0);
    if (err) {
        return err;
    }

    err = esb_set_base_address_1(esb_base_addr_1);
    if (err) {
        return err;
    }

    err = esb_set_prefixes(esb_addr_prefix, ARRAY_SIZE(esb_addr_prefix));
    if (err) {
        return err;
    }

    NVIC_SetPriority(RADIO_IRQn, 0);

    if (mode == APP_ESB_MODE_PRX) {
        esb_start_rx();
    }

    return 0;
}

#define ESB_TX_FIFO_REQUE_MAX (CONFIG_ZMK_SPLIT_ESB_PROTO_MSGQ_ITEMS \
                               * CONFIG_ZMK_SPLIT_ESB_PROTO_TX_RETRANSMIT_COUNT)

#if IS_ENABLED(CONFIG_ZMK_SPLIT_ESB_ENCRYPTION)

// Seal the plaintext packet at the head of the msgq into `sealed`.
// Returns 0, -ENOTCONN (PTX: no session yet, the packet has to wait) or
// another error (the packet can not be sent at all).
static int seal_tx_item(const struct tx_item *item, struct esb_payload *sealed) {
    size_t sealed_len = 0;
    int ret = zmk_split_esb_crypto_seal(item->payload.pipe, item->payload.data,
                                        item->payload.length, sealed->data, sizeof(sealed->data),
                                        &sealed_len,
                                        m_mode == APP_ESB_MODE_PTX ? &m_head_memo : NULL);
    if (ret) {
        return ret;
    }
    sealed->pipe = item->payload.pipe;
    sealed->noack = item->payload.noack;
    sealed->length = sealed_len;
    return 0;
}

#if !IS_ENABLED(CONFIG_ZMK_SPLIT_ROLE_CENTRAL)
// PTX: put the pending handshake frame on air. Returns true if it is.
static bool ptx_start_ctrl_frame(void) {
    int ret = esb_write_payload(&m_ctrl_payload);
    if (ret == -ENOMEM) {
        // A packet that never got on air is still in the ESB TX FIFO
        esb_flush_tx();
        ret = esb_write_payload(&m_ctrl_payload);
    }
    if (ret) {
        LOG_WRN("esb_write_payload of handshake frame failed (%d)", ret);
        m_ctrl_pending = false;
        return false;
    }
    if (esb_start_tx() < 0) {
        // Still pending: sent by the next pull
        esb_flush_tx();
        return false;
    }
    m_ctrl_pending = false;
    m_tx_is_ctrl = true;
    return true;
}
#endif

#endif /* IS_ENABLED(CONFIG_ZMK_SPLIT_ESB_ENCRYPTION) */

static int pull_packet_from_tx_msgq_locked(void);

static int pull_packet_from_tx_msgq(void) {
    // Called from threads and from the ESB event interrupt. The lock keeps
    // the "peek, seal, write, start" sequence in one piece; the radio
    // interrupt itself is a zero latency one and not held up by it.
    unsigned int key = irq_lock();
    int ret = pull_packet_from_tx_msgq_locked();
    irq_unlock(key);
    return ret;
}

static int pull_packet_from_tx_msgq_locked(void) {
    int ret = 0;
    int esb_ret;
    struct tx_item item;
    static uint8_t que_was_fulled = 0;

    if (!esb_is_idle() && m_mode == APP_ESB_MODE_PTX) {
        return -EBUSY;
    }

#if IS_ENABLED(CONFIG_ZMK_SPLIT_ESB_ENCRYPTION) && !IS_ENABLED(CONFIG_ZMK_SPLIT_ROLE_CENTRAL)
    if (m_mode == APP_ESB_MODE_PTX && m_ctrl_pending) {
        ptx_start_ctrl_frame();
        // Either it is on air now, or there is nothing sensible to send
        // before it has been.
        return 0;
    }
#endif

    while (k_msgq_peek(&m_msgq_tx_payloads, &item) == 0) {
        const struct esb_payload *tx_payload = &item.payload;

#if IS_ENABLED(CONFIG_ZMK_SPLIT_ESB_ENCRYPTION)
        struct esb_payload sealed;
        if (!item.raw) {
            int seal_ret = seal_tx_item(&item, &sealed);
            if (seal_ret == -ENOTCONN && m_mode == APP_ESB_MODE_PTX) {
                // No session with the central (yet). The handshake has been
                // started; zmk_split_esb_kick_tx() resumes sending when it is
                // done. Until then every failed handshake frame counts as a
                // failed attempt to send this packet (see ESB_EVENT_TX_FAILED).
                return 0;
            } else if (seal_ret) {
                // PRX: no session with that peripheral; or no key at all
                LOG_DBG("Dropping packet for pipe %d: can not seal it (%d)",
                        item.payload.pipe, seal_ret);
                drop_msgq_head(&item);
                remove_retry_entry_by_msg_id(item.msg_id);
                continue;
            }
            tx_payload = &sealed;
        }
#endif

        ret = esb_write_payload(tx_payload);

#if IS_ENABLED(CONFIG_ZMK_SPLIT_ESB_ENCRYPTION) && IS_ENABLED(CONFIG_ZMK_SPLIT_ROLE_CENTRAL)
        if (ret == -ENOMEM && m_mode == APP_ESB_MODE_PRX && CONFIG_ESB_TX_FIFO_SIZE == 1 &&
            !(m_prx_slot_pipe == tx_payload->pipe && m_prx_slot_attached)) {
            // The one slot for ACK payloads is taken: by a payload for a
            // peripheral that may not send anything for a long time, or by
            // an older one for the same peripheral that has not gone out.
            // The handshake needs its answers in the ACK of the very next
            // packet, so the newer payload takes the slot at once. (The
            // branch below also evicts the old one, but only writes the new
            // one on the next RX event - one packet too late.)
            // Not if the old payload is on its way to the same peripheral:
            // ESB would then take the new one for the delivered one and drop
            // it unsent when the next packet comes in.
            esb_flush_tx();
            m_prx_slot_pipe = -1;
            ret = esb_write_payload(tx_payload);
        }
#endif

        if (ret == -ENOMEM) {
            // LOG_WRN("esb_tx_fifo: queue full %d", que_was_fulled);
            // force dequeue, guarding for phantom PRX.
            que_was_fulled++;
            esb_flush_tx();
#if IS_ENABLED(CONFIG_ZMK_SPLIT_ESB_ENCRYPTION) && IS_ENABLED(CONFIG_ZMK_SPLIT_ROLE_CENTRAL)
            m_prx_slot_pipe = -1;
#endif
            if (que_was_fulled >= ESB_TX_FIFO_REQUE_MAX) {
                // dequeue FIFO msg
                drop_msgq_head(&item);
                remove_retry_entry_by_msg_id(item.msg_id);
            }

        } else if (ret == -EMSGSIZE) {
            LOG_WRN("esb_tx_fifo: tx_payload size too large (%d) > CONFIG_ESB_MAX_PAYLOAD_LENGTH (%d)",
                    item.payload.length, CONFIG_ESB_MAX_PAYLOAD_LENGTH);
            // dequeue FIFO msg
            drop_msgq_head(&item);
            remove_retry_entry_by_msg_id(item.msg_id);

        } else if (ret) {
            LOG_WRN("esb_write_payload failed (%d)", ret);
            // Nothing was handed to ESB, so no TX event will ever come for this
            // payload: dequeue FIFO msg and forget its retry entry.
            drop_msgq_head(&item);
            remove_retry_entry_by_msg_id(item.msg_id);

        } else {
            // LOG_DBG("Payload len: %d", item.payload.length);
            if (m_mode == APP_ESB_MODE_PTX) {
                // Bind the TX result to this very packet *before* it goes on
                // air. It is left at the head of the msgq until the TX result
                // is known (see ptx_drop_msgq_head()).
                m_current_tx_msg_id = item.msg_id;
                esb_ret = esb_start_tx();
                if (esb_ret < 0) {
                    // Not on air. The payload is still in the msgq (and in the
                    // ESB TX FIFO, which the -ENOMEM branch above flushes), so
                    // it is written again on the next pull.
                    m_current_tx_msg_id = 0;
                }
                if (esb_ret == -EBUSY) {
                    LOG_DBG("ESB busy, will retry on next event");
                    return -EBUSY;
                } else if (esb_ret == -ENODATA) {
                    LOG_DBG("ESB TX FIFO empty");
                    return 0;
                } else if (esb_ret < 0) {
                    LOG_ERR("esb_start_tx failed (%d)", esb_ret);
                    return esb_ret;
                }
            } else {
                // PRX: the payload is now owned by ESB as an ACK payload
                m_current_tx_msg_id = item.msg_id;
#if IS_ENABLED(CONFIG_ZMK_SPLIT_ESB_ENCRYPTION) && IS_ENABLED(CONFIG_ZMK_SPLIT_ROLE_CENTRAL)
                m_prx_slot_pipe = tx_payload->pipe;
                m_prx_slot_attached = false;
#endif
                drop_msgq_head(&item);
            }
            // LOG_INF("TX evt_msg_id: %d", m_current_tx_msg_id);
            que_was_fulled = 0;
        }

        // One packet per call (the loop only skips packets that were dropped
        // before they got anywhere)
        break;
    }

    return ret;
}

int zmk_split_esb_init(app_esb_mode_t mode, app_esb_callback_t callback) {
    int ret;
    m_callback = callback;
    m_mode = mode;
    ret = clocks_start();
    if (ret < 0) {
        return ret;
    }
#if IS_ENABLED(CONFIG_ZMK_SPLIT_ESB_USE_TIMESLOT)
    LOG_INF("Timeslothandler init");
    zmk_split_esb_timeslot_init(on_timeslot_start_stop);
#else
    ret = zmk_split_esb_set_enable(true);
    if (ret) {
        LOG_ERR("esb enable failed: %d", ret);
    }
#endif
    return 0;
}

int zmk_split_esb_set_enable(bool enabled) {
    m_enabled = enabled;
    if (enabled) {
#if IS_ENABLED(CONFIG_ZMK_SPLIT_ESB_USE_TIMESLOT)
        zmk_split_esb_timeslot_open_session();
#else
        int ret = esb_initialize(m_mode);
        if (ret) {
            LOG_ERR("set_enable: esb_initialize failed: %d", ret);
            return ret;
        }
        m_active = true;
        if (m_mode == APP_ESB_MODE_PTX) {
            clear_retry_table();
            m_current_tx_msg_id = 0;
        }
        pull_packet_from_tx_msgq();
#endif
        return 0;
    } else {
#if IS_ENABLED(CONFIG_ZMK_SPLIT_ESB_USE_TIMESLOT)
        zmk_split_esb_timeslot_close_session();
#else
        m_active = false;
        esb_disable();
#endif
        return 0;
    }
}

int zmk_split_esb_send(app_esb_data_t *tx_packet) {
    int ret = 0;
    struct tx_item item;
    item.msg_id = tx_packet->msg_id;
#if IS_ENABLED(CONFIG_ZMK_SPLIT_ESB_ENCRYPTION)
    item.raw = 0;
#endif
    item.payload.pipe = tx_packet->pipe;
#if IS_ENABLED(CONFIG_ZMK_SPLIT_ESB_PROTO_TX_ACK)
    item.payload.noack = false;
#else
    item.payload.noack = true;
#endif
    if (tx_packet->len > sizeof(item.payload.data)) {
        LOG_WRN("bypass queuing oversized payload (%d)", tx_packet->len);
        return -EMSGSIZE;
    }
    memcpy(item.payload.data, tx_packet->data, tx_packet->len);
    item.payload.length = tx_packet->len;
    if (!item.payload.length) {
        LOG_WRN("bypass queuing null payload");
        return 0;
    }
    // Register the retry budget before the packet becomes visible to the ESB
    // event handler (which runs in interrupt context and may send it at once).
    // The payload itself is not cached here any more: it stays in the msgq
    // until it is ACKed or given up on.
    add_retry_entry(tx_packet->msg_id, tx_packet->max_retry, NULL);
    ret = k_msgq_put(&m_msgq_tx_payloads, &item, K_NO_WAIT);

    if (ret == 0) {
        m_msgq_full_last_time = 0;
    } else if (ret == -ENOMSG) {
        remove_retry_entry_by_msg_id(tx_packet->msg_id);
        uint32_t now = k_uptime_get_32();
        if (!m_msgq_full_last_time) {
            m_msgq_full_last_time = now;
        }
        if (now - m_msgq_full_last_time > CONFIG_ZMK_SPLIT_ESB_MSGQ_FULL_TIMEOUT_MS) {
            LOG_WRN("Msgq full for %dms, clearing msgq and retry table", 
                CONFIG_ZMK_SPLIT_ESB_MSGQ_FULL_TIMEOUT_MS);
            k_msgq_purge(&m_msgq_tx_payloads);
            clear_retry_table();
            m_current_tx_msg_id = 0;
#if IS_ENABLED(CONFIG_ZMK_SPLIT_ESB_ENCRYPTION)
            memset(&m_head_memo, 0, sizeof(m_head_memo));
#if IS_ENABLED(CONFIG_ZMK_SPLIT_ROLE_CENTRAL)
            m_prx_slot_pipe = -1;
#endif
#endif
            if (m_active) {
                esb_flush_tx(); 
            }
            m_msgq_full_last_time = 0;
        }
    } else {
        LOG_DBG("Failed to queue esb tx_payload_q (%d)", ret);
    }
    if (m_active) {
        pull_packet_from_tx_msgq();
    }
    return ret;
}

#if IS_ENABLED(CONFIG_ZMK_SPLIT_ESB_ENCRYPTION)

int zmk_split_esb_send_ctrl(uint8_t pipe, const uint8_t *data, size_t len) {
    struct esb_payload *payload;
    unsigned int key;
    int ret = 0;

    if (!len || len > CONFIG_ESB_MAX_PAYLOAD_LENGTH) {
        return -EMSGSIZE;
    }

    key = irq_lock();

#if IS_ENABLED(CONFIG_ZMK_SPLIT_ROLE_CENTRAL)
    // PRX: an ACK payload like any other, but not to be sealed
    struct tx_item item;
    item.msg_id = 0;
    item.raw = 1;
    payload = &item.payload;
#else
    // PTX: replaces a frame that has not been sent yet
    payload = &m_ctrl_payload;
#endif

    payload->pipe = pipe;
#if IS_ENABLED(CONFIG_ZMK_SPLIT_ESB_PROTO_TX_ACK)
    payload->noack = false;
#else
    payload->noack = true;
#endif
    memcpy(payload->data, data, len);
    payload->length = len;

#if IS_ENABLED(CONFIG_ZMK_SPLIT_ROLE_CENTRAL)
    ret = k_msgq_put(&m_msgq_tx_payloads, &item, K_NO_WAIT);
#else
    m_ctrl_pending = true;
#endif

    irq_unlock(key);

    if (m_active) {
        pull_packet_from_tx_msgq();
    }
    return ret;
}

void zmk_split_esb_kick_tx(void) {
    if (m_active) {
        pull_packet_from_tx_msgq();
    }
}

void zmk_split_esb_purge_tx(void) {
    unsigned int key = irq_lock();

    // Same as when the msgq stays full: a packet that is on air right now
    // finishes on its own, its result is not attributed to anything.
    k_msgq_purge(&m_msgq_tx_payloads);
    clear_retry_table();
    m_current_tx_msg_id = 0;
    memset(&m_head_memo, 0, sizeof(m_head_memo));

    irq_unlock(key);
}

#endif /* IS_ENABLED(CONFIG_ZMK_SPLIT_ESB_ENCRYPTION) */

#if IS_ENABLED(CONFIG_ZMK_SPLIT_ESB_USE_TIMESLOT)
static int app_esb_suspend(void) {
    m_active = false;
    if (m_mode == APP_ESB_MODE_PTX) {
        uint32_t irq_key = irq_lock();

        irq_disable(RADIO_IRQn);
        NVIC_DisableIRQ(RADIO_IRQn);

        NRF_RADIO->SHORTS = 0;

        NRF_RADIO->EVENTS_DISABLED = 0;
        NRF_RADIO->TASKS_DISABLE = 1;
        while (NRF_RADIO->EVENTS_DISABLED == 0);

        NRF_TIMER2->TASKS_STOP = 1;
        NRF_RADIO->INTENCLR = 0xFFFFFFFF;
        
        esb_disable();

        NVIC_ClearPendingIRQ(RADIO_IRQn);

        irq_unlock(irq_key);
    }
    else {
        esb_stop_rx();
    }

    // Todo: Figure out how to use the esb_suspend() function 
    // rather than having to disable at the end of every timeslot
    //esb_suspend();
    return 0;
}

static int app_esb_resume(void) {
    if (m_mode == APP_ESB_MODE_PTX) {
        int err = esb_initialize(m_mode);
        m_active = true;
        clear_retry_table();
        m_current_tx_msg_id = 0;
        pull_packet_from_tx_msgq();
        return err;
    }
    else {
        int err = esb_initialize(m_mode);
        m_active = true;
        pull_packet_from_tx_msgq();
        return err;
    }
}

/* Callback function signalling that a timeslot is started or stopped */
static void on_timeslot_start_stop(zmk_split_esb_timeslot_callback_type_t type) {
    switch (type) {
        case APP_TS_STARTED:
            app_esb_resume();
            break;
        case APP_TS_STOPPED:
            app_esb_suspend();
            break;
    }
}
#endif

static int on_activity_state(const zmk_event_t *eh) {
    struct zmk_activity_state_changed *state_ev = as_zmk_activity_state_changed(eh);
    if (!state_ev) {
        return 0;
    }

#if IS_ENABLED(CONFIG_ZMK_SPLIT_ESB_USE_TIMESLOT)
    if (m_mode == APP_ESB_MODE_PTX) {
        if (state_ev->state != ZMK_ACTIVITY_ACTIVE && m_enabled) {
            zmk_split_esb_set_enable(false);
        }
        else if (state_ev->state == ZMK_ACTIVITY_ACTIVE && !m_enabled) {
            zmk_split_esb_set_enable(true);
        }
    }
#endif

    return 0;
}

ZMK_LISTENER(zmk_split_esb_idle_sleeper, on_activity_state);
ZMK_SUBSCRIPTION(zmk_split_esb_idle_sleeper, zmk_activity_state_changed);
