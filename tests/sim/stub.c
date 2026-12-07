// Per-role fake Zephyr kernel + fake ESB radio. Compiled once per device.
#include "stub.h"
#define N(x) sim_##x

unsigned int irq_lock(void) { return 0; }
void irq_unlock(unsigned int key) {}
int64_t k_uptime_get(void) { return sim_time_us / 1000; }
uint32_t k_uptime_get_32(void) { return (uint32_t)(sim_time_us / 1000); }
uint32_t k_cycle_get_32(void) { return (uint32_t)(sim_time_us * 32 / 1000) + 0x1234 * SIM_ID; }
void k_sleep(k_timeout_t t) {}

int k_msgq_put(struct k_msgq *q, const void *d, k_timeout_t t) {
    if (q->count >= q->max) return -ENOMSG;
    memcpy(q->buf + ((q->head + q->count) % q->max) * q->item, d, q->item);
    q->count++;
    return 0;
}
int k_msgq_peek(struct k_msgq *q, void *d) {
    if (!q->count) return -ENOMSG;
    memcpy(d, q->buf + q->head * q->item, q->item);
    return 0;
}
int k_msgq_get(struct k_msgq *q, void *d, k_timeout_t t) {
    if (k_msgq_peek(q, d)) return -ENOMSG;
    q->head = (q->head + 1) % q->max;
    q->count--;
    return 0;
}
void k_msgq_purge(struct k_msgq *q) { q->head = q->count = 0; }

static struct k_work *works[8];
static struct k_work_delayable *dworks[8];
int k_work_submit(struct k_work *w) {
    for (int i = 0; i < 8; i++) { if (works[i] == w) break; if (!works[i]) { works[i] = w; break; } }
    if (!w->pending) { w->pending = true; w->deadline = sim_time_us + sim_work_delay_us; }
    return 0;
}
static void dwork_reg(struct k_work_delayable *w) {
    for (int i = 0; i < 8; i++) { if (dworks[i] == w) return; if (!dworks[i]) { dworks[i] = w; return; } }
    printf("!!! too many delayable works\n");
}
int k_work_reschedule(struct k_work_delayable *w, k_timeout_t t) {
    dwork_reg(w); w->pending = true; w->deadline = sim_time_us + t * 1000; return 0;
}
int k_work_schedule(struct k_work_delayable *w, k_timeout_t t) {
    if (w->pending) return 0;
    return k_work_reschedule(w, t);
}
int k_work_cancel_delayable(struct k_work_delayable *w) { w->pending = false; return 0; }
void N(run_timers)(void) {
    for (int i = 0; i < 8; i++) {
        struct k_work *w = works[i];
        if (w && w->pending && w->deadline <= sim_time_us) { w->pending = false; w->fn(w); }
    }
    for (int i = 0; i < 8; i++) {
        struct k_work_delayable *w = dworks[i];
        if (w && w->pending && w->deadline <= sim_time_us) { w->pending = false; w->work.fn(&w->work); }
    }
}
const struct device sim_entropy_dev;
int entropy_get_entropy(const struct device *d, uint8_t *buf, uint16_t len) { sim_random_bytes(buf, len); return 0; }

void ring_buf_init(struct ring_buf *r, uint32_t size, uint8_t *data) { r->buf = data; r->size = size; r->head = r->len = 0; }
uint32_t ring_buf_put(struct ring_buf *r, const uint8_t *d, uint32_t n) {
    if (n > r->size - r->len) n = r->size - r->len;
    for (uint32_t i = 0; i < n; i++) r->buf[(r->head + r->len + i) % r->size] = d[i];
    r->len += n; return n;
}
uint32_t ring_buf_peek(struct ring_buf *r, uint8_t *d, uint32_t n) {
    if (n > r->len) n = r->len;
    for (uint32_t i = 0; i < n; i++) d[i] = r->buf[(r->head + i) % r->size];
    return n;
}
uint32_t ring_buf_get(struct ring_buf *r, uint8_t *d, uint32_t n) {
    n = ring_buf_peek(r, d, n); r->head = (r->head + n) % r->size; r->len -= n; return n;
}
static uint32_t claimed;
uint32_t ring_buf_get_claim(struct ring_buf *r, uint8_t **d, uint32_t n) {
    uint32_t avail = r->len - claimed, pos = (r->head + claimed) % r->size;
    if (n > avail) n = avail;
    if (n > r->size - pos) n = r->size - pos;
    *d = &r->buf[pos]; claimed += n; return n;
}
int ring_buf_get_finish(struct ring_buf *r, uint32_t n) {
    claimed = 0; if (n > r->len) return -EINVAL; r->head = (r->head + n) % r->size; r->len -= n; return 0;
}
uint32_t crc32_ieee(const uint8_t *d, size_t n) {
    uint32_t c = 0xFFFFFFFF;
    for (size_t i = 0; i < n; i++) { c ^= d[i]; for (int k = 0; k < 8; k++) c = (c >> 1) ^ (0xEDB88320 & -(c & 1)); }
    return ~c;
}

/* ---------------- fake ESB ----------------
 * PTX: a TX FIFO of one packet. PRX: ACK payloads as in nrf/subsys/esb/esb.c
 * (on_radio_disabled_rx_dpl): a TX FIFO of CONFIG_ESB_TX_FIFO_SIZE payloads
 * shared by all pipes; a payload is attached to the ACK of the next packet on
 * its pipe and removed (TX_SUCCESS) when the packet after that one arrives. */
#ifndef CONFIG_ESB_TX_FIFO_SIZE
#define CONFIG_ESB_TX_FIFO_SIZE 1
#endif
static esb_event_handler handler;
static int mode;
static bool busy;
static struct esb_payload txf; static int txf_count;
static uint8_t pids[8];
static uint32_t channel;
static struct esb_payload rxf[8]; static int rxf_count;
static struct { uint8_t pid; uint32_t crc; bool valid; bool ack_payload; } rxinfo[8];
static struct esb_payload ackf[CONFIG_ESB_TX_FIFO_SIZE]; static int ackf_count;

int esb_init(const struct esb_config *c) { handler = c->event_handler; mode = c->mode; busy = false; return 0; }
int esb_set_base_address_0(const uint8_t *a) { return 0; }
int esb_set_base_address_1(const uint8_t *a) { return 0; }
int esb_set_prefixes(const uint8_t *a, uint8_t n) { return 0; }
int esb_start_rx(void) { return 0; }
int esb_stop_rx(void) { return 0; }
void esb_disable(void) {}
bool esb_is_idle(void) { return mode == ESB_MODE_PTX ? !busy : false; }
int esb_set_rf_channel(uint32_t ch) { if (!esb_is_idle()) return -EBUSY; channel = ch; return 0; }
int esb_flush_tx(void) { txf_count = 0; ackf_count = 0; return 0; }
int esb_write_payload(const struct esb_payload *p) {
    if (p->length == 0 || p->length > CONFIG_ESB_MAX_PAYLOAD_LENGTH) return -EMSGSIZE;
    if (mode != ESB_MODE_PTX) {
        if (ackf_count >= CONFIG_ESB_TX_FIFO_SIZE) return -ENOMEM;
        ackf[ackf_count++] = *p;
        return 0;
    }
    if (txf_count >= 1) return -ENOMEM;
    txf = *p; pids[p->pipe] = (pids[p->pipe] + 1) % 4; txf.pid = pids[p->pipe]; txf_count = 1;
    return 0;
}
int esb_start_tx(void) {
    if (busy) return -EBUSY;
    if (!txf_count) return -ENODATA;
    busy = true; return 0;
}
int esb_read_rx_payload(struct esb_payload *p) {
    if (!rxf_count) return -ENODATA;
    *p = rxf[0]; memmove(&rxf[0], &rxf[1], sizeof(rxf[0]) * --rxf_count); return 0;
}
/* harness side */
bool N(inflight)(struct esb_payload *out) { if (busy && out) *out = txf; return busy; }
uint32_t N(channel)(void) { return channel; }
/* PTX: the transmission is over. ack: payload of the ACK, if it had one */
void N(tx_done)(bool success, const struct esb_payload *ack) {
    struct esb_evt e = {success ? ESB_EVENT_TX_SUCCESS : ESB_EVENT_TX_FAILED, 1};
    bool got = success && ack && ack->length && rxf_count < 8;
    busy = false; if (success) txf_count = 0;
    if (got) rxf[rxf_count++] = *ack;
    handler(&e);
    if (got) { struct esb_evt r = {ESB_EVENT_RX_RECEIVED, 0}; handler(&r); }
}
static int ackf_find(uint8_t pipe) { for (int i = 0; i < ackf_count; i++) if (ackf[i].pipe == pipe) return i; return -1; }
/* PRX: a packet arrives. Returns false if it is an ESB level duplicate.
 * *ack gets the payload that goes out with the ACK (length 0: none). */
bool N(rx)(const struct esb_payload *p, struct esb_payload *ack) {
    uint32_t crc = 2166136261u; /* FNV-1a over pid+payload, stands in for the on-air CRC16 */
    bool dup, tx_success = false;
    int idx;
    crc = (crc ^ p->pid) * 16777619u; for (int i = 0; i < p->length; i++) crc = (crc ^ p->data[i]) * 16777619u;
    dup = rxinfo[p->pipe].valid && rxinfo[p->pipe].pid == p->pid && rxinfo[p->pipe].crc == crc;
    rxinfo[p->pipe].valid = true; rxinfo[p->pipe].pid = p->pid; rxinfo[p->pipe].crc = crc;

    ack->length = 0;
    idx = ackf_find(p->pipe);
    if (ackf_count > 0 && idx >= 0) {
        if (rxinfo[p->pipe].ack_payload && !dup) {
            memmove(&ackf[idx], &ackf[idx + 1], sizeof(ackf[0]) * (ackf_count - idx - 1));
            ackf_count--;
            idx = ackf_find(p->pipe);
            tx_success = true;
        }
        if (idx >= 0) { rxinfo[p->pipe].ack_payload = true; *ack = ackf[idx]; }
        else rxinfo[p->pipe].ack_payload = false;
    } else {
        rxinfo[p->pipe].ack_payload = false;
    }

    if (tx_success) { struct esb_evt e = {ESB_EVENT_TX_SUCCESS, 1}; handler(&e); }
    if (dup) return false;
    if (rxf_count >= 8) return true; /* RX FIFO full: dropped, as in esb.c (not ACKed there; rare) */
    rxf[rxf_count++] = *p;
    struct esb_evt e = {ESB_EVENT_RX_RECEIVED, 0};
    handler(&e);
    return true;
}

/* ---------------- ZMK glue ---------------- */
int sim_role_init(void);
int N(init)(void) { return sim_role_init(); }
void sim_host_event(uint8_t source, uint8_t pos, bool pressed);
void sim_host_other(uint8_t source, int type, int value);
void sim_periph_command(uint8_t id, int type, int value);
#ifdef SIM_CENTRAL
extern const struct zmk_split_transport_central esb_central;
const struct zmk_split_transport_central *active_transport = &esb_central;
int zmk_split_transport_central_peripheral_event_handler(const struct zmk_split_transport_central *t, uint8_t source, struct zmk_split_transport_peripheral_event ev) {
    if (ev.type == ZMK_SPLIT_TRANSPORT_PERIPHERAL_EVENT_TYPE_KEY_POSITION_EVENT)
        sim_host_event(source, ev.data.key_position_event.position, ev.data.key_position_event.pressed);
    else if (ev.type == ZMK_SPLIT_TRANSPORT_PERIPHERAL_EVENT_TYPE_BATTERY_EVENT)
        sim_host_other(source, ev.type, ev.data.battery_event.level);
    else
        printf("!!! central got unknown event type %d\n", ev.type);
    return 0;
}
int raise_zmk_position_state_changed(struct zmk_position_state_changed ev) { sim_host_event(ev.source, ev.position, ev.state); return 0; }
void N(command)(uint8_t source, uint8_t value) {
    struct zmk_split_transport_central_command cmd = {.type = ZMK_SPLIT_TRANSPORT_CENTRAL_CMD_TYPE_SET_HID_INDICATORS, .data = {.set_hid_indicators = {value}}};
    esb_central.api->send_command(source, cmd);
}
#else
extern const struct zmk_split_transport_peripheral esb_peripheral;
int zmk_split_transport_peripheral_command_handler(const struct zmk_split_transport_peripheral *t, struct zmk_split_transport_central_command cmd) {
    sim_periph_command(SIM_ID, cmd.type, cmd.type == ZMK_SPLIT_TRANSPORT_CENTRAL_CMD_TYPE_SET_HID_INDICATORS ? cmd.data.set_hid_indicators.indicators : -1);
    return 0;
}
void N(key)(uint8_t pos, bool pressed) {
    struct zmk_split_transport_peripheral_event ev = {.type = ZMK_SPLIT_TRANSPORT_PERIPHERAL_EVENT_TYPE_KEY_POSITION_EVENT, .data = {.key_position_event = {pos, pressed}}};
    esb_peripheral.api->report_event(&ev);
}
void N(battery)(uint8_t level) {
    struct zmk_split_transport_peripheral_event ev = {.type = ZMK_SPLIT_TRANSPORT_PERIPHERAL_EVENT_TYPE_BATTERY_EVENT, .data = {.battery_event = {level}}};
    esb_peripheral.api->report_event(&ev);
}
#endif
