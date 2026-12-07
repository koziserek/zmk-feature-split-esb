#pragma once
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <string.h>
#include <stdio.h>
#include <errno.h>
#include <sys/types.h>

/* ---- Zephyr-ish basics ---- */
#define __packed __attribute__((packed))
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
#define BIT(n) (1UL << (n))
#define MIN(a, b) ((a) < (b) ? (a) : (b))
#define MAX(a, b) ((a) > (b) ? (a) : (b))
#define WRITE_BIT(var, bit, set) ((var) = (set) ? ((var) | BIT(bit)) : ((var) & ~BIT(bit)))
#define BUILD_ASSERT(c, ...) _Static_assert(c, "" __VA_ARGS__)
#define __ASSERT_EVAL(expr1, expr2, test, fmt, ...) expr1
#define ARG_UNUSED(x) (void)(x)
#define _ISEN_1 0,
#define _ISEN3(ignore, val, ...) val
#define _ISEN2(x) _ISEN3(x 1, 0)
#define _ISEN1(x) _ISEN2(_ISEN_##x)
#define IS_ENABLED(x) _ISEN1(x)
#define LISTIFY3(F) F(0, _), F(1, _), F(2, _)
#define LISTIFY1(F) F(0, _)
#define _CAT(a, b) a##b
#define LISTIFY(n, F, sep) _CAT(LISTIFY, n)(F)

extern int sim_log_level;
extern const char *sim_role;
extern int64_t sim_time_us;
#define SIMLOG(lvl, tag, ...)                                                                      \
    do {                                                                                           \
        if (sim_log_level >= lvl) {                                                                \
            printf("[%8.1fms %s] " tag, sim_time_us / 1000.0, sim_role);                           \
            printf(__VA_ARGS__);                                                                   \
            printf("\n");                                                                          \
        }                                                                                          \
    } while (0)
#define LOG_DBG(...) SIMLOG(3, "D: ", __VA_ARGS__)
#define LOG_INF(...) SIMLOG(2, "I: ", __VA_ARGS__)
#define LOG_WRN(...) SIMLOG(1, "W: ", __VA_ARGS__)
#define LOG_ERR(...) SIMLOG(0, "E: ", __VA_ARGS__)
#define LOG_HEXDUMP_DBG(...)
#define LOG_HEXDUMP_INF(...)
#define LOG_MODULE_REGISTER(...)
#define LOG_MODULE_DECLARE(...)

unsigned int irq_lock(void);
void irq_unlock(unsigned int key);
int64_t k_uptime_get(void);
uint32_t k_uptime_get_32(void);
uint32_t k_cycle_get_32(void);
typedef int64_t k_timeout_t;
#define K_MSEC(ms) ((k_timeout_t)(ms))
#define K_NO_WAIT ((k_timeout_t)0)
void k_sleep(k_timeout_t t);

/* msgq */
struct k_msgq { char *buf; size_t item; size_t max; size_t head; size_t count; };
#define K_MSGQ_DEFINE(name, isz, n, align)                                                         \
    static char name##_buf[(isz) * (n)];                                                           \
    static struct k_msgq name = {name##_buf, isz, n, 0, 0}
int k_msgq_put(struct k_msgq *q, const void *d, k_timeout_t t);
int k_msgq_get(struct k_msgq *q, void *d, k_timeout_t t);
int k_msgq_peek(struct k_msgq *q, void *d);
void k_msgq_purge(struct k_msgq *q);

/* semaphore (unused) */
#define K_SEM_DEFINE(name, a, b) int name __attribute__((unused))

/* work: runs on the "system workqueue", i.e. from run_timers(), not in the
 * caller's (interrupt) context. Plain work items start sim_work_delay_us late. */
struct k_work { void (*fn)(struct k_work *); int64_t deadline; bool pending; };
struct k_work_delayable { struct k_work work; int64_t deadline; bool pending; };
#define K_WORK_DEFINE(name, f) struct k_work name = {f, 0, false}
#define K_WORK_DELAYABLE_DEFINE(name, f) struct k_work_delayable name = {{f, 0, false}, 0, false}
int k_work_submit(struct k_work *w);
int k_work_schedule(struct k_work_delayable *w, k_timeout_t t);
int k_work_reschedule(struct k_work_delayable *w, k_timeout_t t);
int k_work_cancel_delayable(struct k_work_delayable *w);
extern int64_t sim_work_delay_us;

/* atomic */
typedef long atomic_t;
static inline bool atomic_cas(atomic_t *t, long o, long n) { if (*t == o) { *t = n; return true; } return false; }
static inline long atomic_get(const atomic_t *t) { return *t; }
static inline long atomic_set(atomic_t *t, long v) { long o = *t; *t = v; return o; }

/* entropy device */
struct device { int x; };
extern const struct device sim_entropy_dev;
#define DT_CHOSEN(x) 0
#define DEVICE_DT_GET(x) (&sim_entropy_dev)
static inline bool device_is_ready(const struct device *d) { return true; }
int entropy_get_entropy(const struct device *d, uint8_t *buf, uint16_t len);
void sim_random_bytes(uint8_t *buf, size_t len);

/* ring buffer */
struct ring_buf { uint8_t *buf; uint32_t size; uint32_t head; uint32_t len; };
#define RING_BUF_DECLARE(name, sz)                                                                 \
    static uint8_t name##_data[sz];                                                                \
    struct ring_buf name = {name##_data, sz, 0, 0}
void ring_buf_init(struct ring_buf *r, uint32_t size, uint8_t *data);
uint32_t ring_buf_put(struct ring_buf *r, const uint8_t *d, uint32_t n);
uint32_t ring_buf_get(struct ring_buf *r, uint8_t *d, uint32_t n);
uint32_t ring_buf_peek(struct ring_buf *r, uint8_t *d, uint32_t n);
uint32_t ring_buf_get_claim(struct ring_buf *r, uint8_t **d, uint32_t n);
int ring_buf_get_finish(struct ring_buf *r, uint32_t n);
static inline uint32_t ring_buf_size_get(struct ring_buf *r) { return r->len; }
static inline uint32_t ring_buf_space_get(struct ring_buf *r) { return r->size - r->len; }
static inline uint32_t ring_buf_capacity_get(struct ring_buf *r) { return r->size; }
static inline bool ring_buf_is_empty(struct ring_buf *r) { return r->len == 0; }
static inline void ring_buf_reset(struct ring_buf *r) { r->head = r->len = 0; }

uint32_t crc32_ieee(const uint8_t *d, size_t n);

/* init / clock junk */
#define SYS_INIT(fn, lvl, prio) int sim_role_init(void) { return fn(); }
#define APPLICATION
#define CONFIG_KERNEL_INIT_PRIORITY_DEFAULT 0
struct onoff_manager { int x; };
struct onoff_client { int notify; };
#define CLOCK_CONTROL_NRF_SUBSYS_HF 0
static inline struct onoff_manager *z_nrf_clock_control_get_onoff(int x) { static struct onoff_manager m; return &m; }
static inline void sys_notify_init_spinwait(int *n) {}
static inline int onoff_request(struct onoff_manager *m, struct onoff_client *c) { return 0; }
static inline int sys_notify_fetch_result(int *n, int *res) { *res = 0; return 0; }
#define NVIC_SetPriority(a, b)
#define RADIO_IRQn 1

/* devicetree junk for app_esb.c */
#define DT_HAS_COMPAT_STATUS_OKAY(x) 1
#define DT_INST_NODE_HAS_PROP(i, p) 1
#define DT_INST_PROP_LEN(i, p) DTLEN_##p
#define DTLEN_base_addr_0 4
#define DTLEN_base_addr_1 4
#define DTLEN_addr_prefix 8
#define DT_INST_PROP(i, p) {0}

/* ---- ESB ---- */
struct esb_payload { uint8_t length, pipe; int8_t rssi; uint8_t noack, pid; uint8_t data[CONFIG_ESB_MAX_PAYLOAD_LENGTH]; };
enum esb_evt_id { ESB_EVENT_TX_SUCCESS, ESB_EVENT_TX_FAILED, ESB_EVENT_RX_RECEIVED };
struct esb_evt { enum esb_evt_id evt_id; uint32_t tx_attempts; };
typedef void (*esb_event_handler)(const struct esb_evt *event);
enum { ESB_PROTOCOL_ESB_DPL, ESB_BITRATE_1MBPS, ESB_BITRATE_2MBPS, ESB_MODE_PTX, ESB_MODE_PRX, ESB_TXMODE_MANUAL_START, ESB_TX_POWER_8DBM };
struct esb_config { int protocol, mode, bitrate, tx_mode, tx_output_power; esb_event_handler event_handler; uint16_t retransmit_delay, retransmit_count; bool selective_auto_ack, use_fast_ramp_up; };
#define ESB_DEFAULT_CONFIG {0}
int esb_init(const struct esb_config *c);
int esb_set_base_address_0(const uint8_t *a);
int esb_set_base_address_1(const uint8_t *a);
int esb_set_prefixes(const uint8_t *a, uint8_t n);
int esb_start_rx(void);
int esb_stop_rx(void);
int esb_start_tx(void);
int esb_write_payload(const struct esb_payload *p);
int esb_read_rx_payload(struct esb_payload *p);
int esb_flush_tx(void);
int esb_set_rf_channel(uint32_t ch);
bool esb_is_idle(void);
void esb_disable(void);

/* ---- ZMK ---- */
typedef struct { int x; } zmk_event_t;
struct zmk_activity_state_changed { int state; };
#define ZMK_ACTIVITY_ACTIVE 0
static inline struct zmk_activity_state_changed *as_zmk_activity_state_changed(const zmk_event_t *e) { return NULL; }
#define ZMK_LISTENER(n, f) static void *n##_unused __attribute__((unused)) = f
#define ZMK_SUBSCRIPTION(n, e)
typedef uint8_t zmk_hid_indicators_t;
struct sensor_value { int32_t val1, val2; };
enum sensor_channel { SC_X };
struct zmk_sensor_channel_data { struct sensor_value value; enum sensor_channel channel; } __packed;
struct zmk_position_state_changed { uint8_t source; uint32_t position; bool state; int64_t timestamp; };
int raise_zmk_position_state_changed(struct zmk_position_state_changed ev);

enum zmk_split_transport_connections_status { ZMK_SPLIT_TRANSPORT_CONNECTIONS_STATUS_DISCONNECTED = 0, ZMK_SPLIT_TRANSPORT_CONNECTIONS_STATUS_SOME_CONNECTED, ZMK_SPLIT_TRANSPORT_CONNECTIONS_STATUS_ALL_CONNECTED };
struct zmk_split_transport_status { bool available; bool enabled; enum zmk_split_transport_connections_status connections; };
enum zmk_split_transport_peripheral_event_type {
    ZMK_SPLIT_TRANSPORT_PERIPHERAL_EVENT_TYPE_KEY_POSITION_EVENT,
    ZMK_SPLIT_TRANSPORT_PERIPHERAL_EVENT_TYPE_SENSOR_EVENT,
    ZMK_SPLIT_TRANSPORT_PERIPHERAL_EVENT_TYPE_INPUT_EVENT,
    ZMK_SPLIT_TRANSPORT_PERIPHERAL_EVENT_TYPE_BATTERY_EVENT,
};
struct zmk_split_transport_peripheral_event {
    enum zmk_split_transport_peripheral_event_type type;
    union {
        struct { uint8_t position; uint8_t pressed; } key_position_event;
        struct { struct zmk_sensor_channel_data channel_data; uint8_t sensor_index; } sensor_event;
        struct { uint8_t reg; uint8_t sync; uint8_t type; uint16_t code; int32_t value; } input_event;
        struct { uint8_t level; } battery_event;
    } data;
} __packed;
enum zmk_split_transport_central_command_type {
    ZMK_SPLIT_TRANSPORT_CENTRAL_CMD_TYPE_POLL_EVENTS,
    ZMK_SPLIT_TRANSPORT_CENTRAL_CMD_TYPE_INVOKE_BEHAVIOR,
    ZMK_SPLIT_TRANSPORT_CENTRAL_CMD_TYPE_SET_PHYSICAL_LAYOUT,
    ZMK_SPLIT_TRANSPORT_CENTRAL_CMD_TYPE_SET_HID_INDICATORS,
} __packed;
struct zmk_split_transport_central_command {
    enum zmk_split_transport_central_command_type type;
    union {
        struct { char behavior_dev[16]; uint32_t param1, param2; uint32_t position; uint8_t event_source; uint8_t state; } invoke_behavior;
        struct { uint8_t layout_idx; } set_physical_layout;
        struct { zmk_hid_indicators_t indicators; } set_hid_indicators;
    } data;
} __packed;

struct zmk_split_transport_central;
struct zmk_split_transport_peripheral;
typedef int (*zmk_split_transport_central_status_changed_cb_t)(const struct zmk_split_transport_central *t, struct zmk_split_transport_status s);
typedef int (*zmk_split_transport_peripheral_status_changed_cb_t)(const struct zmk_split_transport_peripheral *t, struct zmk_split_transport_status s);
struct zmk_split_transport_central_api {
    int (*send_command)(uint8_t source, struct zmk_split_transport_central_command cmd);
    int (*get_available_source_ids)(uint8_t *sources);
    int (*set_enabled)(bool);
    int (*set_status_callback)(zmk_split_transport_central_status_changed_cb_t cb);
    struct zmk_split_transport_status (*get_status)(void);
};
struct zmk_split_transport_peripheral_api {
    int (*report_event)(const struct zmk_split_transport_peripheral_event *event);
    int (*set_enabled)(bool);
    int (*set_status_callback)(zmk_split_transport_peripheral_status_changed_cb_t cb);
    struct zmk_split_transport_status (*get_status)(void);
};
struct zmk_split_transport_central { const struct zmk_split_transport_central_api *api; };
struct zmk_split_transport_peripheral { const struct zmk_split_transport_peripheral_api *api; };
#define ZMK_SPLIT_TRANSPORT_CENTRAL_REGISTER(name, a, prio) const struct zmk_split_transport_central name = {a}
#define ZMK_SPLIT_TRANSPORT_PERIPHERAL_REGISTER(name, a, prio) const struct zmk_split_transport_peripheral name = {a}
int zmk_split_transport_central_peripheral_event_handler(const struct zmk_split_transport_central *t, uint8_t source, struct zmk_split_transport_peripheral_event ev);
int zmk_split_transport_peripheral_command_handler(const struct zmk_split_transport_peripheral *t, struct zmk_split_transport_central_command cmd);
