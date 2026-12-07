// Link simulation: two peripherals (ESB PTX) + one central (ESB PRX) built
// from the module sources, typing over a lossy channel, with reboots of
// either side and an attacker who replays recorded packets.
//
// usage: sim <libdir> [seed] [seconds] [p_bad] [loglevel]
// env:   C_REBOOT_S   mean time between dongle reboots (0: never)
//        C_DOWN_MS    how long the dongle stays off at a reboot
//        P_REBOOT_S   mean time between reboots of each half (0: never)
//        ATTACK_HZ    replayed packets per second injected at the dongle (and
//                     now and then as a faked ACK payload at a half)
//        WORK_US      latency of the system workqueue of all devices
//        SLOW_TYPING  1: single taps with pauses of seconds (default: fast, continuous typing)
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <unistd.h>

struct esb_payload { uint8_t length, pipe; int8_t rssi; uint8_t noack, pid; uint8_t data[48]; };

/* shared with the device libraries */
int sim_log_level = 0; const char *sim_role = "?"; int64_t sim_time_us; int64_t sim_work_delay_us = 200;
void sim_random_bytes(uint8_t *buf, size_t len) {
    static FILE *f; if (!f) f = fopen("/dev/urandom", "rb");
    if (fread(buf, 1, len, f) != len) abort();
}

struct dev {
    const char *name; void *h; int boots;
    int (*init)(void); void (*run_timers)(void); bool (*inflight)(struct esb_payload *);
    void (*tx_done)(bool, const struct esb_payload *); uint32_t (*channel)(void);
    bool (*rx)(const struct esb_payload *, struct esb_payload *);
    void (*key)(uint8_t, bool); void (*battery)(uint8_t); void (*command)(uint8_t, uint8_t);
    /* link state of a peripheral */
    bool alive; int64_t up_at; int64_t done_at; bool pending, ok; struct esb_payload ack;
    long cycles, fails, acklost; int64_t next_reboot, next_batt; uint8_t batt;
};
static const char *libdir;
static void boot(struct dev *d) {
    char src[512], dst[512], cmd[1100];
    if (d->h) dlclose(d->h);
    snprintf(src, sizeof(src), "%s/lib%s.so", libdir, d->name);
    snprintf(dst, sizeof(dst), "%s/boot_%d_%s_%d.so", libdir, (int)getpid(), d->name, d->boots++);
    snprintf(cmd, sizeof(cmd), "cp %s %s", src, dst);
    if (system(cmd)) abort();
    d->h = dlopen(dst, RTLD_NOW | RTLD_LOCAL);
    if (!d->h) { printf("dlopen: %s\n", dlerror()); abort(); }
    unlink(dst);
    d->init = dlsym(d->h, "sim_init"); d->run_timers = dlsym(d->h, "sim_run_timers");
    d->inflight = dlsym(d->h, "sim_inflight"); d->tx_done = dlsym(d->h, "sim_tx_done");
    d->channel = dlsym(d->h, "sim_channel"); d->rx = dlsym(d->h, "sim_rx");
    d->key = dlsym(d->h, "sim_key"); d->battery = dlsym(d->h, "sim_battery"); d->command = dlsym(d->h, "sim_command");
    d->alive = true; d->pending = false;
    sim_role = d->name; d->init();
}

#define NKEYS 34
#define EXCUSE_US 3000000 /* after a reboot: what happens to keys is judged separately */
static bool phys[NKEYS], host[NKEYS], pend_press[NKEYS];
static int64_t press_t[NKEYS], mismatch_since[NKEYS];
static bool counted[NKEYS], mismatch_exc[NKEYS];
static int64_t last_disturb = -100000000;
static long n_press, n_delivered, n_missed, n_missed_exc, n_double, n_double_exc, n_ghost, n_ghost_exc;
static long stuck_incidents, stuck_incidents_exc, up_while_held, up_while_held_exc;
static int64_t worst_stuck_us, worst_stuck_exc_us, lat_max, lat_max_exc, lat_sum; static long lat_n, lat_over5, lat_over20;
static bool disturbed(void) { return sim_time_us - last_disturb < EXCUSE_US; }
static bool c_alive = true;

void sim_host_event(uint8_t source, uint8_t pos, bool pressed) {
    if (sim_log_level >= 2) printf("[%8.1fms HOST] src %d pos %d %s\n", sim_time_us / 1000.0, source, pos, pressed ? "DOWN" : "up");
    if (pos >= NKEYS) return;
    if (pressed) {
        if (pend_press[pos]) {
            int64_t lat = sim_time_us - press_t[pos];
            pend_press[pos] = false; n_delivered++;
            if (disturbed()) { if (lat > lat_max_exc) lat_max_exc = lat; }
            else { if (lat > lat_max) lat_max = lat; lat_sum += lat; lat_n++; if (lat > 5000) lat_over5++; if (lat > 20000) lat_over20++; }
            if (sim_log_level >= 1 && disturbed()) printf("[%8.1fms] first press of %d after a reboot delivered after %.1f ms\n", sim_time_us / 1000.0, pos, lat / 1000.0);
        } else if (phys[pos]) {
            if (disturbed()) n_double_exc++; else { n_double++; if (sim_log_level >= 1) printf("[%8.1fms] !!! double press of %d\n", sim_time_us / 1000.0, pos); }
        } else {
            if (disturbed()) n_ghost_exc++; else { n_ghost++; if (sim_log_level >= 1) printf("[%8.1fms] !!! ghost press of %d\n", sim_time_us / 1000.0, pos); }
        }
    }
    host[pos] = pressed;
}
static long batt_rx, batt_dup, cmd_tx, cmd_rx, cmd_dup, cmd_old; static int batt_last[4] = {-1, -1, -1, -1}, cmd_last[4] = {-1, -1, -1, -1};
void sim_host_other(uint8_t source, int type, int value) {
    batt_rx++; if (batt_last[source & 3] == value) { batt_dup++; if (sim_log_level >= 1) printf("[%8.1fms] !!! duplicate battery event %d\n", sim_time_us / 1000.0, value); }
    batt_last[source & 3] = value;
}
void sim_periph_command(uint8_t id, int type, int value) {
    cmd_rx++; if (cmd_last[id & 3] == value) cmd_dup++;
    else if (cmd_last[id & 3] >= 0 && (uint8_t)(value - cmd_last[id & 3]) > 128) cmd_old++;
    cmd_last[id & 3] = value;
}
static double frand(void) { return rand() / (RAND_MAX + 1.0); }
static double envf(const char *n, double d) { const char *v = getenv(n); return v ? atof(v) : d; }
static int64_t exp_interval(double mean_s) { double u = frand(); if (u < 1e-9) u = 1e-9; return (int64_t)(-mean_s * 1e6 * __builtin_log(u)) / 100 * 100 + 100; }

struct keygen { int pos; int per; int64_t next; };
#define TAPE 8192
static struct esb_payload tape[TAPE], tape_ack[TAPE]; static long tape_n, tape_ack_n, attack_n, attack_ack_n;

int main(int argc, char **argv) {
    libdir = argc > 1 ? argv[1] : ".";
    int seed = argc > 2 ? atoi(argv[2]) : 1; double secs = argc > 3 ? atof(argv[3]) : 600;
    double p_bad = argc > 4 ? atof(argv[4]) : 0.05;   /* fraction of time in an interference burst */
    sim_log_level = argc > 5 ? atoi(argv[5]) : 0;
    double c_reboot_s = envf("C_REBOOT_S", 0), p_reboot_s = envf("P_REBOOT_S", 0), attack_hz = envf("ATTACK_HZ", 0);
    int64_t c_down_us = (int64_t)(envf("C_DOWN_MS", 0) * 1000), p_down_us = 300000;
    sim_work_delay_us = (int64_t)envf("WORK_US", 200);
    bool slow_typing = envf("SLOW_TYPING", 0) > 0;
    srand(seed);
    struct dev C = {"C"}, pers[2] = {{"L"}, {"R"}};
    boot(&C); boot(&pers[0]); boot(&pers[1]);
    uint32_t central_ch = pers[0].channel();
    struct keygen keys[6] = {{1, 0}, {6, 0}, {15, 0}, {18, 1}, {24, 1}, {33, 1}};
    for (int i = 0; i < 6; i++) keys[i].next = 1000 + rand() % 200000;
    int64_t end = (int64_t)(secs * 1e6), quiet_from = end - 4000000;
    int64_t c_next_reboot = c_reboot_s > 0 ? 2000000 + exp_interval(c_reboot_s) : INT64_MAX, c_up_at = 0;
    for (int i = 0; i < 2; i++) { pers[i].next_reboot = p_reboot_s > 0 ? 2000000 + exp_interval(p_reboot_s) : INT64_MAX; pers[i].next_batt = 500000 + i * 250000; }
    int64_t next_cmd = 700000; uint8_t cmd_val = 0; long c_reboots = 0, p_reboots = 0;
    bool burst = false; int64_t burst_until = 0;

    for (sim_time_us = 0; sim_time_us < end; sim_time_us += 100) {
        if (sim_time_us >= burst_until) { /* bursts ~40ms, gaps sized to give p_bad duty */
            burst = !burst;
            double len = burst ? 40000 : 40000 * (1 - p_bad) / (p_bad > 0 ? p_bad : 1e-9);
            burst_until = sim_time_us + (int64_t)(len * (0.5 + frand()));
        }
        /* ---- reboots ---- */
        if (c_alive && sim_time_us >= c_next_reboot && sim_time_us < quiet_from) {
            c_alive = false; c_up_at = sim_time_us + c_down_us; c_reboots++; last_disturb = sim_time_us;
            memset(host, 0, sizeof(host)); /* the USB keyboard is gone: the host releases everything */
            if (sim_log_level >= 1) printf("[%8.1fms] ---- dongle reset (off for %.0f ms)\n", sim_time_us / 1000.0, c_down_us / 1000.0);
        }
        if (!c_alive && sim_time_us >= c_up_at) {
            boot(&C); c_alive = true; last_disturb = sim_time_us; c_next_reboot = sim_time_us + exp_interval(c_reboot_s);
            for (int k = 0; k < NKEYS; k++) if (phys[k] && !pend_press[k]) { pend_press[k] = true; press_t[k] = sim_time_us; n_press++; } /* held keys must come back */
        }
        for (int i = 0; i < 2; i++) {
            struct dev *p = &pers[i];
            if (p->alive && sim_time_us >= p->next_reboot && sim_time_us < quiet_from) {
                p->alive = false; p->up_at = sim_time_us + p_down_us; p_reboots++; last_disturb = sim_time_us;
                /* whatever was held on it is let go while it is off */
                for (int k = 0; k < 6; k++) if (keys[k].per == i) { phys[keys[k].pos] = false; pend_press[keys[k].pos] = false; }
                if (sim_log_level >= 1) printf("[%8.1fms] ---- %s reset\n", sim_time_us / 1000.0, p->name);
            }
            if (!p->alive && sim_time_us >= p->up_at) { boot(p); last_disturb = sim_time_us; p->next_reboot = sim_time_us + exp_interval(p_reboot_s); }
        }
        /* ---- typing ---- */
        for (int i = 0; i < 6; i++) {
            struct keygen *k = &keys[i]; struct dev *p = &pers[k->per];
            if (!p->alive) { k->next = sim_time_us + 1000; continue; }
            if (sim_time_us >= k->next) {
                bool want = !phys[k->pos];
                if (want && sim_time_us >= quiet_from) continue;
                if (want) {
                    if (pend_press[k->pos]) { if (disturbed() || !c_alive || press_t[k->pos] - last_disturb < EXCUSE_US) n_missed_exc++; else { n_missed++; if (sim_log_level >= 1) printf("[%8.1fms] !!! press of %d at %.1f never arrived\n", sim_time_us / 1000.0, k->pos, press_t[k->pos] / 1000.0); } }
                    pend_press[k->pos] = true; press_t[k->pos] = sim_time_us; n_press++;
                }
                phys[k->pos] = want;
                if (sim_log_level >= 2) printf("[%8.1fms PHYS] pos %d %s burst=%d\n", sim_time_us / 1000.0, k->pos, want ? "DOWN" : "up", burst);
                sim_role = p->name; p->key(k->pos, want);
                if (slow_typing) k->next = sim_time_us + (want ? 30000 + rand() % 90000 : 1500000 + rand() % 2000000); /* single taps, pauses in between */
                else k->next = sim_time_us + (want ? 15000 + rand() % 100000 : 5000 + rand() % 250000);
            }
        }
        /* ---- other traffic: battery reports, commands of the central ---- */
        for (int i = 0; i < 2; i++) if (pers[i].alive && sim_time_us >= pers[i].next_batt) { pers[i].next_batt = sim_time_us + 1000000; sim_role = pers[i].name; pers[i].battery(pers[i].batt = (pers[i].batt + 1) % 101); }
        if (c_alive && sim_time_us >= next_cmd) { next_cmd = sim_time_us + 350000; sim_role = "C"; cmd_tx++; C.command(1 + (cmd_val & 1), cmd_val >> 1); cmd_val++; }
        /* ---- radio ---- */
        for (int i = 0; i < 2; i++) {
            struct dev *p = &pers[i]; struct esb_payload pl;
            if (!p->alive) continue;
            sim_role = p->name; p->run_timers();
            if (p->pending && sim_time_us >= p->done_at) { p->pending = false; if (!p->ok) p->fails++; sim_role = p->name; p->tx_done(p->ok, p->ok ? &p->ack : NULL); }
            if (!p->pending && p->inflight(&pl)) {
                p->cycles++;
                bool same_ch = c_alive && p->channel() == central_ch;
                double r = frand(), pok = burst ? 0.05 : 0.995, packlost = burst ? 0.25 : 0.002;
                bool delivered = same_ch && r < pok + packlost; p->ok = same_ch && r < pok;
                tape[tape_n++ % TAPE] = pl; /* the attacker hears everything */
                p->ack.length = 0;
                if (sim_log_level >= 3) printf("[%8.1fms AIR ] %s len %d pid %d type %02x delivered %d ok %d\n", sim_time_us / 1000.0, p->name, pl.length, pl.pid, pl.data[0], delivered, p->ok);
                if (delivered) {
                    if (!p->ok) p->acklost++;
                    sim_role = "C"; bool nw = C.rx(&pl, &p->ack);
                    if (sim_log_level >= 3) printf("   %s ack payload len %d type %02x\n", nw ? "new," : "ESB-level duplicate,", p->ack.length, p->ack.data[0]);
                    if (p->ack.length) tape_ack[tape_ack_n++ % TAPE] = p->ack;
                }
                /* attacker: now and then a recorded ACK payload instead of an empty ACK */
                if (attack_hz > 0 && p->ok && !p->ack.length && tape_ack_n && frand() < 0.02) { p->ack = tape_ack[rand() % (tape_ack_n < TAPE ? tape_ack_n : TAPE)]; attack_ack_n++; }
                p->pending = true; p->done_at = sim_time_us + (p->ok ? 600 : 7200);
            }
        }
        if (c_alive) {
            sim_role = "C"; C.run_timers();
            /* attacker: replay of a recorded packet (any age) at the dongle */
            if (attack_hz > 0 && tape_n && frand() < attack_hz / 10000.0) {
                struct esb_payload pl = tape[rand() % (tape_n < TAPE ? tape_n : TAPE)], ack;
                pl.pid = rand() % 4; attack_n++;
                C.rx(&pl, &ack);
            }
        }
        /* ---- what the host sees vs what is held ---- */
        for (int k = 0; k < NKEYS; k++) {
            if (host[k] == phys[k] || !c_alive) { mismatch_since[k] = 0; counted[k] = false; continue; }
            if (!mismatch_since[k]) { mismatch_since[k] = sim_time_us; mismatch_exc[k] = disturbed(); }
            int64_t d = sim_time_us - mismatch_since[k];
            bool exc = mismatch_exc[k];
            if (host[k]) { if (exc) { if (d > worst_stuck_exc_us) worst_stuck_exc_us = d; } else if (d > worst_stuck_us) worst_stuck_us = d; }
            if (d > 300000 && !counted[k]) { counted[k] = true;
                if (host[k]) { if (exc) stuck_incidents_exc++; else stuck_incidents++; } else { if (exc) up_while_held_exc++; else up_while_held++; } }
        }
    }
    int final_stuck = 0; for (int k = 0; k < NKEYS; k++) if (host[k]) final_stuck++;
    printf("seed %d: presses %ld delivered %ld | missed %ld (+%ld around reboots) double %ld (+%ld) ghost %ld (+%ld) | "
           "stuck>300ms %ld (+%ld) worst stuck %.0f ms (around reboots %.0f ms) up-while-held>300ms %ld (+%ld) still down at end %d | "
           "latency avg %.2f ms max %.1f ms (>5ms %ld, >20ms %ld; first after reboot max %.1f ms) | "
           "battery rx %ld dup %ld | cmds tx %ld rx %ld dup %ld old %ld | reboots C %ld P %ld | attack pkts %ld acks %ld | "
           "tx cycles L %ld (fail %ld, ack-lost %ld) R %ld (fail %ld, ack-lost %ld)\n",
           seed, n_press, n_delivered, n_missed, n_missed_exc, n_double, n_double_exc, n_ghost, n_ghost_exc,
           stuck_incidents, stuck_incidents_exc, worst_stuck_us / 1000.0, worst_stuck_exc_us / 1000.0, up_while_held, up_while_held_exc, final_stuck,
           lat_n ? lat_sum / 1000.0 / lat_n : 0, lat_max / 1000.0, lat_over5, lat_over20, lat_max_exc / 1000.0,
           batt_rx, batt_dup, cmd_tx, cmd_rx, cmd_dup, cmd_old, c_reboots, p_reboots, attack_n, attack_ack_n,
           pers[0].cycles, pers[0].fails, pers[0].acklost, pers[1].cycles, pers[1].fails, pers[1].acklost);
    return 0;
}
