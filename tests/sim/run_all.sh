#!/bin/bash
# usage: run_all.sh <simdir> [seconds]   - the scenarios used to check the link security layer
S=$1/sim; D=$1; T=${2:-600}
short() { sed -E 's/ \| tx cycles.*//' | fold -w 200; }
echo "--- baseline: fast typing, 5% interference bursts"; $S $D 1 $T 0.05 | short
echo "--- 20% bursts"; $S $D 2 $T 0.2 | short
echo "--- taps with pauses; dongle reset every ~3 s (instant restart), clean channel"; SLOW_TYPING=1 C_REBOOT_S=3 $S $D 7 $T 0.0001 | short
echo "--- taps with pauses; dongle reset every ~3 s, slow workqueues (2.5 ms), 5% bursts"; SLOW_TYPING=1 C_REBOOT_S=3 WORK_US=2500 $S $D 8 $T 0.05 | short
echo "--- taps with pauses; halves reset every ~4 s each"; SLOW_TYPING=1 P_REBOOT_S=4 $S $D 9 $T 0.0001 | short
echo "--- fast typing; dongle reset every ~10 s (instant restart), clean channel"; C_REBOOT_S=10 $S $D 1 $T 0.0001 | short
echo "--- fast typing; dongle reset every ~10 s, off for 1.5 s, 5% bursts"; C_REBOOT_S=10 C_DOWN_MS=1500 $S $D 2 $T 0.05 | short
echo "--- fast typing; halves reset every ~10 s each, 5% bursts"; P_REBOOT_S=10 $S $D 3 $T 0.05 | short
echo "--- fast typing; everything resets, slow workqueues (1.5 ms), 10% bursts"; C_REBOOT_S=8 C_DOWN_MS=200 P_REBOOT_S=8 WORK_US=1500 $S $D 4 $T 0.1 | short
echo "--- attacker: 50 replayed packets/s, 5% bursts"; ATTACK_HZ=50 $S $D 5 $T 0.05 | short
echo "--- attacker: 200 replayed packets/s + resets of everything"; ATTACK_HZ=200 C_REBOOT_S=15 C_DOWN_MS=100 P_REBOOT_S=15 $S $D 6 $T 0.05 | short
