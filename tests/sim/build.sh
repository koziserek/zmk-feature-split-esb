#!/bin/bash
# Link simulation of zmk-feature-split-esb: the module's own sources
# (app_esb.c, common.c, peripheral.c / central.c, crypto) are compiled for the
# host against a fake Zephyr kernel + fake ESB radio (stub.c), once per device
# as a shared library, so that a device can be "rebooted" by loading a new copy.
#
# usage: build.sh <module-src-dir> <outdir> <enc|plain> [extra -D...]
set -e
SRC=$1; OUT=$2; MODE=$3; shift 3
HERE=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$OUT"
COMMON="-I$HERE/inc -I$SRC -include $HERE/inc/stub.h -std=gnu11 -Wall -Wno-unused-function -Wno-unused-variable -Wno-format -Wno-sequence-point -g -O1 -fPIC
 -DCONFIG_ZMK_SPLIT_ESB_LOG_LEVEL=4 -DCONFIG_ESB_PIPE_COUNT=8 -DCONFIG_ESB_MAX_PAYLOAD_LENGTH=48 -DCONFIG_ESB_TX_FIFO_SIZE=1
 -DCONFIG_ZMK_SPLIT_ESB_MSG_POSTFIX_CRC=1 -DCONFIG_ZMK_SPLIT_ESB_PROTO_TX_ACK=1 -DCONFIG_ZMK_SPLIT_ESB_BITRATE_1MBPS=1
 -DCONFIG_ZMK_SPLIT_ESB_PROTO_TX_RETRANSMIT_DELAY=800 -DCONFIG_ZMK_SPLIT_ESB_PROTO_TX_RETRANSMIT_COUNT=8
 -DCONFIG_ZMK_SPLIT_ESB_PROTO_MSGQ_ITEMS=128 -DCONFIG_ZMK_SPLIT_ESB_EVENT_BUFFER_ITEMS=128 -DCONFIG_ZMK_SPLIT_ESB_CMD_BUFFER_ITEMS=32
 -DCONFIG_ZMK_SPLIT_ESB_RF_CH_HOP=1 -DCONFIG_ZMK_SPLIT_ESB_RF_CH_HOP_CH_MIN=25 -DCONFIG_ZMK_SPLIT_ESB_RF_CH_HOP_CH_STEP=25
 -DCONFIG_ZMK_SPLIT_ESB_RF_CH_HOP_CH_COUNT=1 -DCONFIG_ZMK_SPLIT_ESB_RETRY_INPUT_EVENT=0 -DCONFIG_ZMK_SPLIT_ESB_RETRY_KEY_POSITION=20
 -DCONFIG_ZMK_SPLIT_ESB_RETRY_SENSOR_EVENT=6 -DCONFIG_ZMK_SPLIT_ESB_RETRY_BATTERY_EVENT=6 -DCONFIG_ZMK_SPLIT_ESB_RETRY_CMD=1
 -DCONFIG_ZMK_SPLIT_ESB_MSGQ_FULL_TIMEOUT_MS=3000 -DCONFIG_ZMK_SPLIT_ESB_PRIORITY=2 -DCONFIG_ZMK_SPLIT_ESB_KEY_STATE_SYNC=1
 -DCONFIG_ZMK_SPLIT_ESB_KEY_STATE_RESYNC_MS=100 -DCONFIG_ZMK_SPLIT_ESB_KEY_STATE_RESYNC_IDLE_COUNT=2 -DCONFIG_ZMK_SPLIT_ESB_KEY_STATE_WATCHDOG_MS=1000"
CRYPTO=""
if [ "$MODE" = enc ]; then
  # Key of the simulation only. It is public: never use it for firmware (the build refuses it).
  COMMON="$COMMON -DCONFIG_ZMK_SPLIT_ESB_ENCRYPTION=1 -DCONFIG_ZMK_SPLIT_ESB_ENCRYPTION_TAG_LEN=8 -DCONFIG_ENTROPY_GENERATOR=1
   -DCONFIG_ZMK_SPLIT_ESB_ENCRYPTION_CONFIRM_DELAY_MS=3"
  KEYDEF='-DCONFIG_ZMK_SPLIT_ESB_ENCRYPTION_KEY="5a1b3c7d9e0f2a4b6c8d0e1f3a5b7c9d"'
  CRYPTO="$SRC/esb_crypto.c $SRC/crypto/aes.c $SRC/crypto/ccm.c $SRC/crypto/link.c"
fi
EXTRA="$*"
role_() { # name id role-src keymax extra
  local P=$1 ID=$2 RSRC=$3 KM=$4 X=$5
  gcc $COMMON $EXTRA ${KEYDEF:+"$KEYDEF"} -DSIM_ID=$ID -DCONFIG_ZMK_SPLIT_ESB_PERIPHERAL_ID=$ID -DCONFIG_ZMK_SPLIT_ESB_AUTO_HEAL_KEY_POS_MAX=$KM $X \
      -shared -Wl,-Bsymbolic $SRC/app_esb.c $SRC/common.c $SRC/$RSRC.c $CRYPTO $HERE/stub.c -o $OUT/lib$P.so
}
role_ L 1 peripheral 36 ""
role_ R 2 peripheral 36 ""
role_ C 0 central 34 "-DSIM_CENTRAL -DCONFIG_ZMK_SPLIT_ROLE_CENTRAL=1"
gcc -g -O1 -Wall -rdynamic $HERE/main.c -ldl -lm -o $OUT/sim
