# ZMK ESB Split Transport

This is a [ZMK](https://zmk.dev) *Split Transport* module adding support for [Enhanced ShockBurst (ESB)](https://docs.nordicsemi.com/bundle/ncs-latest/page/nrf/protocols/esb/index.html) protocol on Nordic nRF5 Series device.

This work is based on [zmk,wired-split](https://github.com/zmkfirmware/zmk/tree/main/app/src/split/wired), [nRF Connect SDK > ESB Examples](https://docs.nordicsemi.com/bundle/ncs-2.6.4/page/nrf/samples/esb.html) and [ncs-esb-ble-mpsl-demo](https://github.com/too1/ncs-esb-ble-mpsl-demo/).


## What it does

This module uses [nRF Connect SDK (NCS)](https://docs.nordicsemi.com/bundle/ncs-latest/page/nrf/index.html) ESB implementation as communication protocol between ZMK central and peripherals, instead of Zephyr BLE stack. The protocol implementation is supporting two-way data packet communication, packet buffering, packet acknowledgment, and automatic retransmission, etc. All devices could be communicated with predefined semantic address. 

This module also uses [Multi-Protocol Service Layer (MPSL)](https://docs.nordicsemi.com/bundle/ncs-latest/page/nrf/protocols/multiprotocol/index.html) library which provides services for multiprotocol applications that allows the nRF5 radio driver to negotiate for transmission timeslots. 

> UPDATE FOR ZMK 0.4: I'm too stupid to make BLE security libraries in NCS 3.1 be compiled on Zephye 4.1.

~~As result, ZMK central allows to pair BLE host as conventional HID input device (keyboard & mouse) and act as an ESB transceiver simultaneously.~~

And all ZMK peripherals talk to ZMK central over ESB only with reduced packet overhead.

~~However, the MCU embedded radio controller in nRF52840 (which i used to develop on) doesn't have enough resource to establish ESB connection and perform BLE advertising & scanning between central and peripheral at the same time.~~

~~In short, central doesn't have timeslots to scan peripherals, and peripheral doesn't have timeslots to advertising itself to central. But, central has configed as ESB Primarily Receiver (PRX) and it has free timeslots to advertise itself to HID host.~~

### TL;DR;
This module has ~~two~~one topologies.
- USB-only Dongle with ONLY ESB is enabling.
   - Dongle connects to HID host via USB.
   - Peripherals connects to Dongle via ESB with same ESB arbitrary address.
   - Min latency is 1ms.
   - Power consumption on TX is a bit less than BLE in long term, it does not keep connected to RX.
   - Sample *zmk-config* for a [Corne 36 keys](https://github.com/foostan/crkbd) with couple [pointabella](https://github.com/badjeff/pointabella) variants and [moudabella](https://github.com/badjeff/moudabella) could be find at [here](https://github.com/badjeff/zmk-config/tree/esb-shield-only/boards/shields/donki36).
- ~~Wireless Split Central or Dongle, with BOTH BLE and ESB is enabling.~~
   - ~~Split Central pairs to HID host via BLE.~~
   - ~~Split Peripherals connects to Split Central via ESB.~~
   - ~~Min latency is 7.5ms + 1ms.~~
   - ~~Power consumption is about 7.5mA @ 4.0v on central, v.s. 0.65mA with only BLE enabling.~~
   - ~~Split Central is limited be pairing to **single** BLE host on nRF52840.
     *(NOTE: There is not enough radio resource to perform BLE advertising once it is connected to a paired host. Not tested on nRF53/54)*~~


## Installation

Include this project on your ZMK's west manifest in `config/west.yml`:
```diff
  [...]
  remotes:
+    - name: badjeff
+      url-base: https://github.com/badjeff
+    - name: nrfconnect
+      url-base: https://github.com/nrfconnect
  projects:
+    - name: zmk-feature-split-esb
+      remote: badjeff
+      revision: main
+    - name: sdk-nrf
+      remote: badjeff
+      revision: v3.1-branch+zmk-fixes
+      path: nrf
+    - name: nrfxlib
+      remote: nrfconnect
+      revision: v3.1-branch
+      repo-path: sdk-nrfxlib
+      path: nrfxlib
  [...]
```

> [!NOTE]
> Since ZMK 0.4 uses Zephyr 4.1, a patched version of NCS with couple default values is needed to pass CMake config validation. You could see what were patched in my NCS fork from [here](https://github.com/badjeff/sdk-nrf/commits/v3.1-branch%2Bzmk-fixes/).

Update `{shield}.conf` to enable ESB Split Transport.
```conf
# disable BLE on peripheral
# (DEPRECATED) NOTE: keep default (=y) if want to pairing BLE host on split central, or wireless dongle
CONFIG_ZMK_BLE=n

# disable default split transport on central and peripheral
CONFIG_ZMK_SPLIT_BLE=n
CONFIG_ZMK_SPLIT_WIRED=n

# enable split esb transport
CONFIG_ZMK_SPLIT_ESB=y

# assige a source id on peripheral. (no need for central)
# default zero. give an integer (<256) on all peripheral(s)
CONFIG_ZMK_SPLIT_ESB_PERIPHERAL_ID=1

# override ZMK_SPLIT_CENTRAL_PERIPHERAL_COUNT in /app/include/zmk/split/central.h
# (for storing battery state on central)
# NOTE: must >= max(CONFIG_ZMK_SPLIT_ESB_PERIPHERAL_ID)
#       use with CONFIG_ZMK_BATTERY_REPORTING=y
#                CONFIG_ZMK_SPLIT_BLE_CENTRAL_BATTERY_LEVEL_FETCHING=y
CONFIG_ZMK_SPLIT_ESB_PERIPHERAL_COUNT=0

# enable ESB TX radio power +8dB gain (default opt-in)
# NOTE: disable (=n) to search for spots of the weakest signal around you setup
CONFIG_ZMK_SPLIT_ESB_CTLR_TX_PWR_PLUS_8=y

# enable ESB TX send request packet payload with ACK bit
# ESB protocol has built-in retransmit counter (default one), if RX does not response ACK properly.
# disable this iif you are pursuing extreme low latency, not much different in real-life.
CONFIG_ZMK_SPLIT_ESB_PROTO_TX_ACK=y

# enable application level checksum
# default y, disable this if you are pursuing >4k refresh rate
# if enabled, 4-byte-checksum will be sent to catch cross-peripheral radio jam.
CONFIG_ZMK_SPLIT_ESB_MSG_POSTFIX_CRC=y

# The delay between each retransmission of unacknowledged packets
# NOTE: radio will chock if too short
CONFIG_ZMK_SPLIT_ESB_PROTO_TX_RETRANSMIT_DELAY=600

# The number of retransmission attempts before transmission fail
# NOTE: applying less retransmit count on pointer device will lead to lossy but sharper move
CONFIG_ZMK_SPLIT_ESB_PROTO_TX_RETRANSMIT_COUNT=3

# The number of Multi-Protocol Service Layer (MPSL) timeslot sessions
# set 1, if CONFIG_ZMK_BLE is disabled on central or peripherals
# set 2, if CONFIG_ZMK_BLE is enabled on central, which needs BLE and ESB simultaneously
CONFIG_MPSL_TIMESLOT_SESSION_COUNT=1

# Number of message queue size to buffer ESB payload for TX in between multi-protocol service 
# timeslots (CONFIG_MPSL_TIMESLOT_SESSION_COUNT)
CONFIG_ZMK_SPLIT_ESB_PROTO_MSGQ_ITEMS=64

# qeuue size for both peripheral (EVENT) and central (CMD)
CONFIG_ZMK_SPLIT_ESB_EVENT_BUFFER_ITEMS=64
CONFIG_ZMK_SPLIT_ESB_CMD_BUFFER_ITEMS=16

# Enable RF channel hopping to mitigate interference (default y)
# NOTE: Both TX and RX sides jump to the next pre-computed RF channel
#       after TX attempts failure or corrupted RX data, allowing the
#       link to recover from interference without disconnecting.
CONFIG_ZMK_SPLIT_ESB_RF_CH_HOP=y

# Minimum RF channel offset for 2Mbps ESB (2400 MHz + value)
# NOTE: Sets the lower boundary channel for the ESB frequency hopping pool.
#       When using ESB_BITRATE_2MBPS, the channel range is strictly limited
#       to 2 (2402 MHz) through 80 (2480 MHz) to comply with regulatory
#       bandwidth requirements (FCC/ETSI) and prevent out-of-band emissions.
CONFIG_ZMK_SPLIT_ESB_RF_CH_HOP_CH_MIN=5

# Additional RF channel for each step of hopping (default +18 MHz)
# NOTE: The number of channels the radio skips during each frequency hop.
#       For example, a step of 18 changes the carrier frequency by 18 MHz.
CONFIG_ZMK_SPLIT_ESB_RF_CH_HOP_CH_STEP=18

# Number of channels in hopping sequence (default max 2477 MHz)
# NOTE: The total number of unique frequency hops in the rotation sequence.
#       With a default minimum channel of 5 and a step size of 18, 4 hops
#       will utilize channels 5, 23, 41, 59, and 77 (max frequency 2477 MHz)
#       before wrapping back to the first channel.
CONFIG_ZMK_SPLIT_ESB_RF_CH_HOP_CH_COUNT=4

# Channel hop retry limit for loss-sensitive peripheral events
# Default 6 when RF_CH_HOP is enabled, 0 when disabled
# NOTE: The maximum number of channel hops attempted for loss-sensitive
#       peripheral data (such as keystrokes). If the built-in ESB
#       retransmissions fail on the current frequency, this value
#       defines how many subsequent channel hops the system will
#       execute to try and deliver the packet.
#       Default 2 plus ZMK_SPLIT_ESB_RF_CH_HOP_CH_COUNT for wrapping back
#       after going through full channels.
CONFIG_ZMK_SPLIT_ESB_RF_CH_HOP_EVT_RETRY=6

# Retry counts for event/command types (0 = no retry, default varies)
# NOTE: KEY_POSITION, SENSOR_EVENT, BATTERY_EVENT default to
#       ZMK_SPLIT_ESB_RF_CH_HOP_EVT_RETRY (if > 0) when hopping is enabled
# Input events (key presses): 0 retry - allowing lossful cursor inputs
CONFIG_ZMK_SPLIT_ESB_RETRY_INPUT_EVENT=0
# Key position events: 3 retries (or EVT_RETRY if hopping enabled) - reduce key press loss
CONFIG_ZMK_SPLIT_ESB_RETRY_KEY_POSITION=3
# Sensor events: 2 retries (or EVT_RETRY if hopping enabled)
CONFIG_ZMK_SPLIT_ESB_RETRY_SENSOR_EVENT=2
# Battery events: 1 retry (or EVT_RETRY if hopping enabled)
CONFIG_ZMK_SPLIT_ESB_RETRY_BATTERY_EVENT=1
# Central commands: 1 retry - reduce loss for CPI toggle behavior
CONFIG_ZMK_SPLIT_ESB_RETRY_CMD=1

# Timeout (ms) to clear msgq and retry table when msgq stays full
CONFIG_ZMK_SPLIT_ESB_MSGQ_FULL_TIMEOUT_MS=3000

# Max key position to track and heal lost packet from peripherals
# NOTE: Central shield config, equals to number of keys in keymaps
CONFIG_ZMK_SPLIT_ESB_AUTO_HEAL_KEY_POS_MAX=42

# Use MPSL timeslot to schedule radio
# Default depends on COFNIG_BLE (Auto opt-in if BLE is enabled)
# NOTE: In fact, this module cannot be compile with BLE,
#       But it allows to opt-in to use Radio IRQ via MPSL with this config
# CONFIG_ZMK_SPLIT_ESB_USE_TIMESLOT=n

# another IMPORTANT config for ESB
CONFIG_SYSTEM_WORKQUEUE_STACK_SIZE=4096
CONFIG_ESB_MAX_PAYLOAD_LENGTH=48

# currently, set ESB_TX_FIFO to 1, to workaround ACK issues before NCS 3.1.0 release
# NOTE: should apply to both TX and RX sides
CONFIG_ESB_TX_FIFO_SIZE=1

# Logging!
# CONFIG_ZMK_SPLIT_ESB_LOG_LEVEL_DBG=y

# for Zephyr input subsys
# NOTE: messages needed to be requeued in some input-processors at a very high rate internally,
CONFIG_INPUT_THREAD_STACK_SIZE=4096
CONFIG_INPUT_QUEUE_MAX_MSGS=256

# for battery reporting on RX
# NOTE: CONFIG_ZMK_SPLIT_BLE_CENTRAL_PERIPHERALS is valid for ESB-only, even its look like a BLE-only config.
# NOTE: central will not advertise to any BLE host if ble_profile_count is zero.
#       with simple math:
#       ZMK_BLE_PROFILE_COUNT = (CONFIG_BT_MAX_PAIRED - CONFIG_ZMK_SPLIT_BLE_CENTRAL_PERIPHERALS)
CONFIG_ZMK_BATTERY_REPORTING=y
CONFIG_ZMK_SPLIT_BLE_CENTRAL_BATTERY_LEVEL_FETCHING=y
CONFIG_BT_MAX_PAIRED=2
CONFIG_ZMK_SPLIT_BLE_CENTRAL_PERIPHERALS=2

# for battery reporting on TX
CONFIG_ZMK_BATTERY_REPORTING=y

# for bump up all stack and queue size both central and peripheral
CONFIG_MAIN_STACK_SIZE=4096
CONFIG_IDLE_STACK_SIZE=512
CONFIG_HW_STACK_PROTECTION=y
CONFIG_STACK_SENTINEL=y
CONFIG_LOG_MODE_DEFERRED=y
CONFIG_LOG_BUFFER_SIZE=4096
CONFIG_LOG_MODE_OVERFLOW=y
CONFIG_LOG_PROCESS_THREAD_PRIORITY=10
CONFIG_USB_WORKQUEUE_STACK_SIZE=4096
CONFIG_USB_CDC_ACM_RINGBUF_SIZE=1024
```

And, add ESB arbitrary address to `{shield}.overlay` of your central and peripherals.
```c
/{
    esb_split {
        compatible = "zmk,esb-split";
        // These are arbitrary default addresses. In end user products
        // different addresses should be used for each set of devices.
        base-addr-0 = <0xE7 0xE7 0xE7 0xE7>;
        base-addr-1 = <0xC2 0xC2 0xC2 0xC2>;
        addr-prefix = <0xE7 0xC2 0xC3 0xC4 0xC5 0xC6 0xC7 0xC8>;
    };
};
```


## Link encryption

Plain ESB is not encrypted: anybody nearby with a cheap 2.4 GHz sniffer could read
every key stroke (passwords) and inject key presses. This fork therefore encrypts
and authenticates everything that is sent between the peripherals and the central,
`CONFIG_ZMK_SPLIT_ESB_ENCRYPTION` (default `y`).

**The build fails until you provide a key** (or switch encryption off explicitly).
The central and all peripherals need the same 128 bit key and must be flashed
together; the on-air format differs from the unencrypted one.

```conf
# 32 hex digits, e.g. from: openssl rand -hex 16
CONFIG_ZMK_SPLIT_ESB_ENCRYPTION_KEY="<your key>"
```

Do **not** put the key into a file of a public repository. Keep it in an untracked
file on the machine that builds the firmware and pass it on the command line:
`west build ... -- -DCONFIG_ZMK_SPLIT_ESB_ENCRYPTION_KEY=\"<your key>\"`. The key ends
up in the build directory (`.config`, `autoconf.h`) and in the firmware image
(`.uf2`): do not publish those either. GitHub Actions of a public repository can
not build usable firmware for that reason (logs and artifacts are public, and
`build-user-config.yml` prints the whole `.config`); for a compile check there set
`CONFIG_ZMK_SPLIT_ESB_ENCRYPTION_NO_KEY_COMPILE_TEST=y` instead of a key: the
result contains all the code but no key, never sends or accepts anything, and is
of no use on a keyboard - on purpose.

| Config | Default | |
| --- | --- | --- |
| `CONFIG_ZMK_SPLIT_ESB_ENCRYPTION` | `y` | `n`: unencrypted, as before (not available on nRF5340: no encryption there) |
| `CONFIG_ZMK_SPLIT_ESB_ENCRYPTION_KEY` | | the shared key, 32 hex digits |
| `CONFIG_ZMK_SPLIT_ESB_ENCRYPTION_NO_KEY_COMPILE_TEST` | `n` | build without key, firmware can not communicate |
| `CONFIG_ZMK_SPLIT_ESB_ENCRYPTION_TAG_LEN` | `8` | bytes of authentication tag per packet (4..16, even) |
| `CONFIG_ZMK_SPLIT_ESB_ENCRYPTION_HW_AES` | `y` on nRF52 without BT | use the AES (ECB) peripheral, self tested at boot, software AES as fallback |
| `CONFIG_ZMK_SPLIT_ESB_ENCRYPTION_CONFIRM_DELAY_MS` | `3` | peripheral: first key state resync after a key change (see below) |

How it works (details in `src/split/esb/crypto/link.h`):

* **AES-128-CCM** (RFC 3610) per packet: `type (1) | counter (4) | ciphertext | tag (8)`.
  The magic prefix and the CRC32 of the unencrypted format are not sent, so a key
  event grows from 20 to 24 bytes on air. A key event costs 4 AES blocks on each
  side: roughly 40 us with the ECB peripheral, 70 us in software (estimated from
  the code, not measured).
* **Sessions.** The link key is never used on packets directly. Whenever a
  peripheral has no session (after its reset, or when told so by the central) it
  sends `HELLO(Np)`, the central answers `CHALLENGE(Nc)` (in the ACK payload of
  the repeated HELLO); both carry a MAC, `Np` / `Nc` are fresh 64 bit random
  numbers and the session key is derived from both. About 4 ms, automatic.
* **Replay protection** that survives resets of either side: within a session
  the counter must increase (repeated and old packets are dropped - this also
  removes the duplicates of application level retries). Packets recorded in an
  earlier session never fit a later one, because the central only accepts a
  session key that contains a random number it has just made up, and the
  peripheral never reuses a (key, counter) pair because the key also contains its
  own fresh random number. No counter is stored in flash.
* **Reset of the central.** It rejects the packets of the old session and answers
  with an authenticated `NAK`; the peripheral then drops what it has queued,
  sets up a new session and sends its current key state. As an ACK payload only
  goes out with the ACK of the *next* packet, a peripheral follows every key
  change with a key state resync after `CONFIRM_DELAY_MS`, so that a key press
  right after a reset of the central is only delayed by a few ms.
* **No session, no data**: while a peripheral has no session, key events wait
  (and are given up on after the usual number of retries); they are never sent
  unencrypted. With a missing or wrong key nothing gets through at all.

What it does not protect against: jamming, traffic analysis (an eavesdropper
still sees *when* keys change and how long packets are, just not which keys),
somebody who reads the key out of a device or a firmware file (the nRF52840 is
not read protected), and packets that are held back by a jammer and delivered a
little later within the same session.

Host tests (no hardware needed): `make -C tests/crypto interop` (AES / CCM test
vectors, the handshake and session logic against replay, forgery, bit flips,
wrong key, counter wrap), and a link simulation built from the module sources in
`tests/sim` (`./build.sh ../../src/split/esb /tmp/sim enc && ./run_all.sh /tmp/sim`).

## Local Development Setup

Following steps will guide to setup a structure with symbolic linked dictionaries like one below.
```
+- ${MY_ZMK_DEV_DIR}
   +- zmk
      +- nrf     -> ../zmk-feature-split-esb/nrf
      +- nrfxlib -> ../zmk-feature-split-esb/nrfxlib
   +- zmk-config
   +- zmk-feature-split-esb
      +- nrf
      +- nrfxlib
```

Clone this module repo and pull nRF Connect SDK repos via west.
```shell
cd ${MY_ZMK_DEV_DIR}
git clone https://github.com/badjeff/zmk-feature-split-esb.git
cd zmk-feature-split-esb
west init -l config/
west update nrf
west update nrfxlib
```

Clone main ZMK repo.
```shell
cd ${MY_ZMK_DEV_DIR}
git clone https://github.com/zmkfirmware/zmk.git
cd zmk
export NRF_MODULE_DIRS="../zmk-feature-split-esb/nrf"
export NRFXLIB_MODULE_DIRS="../zmk-feature-split-esb/nrfxlib"
ln -s "${NRF_MODULE_DIRS}" nrf
ln -s "${NRFXLIB_MODULE_DIRS}" nrfxlib
```

Build with *ZMK_EXTRA_MODULES*
```shell
cd ${MY_ZMK_DEV_DIR}
cd zmk
# you'd like to put following lines in an executable
export NRF_MODULE_DIRS="../zmk-feature-split-esb/nrf"
export NRFXLIB_MODULE_DIRS="../zmk-feature-split-esb/nrfxlib"
export ZMK_ESB_MODULE_DIRS="../zmk-feature-split-esb"
export ZMK_MODULE_DIRS="${ZMK_ESB_MODULE_DIRS};${NRF_MODULE_DIRS};${NRFXLIB_MODULE_DIRS}"
export SHIELD="corne_left"
export BOARD="nice_nano@2.0.0"
export ZMK_CONFIG_DIR="../zmk-config"
west build -d "build/${SHIELD}" -b "${BOARD}" -S zmk-usb-logging -- \
  -DZMK_EXTRA_MODULES="${ZMK_MODULE_DIRS}" \
  -DSHIELD="${SHIELD}" -DZMK_CONFIG="${ZMK_CONFIG_DIR}"
```


## License

- See `SPDX-License-Identifier` in each file heading
  * [LicenseRef-Nordic-5-Clause](https://github.com/nrfconnect/sdk-nrf/blob/main/LICENSE) licensed from [nRF Connect SDK](https://docs.nordicsemi.com/bundle/ncs-latest/page/nrf/index.html)
  * [MIT](https://github.com/zmkfirmware/zmk/blob/main/LICENSE) licensed from [ZMK](https://github.com/zmkfirmware/zmk/)
