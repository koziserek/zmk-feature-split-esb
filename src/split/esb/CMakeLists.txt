# Copyright (c) 2025 The ZMK Contributors
# SPDX-License-Identifier: MIT

zephyr_library()

zephyr_library_sources( common.c )
zephyr_library_sources_ifdef(CONFIG_ZMK_SPLIT_ROLE_CENTRAL  central.c)
zephyr_library_sources_ifndef(CONFIG_ZMK_SPLIT_ROLE_CENTRAL peripheral.c)

# zephyr_include_directories(${ZEPHYR_CURRENT_MODULE_DIR}/include)
zephyr_include_directories(${APPLICATION_SOURCE_DIR}/include)

if(CONFIG_SOC_NRF5340_CPUAPP)
    zephyr_library_sources(
        53_app/app_esb_53_app.c
    )
else ()
    # assume a 52 series board is selected
    zephyr_library_sources(app_esb.c)
    zephyr_library_sources_ifdef(CONFIG_ZMK_SPLIT_ESB_USE_TIMESLOT timeslot.c)
endif()
zephyr_library_include_directories(.)

if(CONFIG_ZMK_SPLIT_ESB_ENCRYPTION)
    zephyr_library_sources(
        esb_crypto.c
        crypto/aes.c
        crypto/ccm.c
        crypto/link.c
    )

    # The link key. A missing or weak key must never go unnoticed: that would
    # be a keyboard that broadcasts what is typed.
    set(ESB_KEY "${CONFIG_ZMK_SPLIT_ESB_ENCRYPTION_KEY}")
    string(LENGTH "${ESB_KEY}" ESB_KEY_LEN)
    string(TOLOWER "${ESB_KEY}" ESB_KEY_LOWER)
    math(EXPR ESB_TAG_ODD "${CONFIG_ZMK_SPLIT_ESB_ENCRYPTION_TAG_LEN} % 2")

    if(ESB_TAG_ODD)
        message(FATAL_ERROR "CONFIG_ZMK_SPLIT_ESB_ENCRYPTION_TAG_LEN must be even (4, 6, 8, ... 16).")
    endif()

    if(CONFIG_ZMK_SPLIT_ESB_ENCRYPTION_NO_KEY_COMPILE_TEST)
        if(NOT ESB_KEY STREQUAL "")
            message(FATAL_ERROR
                "CONFIG_ZMK_SPLIT_ESB_ENCRYPTION_NO_KEY_COMPILE_TEST=y and a "
                "CONFIG_ZMK_SPLIT_ESB_ENCRYPTION_KEY are both set. Decide: a compile test "
                "without a key, or real firmware with a key.")
        endif()
        message(WARNING
            "ESB link encryption: building WITHOUT a link key "
            "(CONFIG_ZMK_SPLIT_ESB_ENCRYPTION_NO_KEY_COMPILE_TEST=y). This firmware is a "
            "compile test only: it can NOT communicate over ESB. Do not flash it.")
    elseif(ESB_KEY STREQUAL "")
        message(FATAL_ERROR
            "ESB link encryption is enabled (CONFIG_ZMK_SPLIT_ESB_ENCRYPTION=y, the default) "
            "but no link key is set.\n"
            "Set CONFIG_ZMK_SPLIT_ESB_ENCRYPTION_KEY to 32 hex digits (e.g. from "
            "`openssl rand -hex 16`), the same on the central and all peripherals, in a file "
            "that is NOT committed to a public repository. See the README, \"Link "
            "encryption\".\n"
            "To build without encryption (everything typed can be read by anyone nearby) set "
            "CONFIG_ZMK_SPLIT_ESB_ENCRYPTION=n.")
    elseif(NOT ESB_KEY_LEN EQUAL 32 OR NOT ESB_KEY MATCHES "^[0-9a-fA-F]+$")
        message(FATAL_ERROR
            "CONFIG_ZMK_SPLIT_ESB_ENCRYPTION_KEY must be exactly 32 hex digits (128 bit), "
            "it has ${ESB_KEY_LEN} characters.")
    elseif(ESB_KEY_LOWER MATCHES "^(00|11|22|33|44|55|66|77|88|99|aa|bb|cc|dd|ee|ff)+$"
           OR ESB_KEY_LOWER MATCHES "^(0123456789abcdef)+$"
           OR ESB_KEY_LOWER STREQUAL "000102030405060708090a0b0c0d0e0f"
           OR ESB_KEY_LOWER STREQUAL "00112233445566778899aabbccddeeff"
           OR ESB_KEY_LOWER STREQUAL "2b7e151628aed2a6abf7158809cf4f3c"
           OR ESB_KEY_LOWER STREQUAL "c0c1c2c3c4c5c6c7c8c9cacbcccdcecf"
           # keys of this repository's own tests
           OR ESB_KEY_LOWER STREQUAL "5a1b3c7d9e0f2a4b6c8d0e1f3a5b7c9d"
           OR ESB_KEY_LOWER STREQUAL "8e73b0f7da0e6452c810f32b809079e5"
           OR ESB_KEY_LOWER STREQUAL "603deb1015ca71be2b73aef0857d7781")
        message(FATAL_ERROR
            "CONFIG_ZMK_SPLIT_ESB_ENCRYPTION_KEY is a well known / trivial value. "
            "Use a random key, e.g. from `openssl rand -hex 16`.")
    else()
        message(STATUS "ESB link encryption: enabled, link key is set")
    endif()
endif()

set(CENTRAL_H "${APPLICATION_SOURCE_DIR}/../app/include/zmk/split/central.h")
file(READ "${CENTRAL_H}" CONTENTS)
set(DEFAULT_LINE "#define ZMK_SPLIT_CENTRAL_PERIPHERAL_COUNT MAX(BLE_PERIPHERAL_COUNT, WIRED_PERIPHERAL_COUNT)")
if(CONFIG_ZMK_SPLIT_ESB_PERIPHERAL_COUNT GREATER 0)
    message(STATUS "ESB peripheral count is > 0")
    set(NEW_LINE "#define ZMK_SPLIT_CENTRAL_PERIPHERAL_COUNT ${CONFIG_ZMK_SPLIT_ESB_PERIPHERAL_COUNT}")
else()
    message(STATUS "Restoring default peripheral count")
    set(NEW_LINE "${DEFAULT_LINE}")
endif()
# Replace the whole line
string(REGEX REPLACE
    "#define[ \t]+ZMK_SPLIT_CENTRAL_PERIPHERAL_COUNT[^\r\n]*"
    "${NEW_LINE}"
    CONTENTS_MODIFIED
    "${CONTENTS}"
)
# Only write if changed
if(NOT CONTENTS STREQUAL CONTENTS_MODIFIED)
    file(WRITE "${CENTRAL_H}" "${CONTENTS_MODIFIED}")
    message(STATUS "central.h updated")
endif()

#---
# add a pointer to "static void radio_dynamic_irq_handler(const void *args)" in nrf/subsys/esb/esb.c
# to make it be accessible via "extern"
#---
# file(READ   ${APPLICATION_SOURCE_DIR}/../nrf/subsys/esb/esb.c CONTENTS)
# if(NOT CONTENTS MATCHES "__ptr__radio_dynamic_irq_handler")
#     set(PATCH "void *__ptr__radio_dynamic_irq_handler = &radio_dynamic_irq_handler;\n")
#     file(APPEND ${APPLICATION_SOURCE_DIR}/../nrf/subsys/esb/esb.c "${PATCH}")
# endif()
