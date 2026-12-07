/*
 * Copyright (c) 2026 The ZMK Contributors
 *
 * SPDX-License-Identifier: MIT
 */

#pragma once

/*
 * The crypto / link security code in this directory is plain C without any
 * Zephyr dependency except for the short critical sections below, so that it
 * can be compiled and tested on a PC (see tests/crypto).
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#if defined(ESB_CRYPTO_HOST_TEST)
#define ESB_CRYPTO_LOCK() (0U)
#define ESB_CRYPTO_UNLOCK(key) ((void)(key))
#else
#include <zephyr/kernel.h>
#define ESB_CRYPTO_LOCK() irq_lock()
#define ESB_CRYPTO_UNLOCK(key) irq_unlock(key)
#endif
