#!/usr/bin/env python3
# Copyright (c) 2026 The ZMK Contributors
# SPDX-License-Identifier: MIT
"""Redo a session transcript written by test_crypto with an independent
AES / AES-CCM implementation (the Python "cryptography" package): key
derivation, handshake MACs, session key and every data frame must match."""
import sys

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESCCM


def aes(key, block):
    enc = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return enc.update(block) + enc.finalize()


def main(path):
    items = [line.split() for line in open(path)]
    get = lambda name: [bytes.fromhex(v) for k, v in items if k == name]
    key = get("key")[0]
    tag = int([v for k, v in items if k == "tag"][0])
    hello, chal = get("hello")[0], get("challenge")[0]

    k_hello = aes(key, b"ZMK-ESB1 hello  ")
    k_chal = aes(key, b"ZMK-ESB1 chal   ")
    k_sess = aes(key, b"ZMK-ESB1 session")

    assert hello[0] == 0xE1 and len(hello) == 17
    np = hello[1:9]
    assert hello[9:] == aes(k_hello, np + bytes(8))[:8], "HELLO MAC"

    assert chal[0] == 0xE2 and len(chal) == 17
    nc = chal[1:9]
    assert chal[9:] == aes(k_chal, np + nc)[:8], "CHALLENGE MAC"

    ks = aes(k_sess, np + nc)
    ccm = AESCCM(ks, tag_length=tag)
    n = 0
    for direction, name in ((1, "p2c"), (2, "c2p")):
        plains, frames = get(name + "_plain"), get(name + "_frame")
        assert len(plains) == len(frames) == 5
        for i, (plain, frame) in enumerate(zip(plains, frames)):
            assert frame[0] == 0xE4
            ctr = int.from_bytes(frame[1:5], "big")
            assert ctr == i + 1, "counter"
            nonce = bytes([direction]) + frame[1:5] + bytes(8)
            assert ccm.encrypt(nonce, plain, None) == frame[5:], "frame %s %d" % (name, i)
            assert ccm.decrypt(nonce, frame[5:], None) == plain
            n += 1
    k_nak = aes(key, b"ZMK-ESB1 nak    ")
    nak_for, nak = get("nak_for")[0], get("nak")[0]
    assert nak[0] == 0xE3 and len(nak) == 9
    assert nak[1:] == AESCCM(k_nak, tag_length=8).encrypt(bytes(13), b"", nak_for), "NAK MAC"

    print("interop: handshake, NAK and %d data frames match the reference implementation" % n)


if __name__ == "__main__":
    main(sys.argv[1])
