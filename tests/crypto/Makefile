# Host tests of the ESB link security layer. Needs a C compiler; the interop
# check additionally needs python3 with the "cryptography" package.
SRC := ../../src/split/esb/crypto
CC ?= cc
CFLAGS ?= -O2 -g
CFLAGS += -std=gnu11 -Wall -Wextra -Werror -DESB_CRYPTO_HOST_TEST -D_GNU_SOURCE -I$(SRC)
BUILD ?= build

.PHONY: test interop clean
test: $(BUILD)/test_crypto
	$(BUILD)/test_crypto $(BUILD)/transcript.txt

interop: test
	python3 check_interop.py $(BUILD)/transcript.txt

$(BUILD)/test_crypto: test_crypto.c $(SRC)/aes.c $(SRC)/ccm.c $(SRC)/link.c $(SRC)/*.h
	mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -fsanitize=address,undefined test_crypto.c $(SRC)/aes.c $(SRC)/ccm.c $(SRC)/link.c -o $@

clean:
	rm -rf $(BUILD)
