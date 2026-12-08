CC      ?= gcc
CFLAGS  ?= -O2 -Wall -Wextra -std=gnu11
CFLAGS  += -Iinclude
LDLIBS  += -ldl

BUILD   := build
LIBS    := $(BUILD)/libaes_ttable.so $(BUILD)/libaes_preload.so $(BUILD)/libaes_ni.so
BINS    := $(BUILD)/test_aes $(BUILD)/bench $(BUILD)/victim $(BUILD)/calibrate $(BUILD)/attacker

.PHONY: all test check eval clean

all: $(LIBS) $(BINS)

src/aes_tables.c: tools/gen_tables.py
	python3 $< > $@

$(BUILD):
	mkdir -p $@

$(BUILD)/libaes_ttable.so: src/aes_ttable.c src/aes_tables.c include/aes.h | $(BUILD)
	$(CC) $(CFLAGS) -fPIC -shared -o $@ src/aes_ttable.c src/aes_tables.c

$(BUILD)/libaes_preload.so: src/aes_ttable.c src/aes_tables.c include/aes.h | $(BUILD)
	$(CC) $(CFLAGS) -DAES_PRELOAD -fPIC -shared -o $@ src/aes_ttable.c src/aes_tables.c

$(BUILD)/libaes_ni.so: src/aes_ni.c include/aes.h | $(BUILD)
	$(CC) $(CFLAGS) -maes -fPIC -shared -o $@ $<

$(BUILD)/test_aes: tests/test_aes.c src/aes_loader.c include/aes_loader.h | $(BUILD)
	$(CC) $(CFLAGS) -o $@ tests/test_aes.c src/aes_loader.c $(LDLIBS)

$(BUILD)/bench: tests/bench.c src/aes_loader.c include/aes_loader.h | $(BUILD)
	$(CC) $(CFLAGS) -o $@ tests/bench.c src/aes_loader.c $(LDLIBS)

$(BUILD)/victim: src/victim.c src/aes_loader.c include/aes_loader.h include/protocol.h | $(BUILD)
	$(CC) $(CFLAGS) -o $@ src/victim.c src/aes_loader.c $(LDLIBS)

$(BUILD)/calibrate: tests/calibrate.c src/flush_reload.c include/flush_reload.h | $(BUILD)
	$(CC) $(CFLAGS) -o $@ tests/calibrate.c src/flush_reload.c -lpthread

$(BUILD)/attacker: src/attacker.c src/flush_reload.c src/key_recovery.c src/aes_inverse.c \
                   include/flush_reload.h include/key_recovery.h include/aes_inverse.h include/protocol.h | $(BUILD)
	$(CC) $(CFLAGS) -o $@ src/attacker.c src/flush_reload.c src/key_recovery.c src/aes_inverse.c -lpthread $(LDLIBS)

test: $(LIBS) $(BUILD)/test_aes
	$(BUILD)/test_aes $(BUILD)/libaes_ni.so $(BUILD)/libaes_ttable.so $(BUILD)/libaes_preload.so

check: all
	./scripts/ci_check.sh

eval: all
	./scripts/run_eval.sh

clean:
	rm -rf $(BUILD)
