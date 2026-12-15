# Production images for the QKD network. The harness is not installed on a node.
CC ?= gcc
CXX ?= g++
AR ?= ar

PQC_ROOT := ../..
PQC_LIB := $(PQC_ROOT)/liblightpqc.a
BUILD := build

CFLAGS ?= -std=c11 -Wall -Wextra -Werror -Wpedantic -Wshadow -Wconversion \
	-Wmissing-prototypes
CXXFLAGS ?= -std=c++17 -Wall -Wextra -Werror -Wpedantic -Wshadow -Wconversion
LDFLAGS ?=
CPPFLAGS += -Iinclude -I$(PQC_ROOT)/include

QLN_SRCS := src/node/qln_version.c src/node/qln_id.c src/node/qln_commission.c \
	src/node/qln_pipe.c src/node/qln_x25519.c src/node/qln_session.c \
	src/node/qln_photon.c src/node/qln_party.c src/node/qln_sae.c src/node/qln_catalog.c \
	src/node/qln_sha384.c src/node/qln_tls.c src/node/qln_svc.c \
	src/node/qln_console.c src/node/qln_operator.c
QLN_OBJS := $(patsubst src/node/%.c,$(BUILD)/node/%.o,$(QLN_SRCS))

IMAGE_LDFLAGS = -Wl,--whole-archive $(BUILD)/libqln.a -Wl,--no-whole-archive $(PQC_LIB)

.PHONY: all images harness lib clean console test

all: images harness

images: $(BUILD)/bin/node $(BUILD)/bin/kme $(BUILD)/bin/qkms

harness: $(BUILD)/bin/qkd_example

lib: $(BUILD)/libqln.a

$(PQC_LIB):
	$(MAKE) -C $(PQC_ROOT) lib

$(BUILD)/libqln.a: $(QLN_OBJS)
	$(AR) rcs $@ $^

$(BUILD)/node/%.o: src/node/%.c include/qln.h include/qln_version.h
	@mkdir -p $(dir $@)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ $<

$(BUILD)/bin/node: src/node/node.c $(BUILD)/libqln.a $(PQC_LIB)
	@mkdir -p $(dir $@)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ src/node/node.c $(IMAGE_LDFLAGS) $(LDFLAGS)

$(BUILD)/kme/kme.o: src/kme/kme.cpp include/qln.h
	@mkdir -p $(dir $@)
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) -DQLN_IMAGE_MAIN -c -o $@ $<

$(BUILD)/kme/relay.o: src/kme/relay.cpp include/qln.h
	@mkdir -p $(dir $@)
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) -c -o $@ $<

$(BUILD)/bin/kme: $(BUILD)/kme/kme.o $(BUILD)/kme/relay.o $(BUILD)/libqln.a $(PQC_LIB)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) -o $@ $(BUILD)/kme/kme.o $(BUILD)/kme/relay.o $(IMAGE_LDFLAGS) $(LDFLAGS)

$(BUILD)/qkms/qkms.o: src/qkms/qkms.cpp include/qln.h
	@mkdir -p $(dir $@)
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) -DQLN_IMAGE_MAIN -c -o $@ $<

$(BUILD)/bin/qkms: $(BUILD)/qkms/qkms.o $(BUILD)/libqln.a $(PQC_LIB)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) -o $@ $(BUILD)/qkms/qkms.o $(IMAGE_LDFLAGS) $(LDFLAGS)

$(BUILD)/harness/kme.o: src/kme/kme.cpp include/qln.h
	@mkdir -p $(dir $@)
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) -c -o $@ $<

$(BUILD)/harness/relay.o: src/kme/relay.cpp include/qln.h
	@mkdir -p $(dir $@)
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) -c -o $@ $<

$(BUILD)/harness/qkms.o: src/qkms/qkms.cpp include/qln.h
	@mkdir -p $(dir $@)
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) -c -o $@ $<

$(BUILD)/harness/qkd_example.o: src/qkd_example.cpp include/qln.h
	@mkdir -p $(dir $@)
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) -c -o $@ $<

$(BUILD)/bin/qkd_example: $(BUILD)/harness/qkd_example.o $(BUILD)/harness/kme.o \
		$(BUILD)/harness/relay.o $(BUILD)/harness/qkms.o \
		$(BUILD)/libqln.a $(PQC_LIB)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) -o $@ $(BUILD)/harness/qkd_example.o $(BUILD)/harness/kme.o \
		$(BUILD)/harness/relay.o $(BUILD)/harness/qkms.o $(IMAGE_LDFLAGS) $(LDFLAGS)

console:
	npm --prefix web/console ci
	npm --prefix web/console run build

test: images harness
	.venv/bin/pytest -q tests/pytest
	.venv/bin/robot --outputdir $(BUILD)/robot tests/robot

clean:
	rm -rf $(BUILD) build-asan

asan:
	$(MAKE) BUILD=build-asan images harness \
		CFLAGS="-std=c11 -Wall -Wextra -Werror -Wpedantic -Wshadow -Wconversion -Wmissing-prototypes -fsanitize=address -fno-omit-frame-pointer" \
		CXXFLAGS="-std=c++17 -Wall -Wextra -Werror -Wpedantic -Wshadow -Wconversion -fsanitize=address -fno-omit-frame-pointer" \
		LDFLAGS="-fsanitize=address"
	$(CC) $(CPPFLAGS) -std=c11 -Wall -Wextra -Werror -Wpedantic -Werror=implicit-function-declaration \
		-Dmalloc=qln_photon_malloc_forbidden -c -o build-asan/photon-nomalloc.o src/node/qln_photon.c
	$(CC) $(CPPFLAGS) -std=c11 -Wall -Wextra -Werror -Wpedantic -Werror=implicit-function-declaration \
		-Dmalloc=qln_photon_malloc_forbidden -c -o build-asan/party-nomalloc.o src/node/qln_party.c
