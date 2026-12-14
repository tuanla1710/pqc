CC ?= gcc
AR ?= ar

CFLAGS ?= -std=c11 -Wall -Wextra -Werror -Wpedantic -Wshadow -Wconversion -O2
CPPFLAGS += -Iinclude

PQCLEAN_CFLAGS = -std=c99 -Wall -Wextra -Wpedantic -Werror \
	-Wmissing-prototypes -Wredundant-decls -O2
KEM_DIR = third_party/pqclean/ml-kem-768/clean
DSA_DIR = third_party/pqclean/ml-dsa-65/clean
COMMON_DIR = third_party/pqclean/common

KEM_SRCS = cbd.c indcpa.c kem.c ntt.c poly.c polyvec.c reduce.c symmetric-shake.c verify.c
DSA_SRCS = ntt.c packing.c poly.c polyvec.c reduce.c rounding.c sign.c symmetric-shake.c
KEM_OBJS = $(addprefix $(KEM_DIR)/,$(KEM_SRCS:.c=.o))
DSA_OBJS = $(addprefix $(DSA_DIR)/,$(DSA_SRCS:.c=.o))
COMMON_OBJS = $(COMMON_DIR)/fips202.o $(COMMON_DIR)/randombytes.o

PQC_BACKEND = src/crypto_pqclean.o src/sym.o $(COMMON_OBJS) $(KEM_OBJS) $(DSA_OBJS)
LIB_OBJS = $(PQC_BACKEND) src/channel.o src/endpoint.o

HEADERS = include/pqc.h include/pqc_sizes.h include/pqc_err.h include/pqc_crypto.h \
          include/pqc_channel.h include/pqc_endpoint.h src/sym.h

.PHONY: all lib test test-sym test-nomalloc test-confirm test-example asan clean

all: lib examples/two_peers sym_kat nomalloc_test pqc_confirm

lib: liblightpqc.a

liblightpqc.a: $(LIB_OBJS)
	$(AR) rcs $@ $^

examples/two_peers: examples/two_peers.c liblightpqc.a
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ examples/two_peers.c liblightpqc.a

sym_kat: src/sym_kat.o src/sym.o
	$(CC) $(CFLAGS) -o $@ $^

nomalloc_test: src/nomalloc_test.o src/heap_wrap.o src/channel.o src/endpoint.o $(PQC_BACKEND)
	$(CC) $(CFLAGS) -Wl,--wrap=malloc -Wl,--wrap=calloc -Wl,--wrap=realloc -o $@ $^

pqc_confirm: src/pqc_confirm.o $(PQC_BACKEND) src/channel.o src/endpoint.o
	$(CC) $(CFLAGS) -o $@ $^

src/%.o: src/%.c $(HEADERS)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ $<

$(KEM_DIR)/%.o: $(KEM_DIR)/%.c
	$(CC) $(PQCLEAN_CFLAGS) -I$(KEM_DIR) -I$(COMMON_DIR) -c -o $@ $<

$(DSA_DIR)/%.o: $(DSA_DIR)/%.c
	$(CC) $(PQCLEAN_CFLAGS) -I$(DSA_DIR) -I$(COMMON_DIR) -c -o $@ $<

$(COMMON_DIR)/%.o: $(COMMON_DIR)/%.c
	$(CC) $(PQCLEAN_CFLAGS) -I$(COMMON_DIR) -c -o $@ $<

test-sym: sym_kat
	./sym_kat

test-nomalloc: nomalloc_test
	./nomalloc_test

test-confirm: pqc_confirm
	./pqc_confirm

test-example: examples/two_peers
	./examples/two_peers

test: test-sym test-nomalloc test-confirm test-example

asan:
	$(MAKE) clean
	$(MAKE) test-sym test-nomalloc test-confirm test-example \
		CFLAGS='-std=c11 -Wall -Wextra -Werror -Wpedantic -Wshadow -Wconversion -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer' \
		PQCLEAN_CFLAGS='-std=c99 -Wall -Wextra -Wpedantic -Werror -Wmissing-prototypes -Wredundant-decls -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer'

clean:
	rm -f src/*.o $(KEM_OBJS) $(DSA_OBJS) $(COMMON_OBJS) \
		liblightpqc.a examples/two_peers sym_kat nomalloc_test pqc_confirm \
		pqc_sim point_a point_b phase2_test phase4_measure
