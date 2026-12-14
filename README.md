# lightpqc

C library for one post-quantum session between two peers. ML-KEM-768, ML-DSA-65, and AES-256-GCM. Fixed buffers. The handshake does not call `malloc`. Link `liblightpqc.a` into a C program or an embedded image.

This is not a 5G, PC5, or O-RAN stack. It is the session those stacks can call.

## Status

`make test` passes on this Linux host. That is a library test, not a production image.

Before a live radio:

- The stack figures below are gcc `-O2` on x86-64. An 8 KB stack faults inside ML-DSA sign. Paint the stack on the target chip.
- The offer frame is 4528 bytes. The driver must reassemble one whole frame.
- The key arena is not safe for two threads. If the entropy hook fails during key generation, the process aborts.
- PQClean's clean sources are portable C. This tree has no constant-time or side-channel evaluation, and this build is not a certified FIPS module.

## Build

```
make lib
make test
```

`make lib` writes `liblightpqc.a`. The public header is `include/pqc.h`.

```
cc -std=c11 -Iinclude -o app app.c liblightpqc.a
```

`examples/two_peers.c` is the same link, and nothing else.

## QKD images

The design is `apps/qkd/docs`. From the repository root:

```
apps/qkd/scripts/build.sh
```

That builds `liblightpqc.a`, then the three images. An SAE is not its own program. The SAEs of a node are inside the `node` process.

| Program | What it is | Build one image | Output |
| --- | --- | --- | --- |
| SAE | Code inside `node` | `make -C apps/qkd build/bin/node` | `apps/qkd/build/bin/node` |
| KME | One process per KME | `make -C apps/qkd build/bin/kme` | `apps/qkd/build/bin/kme` |
| QKMS | The management server | `make -C apps/qkd build/bin/qkms` | `apps/qkd/build/bin/qkms` |

```
apps/qkd/build/bin/node --version
apps/qkd/build/bin/kme --version
apps/qkd/build/bin/qkms --version
```

Each prints `0.1.0`. A start without a management address exits with status 2. Flags are `-Wall -Wextra -Werror`. The same layout is in `apps/qkd/README.md`.

## Call sequence

1. On a device that has no `getrandom`, call `pqc_set_entropy` with the chip's generator before any other function. The same function feeds key generation. A short read must not return success. On Linux the default is `getrandom`.
2. At manufacture, `pqc_identity_generate`, then `pqc_identity_export_secret`. Store the 4032-byte secret and the 1952-byte public key outside the radio. Give the peer only the public key.
3. On boot, `pqc_identity_import`. Zero a `pqc_point_b`, then `pqc_point_b_init`. Point A is initialized with the peer's public key.
4. The driver reassembles one frame into a `pqc_pipe`. The largest frame is `PQC_OFFER_FRAME_LEN` (4528 bytes). A FIFO that holds less than that cannot carry the offer.
5. HELLO, OFFER, ACCEPT, then `pqc_point_*_send_data` and `pqc_point_*_recv_data`. Plaintext is at most 256 bytes.
6. `pqc_point_b_reset` drops the ephemeral KEM key. The identity pointer stays until `pqc_identity_free`.

The arena holds two identities and two KEM keys. It is not safe to call from two threads at once.

## Memory

Budget for one device, measured on x86-64 with gcc `-O2`. A board paints its own stack.

| Item | Bytes |
| --- | --- |
| Offer frame | 4528 |
| ML-DSA sign stack frame | 78512 |
| Stack high-water on the host | 100400 |
| `point_b` `.text` / `.rodata` / `.bss` | 48417 / 3297 / 19248 |

An 8 KB stack faults inside the signature. `.bss` is the key arena. The stack sits on top of it.

## What stays out of the image

`backup/host` is the earlier Linux demonstration: TCP, a byte framer, and the measurement program. Do not link those files into a microcontroller image. `backup/docs` holds the study notes and the workshop text.

## License

MIT, except the third-party pieces named in `NOTICE`.
