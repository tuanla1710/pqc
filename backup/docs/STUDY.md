# Study: post-quantum link between two embedded points

Build a confidential, authenticated channel between two devices in C.
Point A and point B talk over a short link (UART, SPI, or a bench
simulation of that link). The key agreement and the device identity
use NIST post-quantum algorithms. The records use AES-256-GCM.

This repository carries the study through phase 6. The measured
target is this Linux machine, not a second board.
Phase 1 runs both endpoints in one process, on a one-frame mailbox.
Phase 2 splits them across a TCP byte stream. Phase 3 keeps
`include/pqc_crypto.h` and replaces the OpenSSL backend with PQClean.
The protocol core uses fixed buffers. An MCU port keeps that header
and the same backend files.

## Build and run

```sh
make test
```

`make asan` repeats phase 1 and phase 2 under AddressSanitizer and
UndefinedBehaviorSanitizer. The host does not need OpenSSL. ML-KEM-768
and ML-DSA-65 come from the vendored PQClean sources.

## Question the study answers

Can two embedded endpoints establish a session whose confidentiality
survives a later cryptographically relevant quantum computer, with a
C design whose buffer sizes are known before the code is flashed?

Phases 1–3 answer that on the host: the protocol, a byte stream
between two processes, and a crypto backend whose handshake does not
call `malloc`. Phases 4–6 measure that same image on this machine,
whose link is a local socket rather than a UART.

## Threat model

The attacker sits on the link.

- They record every byte and later obtain a quantum computer. ML-KEM
  is there so that recording is not enough to recover the session key.
  This is the harvest-now, decrypt-later case.
- They can change, drop, or replay bytes. ML-DSA authenticates point B
  before any KEM ciphertext is sent. AES-GCM authenticates each record.
  A sequence number rejects a replay of a record that already opened.
- Point A learns point B's identity public key out of band, at
  provisioning. The public key is not fetched from the network.

Out of scope for every phase: side channels, fault injection, a stolen
device, and writing the lattice arithmetic ourselves. The application
calls a reviewed implementation of FIPS 203 and FIPS 204.

## Profile locked for the study

Both asymmetric algorithms are NIST security category 3. AES-256 keeps
a wide margin once Grover's algorithm is taken into account (the
quantum cost of AES-256 is still far above AES-128).

| Object | Algorithm | Bytes |
| --- | --- | --- |
| Ephemeral public key | ML-KEM-768 (FIPS 203) | 1184 |
| Ephemeral ciphertext | ML-KEM-768 | 1088 |
| Shared secret | ML-KEM | 32 |
| Identity public key | ML-DSA-65 (FIPS 204) | 1952 |
| Identity signature | ML-DSA-65 | 3309 |
| Identity private key (backend) | ML-DSA-65 | 4032 |
| KEM private key (backend) | ML-KEM-768 | 2400 |
| Record key / IV / tag | AES-256-GCM | 32 / 12 / 16 |
| Application payload cap | — | 256 |

The signed offer is 4525 bytes, 4528 with the 3-byte frame header.
That frame does not fit in one classic CAN frame (8 bytes) or one
CAN FD frame (64 bytes). A product link needs a transport that can
carry a 5 KB blob: a UART with a framer, Ethernet, or an explicit
fragment layer. Measuring that limit is part of the study, and it is
already visible on the host.

ML-KEM-512 and ML-DSA-44 are the smaller pair to try in phase 5 if a
given board cannot hold the category-3 keys. They are a different
security level, so they stay out of the default profile.

## Session

Point B holds the ML-DSA-65 private key for the life of the device.
Point A stores only the matching public key (a pointer, so the bytes
can live in flash).

```
A                                         B
|  HELLO  nonce_a                         |
| --------------------------------------> |
|  OFFER  kem_pub || nonce_b || sig      |
| <-------------------------------------- |
|       verify sig over                   |
|       "PQC-EMBED-OFFER-v1" ||           |
|       nonce_a || nonce_b || kem_pub     |
|       using the provisioned public key  |
|  ACCEPT kem_ciphertext                  |
| --------------------------------------> |
|                                         | decapsulate
| HKDF-SHA-256(shared secret,             |
|   salt = nonce_a || nonce_b)            |
|   -> key_a2b, key_b2a, iv_a2b, iv_b2a   |
| DATA  AES-256-GCM records, seq in IV    |
| <-------------------------------------> |
```

Rules already enforced in `src/endpoint.c`:

- The signature is checked before encapsulation. A bad signature
  produces no KEM ciphertext.
- HELLO is refused unless B is idle. The application calls reset
  before a new session, so a stray HELLO cannot wipe a live session.
- Each direction has its own key and IV base. The record IV is that
  base with the sequence byte mixed into the last IV byte.
- The AEAD additional data covers the message type, sequence,
  direction, and plaintext length.
- Sequence numbers start at 1. A repeated sequence is rejected.
- ML-KEM decapsulation of a modified ciphertext still returns 32
  bytes (FIPS 203 implicit rejection). The session looks up, and the
  first data record fails the GCM tag. Scenario 6 checks that.

Frame layout, big-endian lengths:

```
type (1) || payload_len (2) || payload

HELLO   nonce_a (32)
OFFER   kem_pub (1184) || nonce_b (32) || sig (3309)
ACCEPT  kem_ct (1088)
DATA    seq (1) || dir (1) || n (2) || ciphertext (n) || tag (16)
```

## Example payload: a 256-bit AES key as hex

Scenario 7 sends one application key across the session. The key is
32 bytes (256 bits). On the wire it is the 64-character hex string,
not the raw bytes. 64 is under the 256-byte plaintext cap.

```
00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff
```

The same key as bytes:

```
00 11 22 33 44 55 66 77 88 99 aa bb cc dd ee ff
00 11 22 33 44 55 66 77 88 99 aa bb cc dd ee ff
```

Point B parses pairs of digits back into those 32 bytes. A string
whose length is not 64, or that contains a digit outside `0-9` and
`a-f`, is rejected and produces no key.

## What an attacker on the link can see

Scenario 8 is the check for an attacker who can read every byte on
the link and can change those bytes. The attacker does not have the
session key.

After A sends the hex key above, the test reads the frame in the
mailbox and checks three facts:

- The 64-digit string is not present anywhere in the frame.
- The 32 raw key bytes are not present anywhere in the frame.
- Opening that ciphertext with an all-zero AES-256 key and an
  all-zero IV fails the GCM tag, and the output buffer does not
  contain the key.

It then flips one ciphertext byte. B's open fails the tag, so the
modified record is discarded.

That is the demonstration this program can give. It covers recording
the link and changing the link. A stolen device, a side channel on
the MCU, and a break of ML-KEM, ML-DSA, or AES-GCM are outside it.

## What phase 1 measured

`make test` on this host, OpenSSL 3.5.5, 14 Dec 2026. All eight
scenarios passed, including under AddressSanitizer.

Application objects, OpenSSL's own heap excluded:

| Object | Bytes | Where it lives |
| --- | --- | --- |
| Point A state | 184 | BSS on that MCU |
| Point B state | 184 | BSS on that MCU |
| Work buffer | 5791 | BSS, one per MCU |
| One frame mailbox | 4536 | RX (and the same again if TX is buffered) |

A single MCU that keeps one RX frame, the work buffer, and the
endpoint state is about 10.5 KB of application RAM, plus the backend
private keys (about 4032 + 2400 bytes while a handshake is in
progress). The identity public key is 1952 bytes and can stay in
flash; point A holds a pointer.

The private keys in that sum used to live on the OpenSSL heap.
Phase 3 keeps them in the arena in the phase 3 section. The
application objects in the table did not change.

## Decrypt time and the cost curve

Measured on this host (Intel Core i7-8565U, OpenSSL 3.5.5, 14 Dec 2026).
Each figure is the mean of a tight loop.

| Operation | Complexity of one call | Mean time | Samples |
| --- | --- | --- | --- |
| AES-256-GCM open, 64-byte record | Linear in the message length | 0.63 µs | 100000 |
| ML-KEM-768 decapsulate | Fixed-size category-3 KEM | 43.83 µs | 2000 |
| ML-DSA-65 verify | Fixed-size category-3 signature | 186.83 µs | 500 |

Opening the record is the fast step. Establishing and checking the
session costs about 44 µs (decapsulate) plus 187 µs (verify).

The attack curves below are a cost model, not a measurement. Each
trial is assumed to take 1 ns, so the vertical axis can be drawn.
A real quantum computer would spend far longer than 1 ns on one step.

| Security bits | Search | Steps | Years at 1 ns per step |
| --- | --- | --- | --- |
| 128 | Classical, 2^128 | 2^128 | 1.08×10^22 |
| 128 | Grover, 2^64 | 2^64 | 5.85×10^2 |
| 192 | Classical, 2^192 | 2^192 | 1.99×10^41 |
| 192 | Grover, 2^96 | 2^96 | 2.51×10^12 |
| 256 | Classical, 2^256 | 2^256 | 3.67×10^60 |
| 256 | Grover, 2^128 | 2^128 | 1.08×10^22 |

AES-256-GCM is the 256-bit row. ML-KEM-768 and ML-DSA-65 are NIST
category 3, which NIST sets at the cost of attacking AES-192, the
192-bit row. Shor's algorithm makes RSA and elliptic-curve Diffie-Hellman
polynomial. This profile does not use those two.

Grover on AES-256 lands on the same year-count as a classical search
of AES-128: about 10^22 years at the 1 ns assumption. The device still
opens the 64-byte record in 0.63 µs. That gap is the curve.

```mermaid
xychart-beta
    title "log10(years) at 1 ns per trial"
    x-axis "security bits" [128, 192, 256]
    y-axis "log10(years)" 0 --> 65
    line "classical key search" [22.0, 41.3, 60.6]
    line "Grover key search" [2.8, 12.4, 22.0]
```

The measured open, 0.63 µs, is about 10^-14 years. It sits below this
axis. On a plot that reaches 10^60 years, every honest operation in
the table above is on the floor, and both attack curves climb with
the security parameter.

## Code map

| File | Role |
| --- | --- |
| `include/pqc_sizes.h` | Profile, lengths, frame types |
| `include/pqc_crypto.h` | Backend API. This is the porting seam |
| `include/pqc_channel.h` | One-frame mailbox, stand-in for a framed UART |
| `include/pqc_endpoint.h` | Point A and point B |
| `src/crypto_pqclean.c` | PQClean ML-KEM-768 and ML-DSA-65, fixed key arena |
| `src/sym.c` | HKDF-SHA-256 and AES-256-GCM, no heap |
| `third_party/pqclean/` | Vendored PQClean clean sources |
| `src/channel.c` | Frame encode and decode, no heap |
| `src/endpoint.c` | Handshake and records, no heap |
| `src/stream.c` | Start marker, header, payload, timeout |
| `src/net.c` | Loopback TCP |
| `src/point_a.c` | Initiator process |
| `src/point_b.c` | Responder process |
| `src/sim_main.c` | Phase 1, eight scenarios in one process |
| `src/phase2_test.c` | Phase 2, the two processes and the wire |
| `src/phase4_measure.c` | Handshake time and stack watermark |
| `src/pqc_confirm.c` | Every-byte wire checks and the session-key checks |

`src/channel.c` and `src/endpoint.c` do not allocate. Identity and
KEM keys live in a compile-time arena inside `src/crypto_pqclean.c`
(two ML-DSA-65 slots and two ML-KEM-768 slots per process). Secrets
are wiped with `pqc_cleanse` when a session ends or a check fails.
Every copy checks the destination length first.

## Embedded target

The chip does not get an OpenSSL package, and the link line does not
name `libcrypto`. The firmware is the C already in this tree, plus a
board file and a hardware random source. `include/pqc_crypto.h` stays
the API `endpoint.c` calls.

Compile these into the image:

| File | Role on the chip |
| --- | --- |
| `src/crypto_pqclean.c` | ML-KEM-768, ML-DSA-65, key arena |
| `src/sym.c` | HKDF-SHA-256, AES-256-GCM |
| `src/endpoint.c` | Handshake and records |
| `src/channel.c` | One frame: type, length, payload |
| `third_party/pqclean/ml-kem-768/clean/*.c` | FIPS 203, unmodified |
| `third_party/pqclean/ml-dsa-65/clean/*.c` | FIPS 204, unmodified |
| `third_party/pqclean/common/fips202.c` | SHAKE, state embedded, no `malloc` |

Leave these on the host. They are the Linux bench, not the device:

| File | Why it stays off the chip |
| --- | --- |
| `src/net.c` | Loopback TCP |
| `src/stream.c` | `poll` and `clock_gettime` |
| `src/point_a.c`, `src/point_b.c` | Host processes |
| `src/sim_main.c`, `src/phase2_test.c` | Host tests |
| `src/sym_kat.c`, `src/nomalloc_test.c`, `src/heap_wrap.c` | Host checks |

`third_party/pqclean/common/randombytes.c` is compiled for the host
only in its current form. The chip needs a replacement with the same
function name.

Two pieces are new code. Everything else is already written.

1. Random bytes. `pqc_random` in `src/crypto_pqclean.c` and
   `randombytes` in `third_party/pqclean/common/randombytes.c` both
   call Linux `getrandom`. On the chip both read the same hardware
   generator. `pqc_random` returns `PQC_ERR_RANDOM` when the generator
   is not ready. `randombytes` must fill the whole buffer or stop:
   the PQClean callers ignore a short return, and a short return would
   become a key. Do not seed either function from a timer or a counter.

2. Board main and the UART (or SPI) driver. One file owns a
   `pqc_point_a` or a `pqc_point_b`, one `pqc_work`, and one RX
   `pqc_pipe`. It calls the functions in `endpoint.c`. The driver
   reassembles bytes into that pipe. The on-wire layout stays
   `0xA5`, then the 3-byte header, then the payload. The offer is
   4528 bytes, so the driver cannot assume the UART FIFO holds one
   frame. `src/stream.c` is the host version of that reassembly and
   is not linked on the chip.

Point B's ML-DSA key has to survive reset. The host process generates
a new identity every run and hands the public key to point A on the
side. A device cannot do that: A is provisioned with B's public key
out of band, and a new secret each boot makes that public key wrong.
The header has generate, sign, and export. It has no load. The board
file adds a load that copies a stored 4032-byte secret and the
matching 1952-byte public key into one arena slot and returns the
`pqc_identity *` that `pqc_point_b_init` already accepts. Factory
flow: generate once, write the 1952 public bytes into A's flash,
store the secret on B. The ML-KEM key stays ephemeral. `on_hello`
generates it into the arena and reset wipes it.

Reserve memory from the host objects before choosing a part. These
are the MCU-bound `.o` files only, gcc `-O2`, 14 Dec 2026. They do
not include startup code or the UART driver. The `.text` of `point_a`
on the host is larger because that ELF also contains TCP and the
dynamic linker, so do not budget flash from `size point_a`.

| MCU-bound objects | Bytes |
| --- | --- |
| `.text` | 43411 |
| `.rodata` | 2578 |
| Arena `.bss` (`crypto_pqclean.o`) | 19176 |

Add the caller buffers, which are not inside those objects until the
board file declares them: point state 184, work buffer 5791, one RX
frame 4536. That is about 30 KB of RAM before the stack, or about
34 KB if the driver also keeps a TX frame. The 19176-byte arena is
two identity slots and two KEM slots. One device uses one identity
and one live KEM; the second identity slot exists so the host test
can hold two keys in one process.

The stack is separate from that `.bss`. On this machine the painted
high-water is 100400 bytes, measured in phase 4 with the same kind of
caller frame `point_b` uses. `crypto_sign_signature_ctx` is the
largest compiler frame, 78512 bytes (`-fstack-usage`). An 8 KB stack
faults inside the signature. A different chip still needs its own
paint: this number is for gcc `-O2` on x86-64.

Do not add a heap for the handshake. If the vendor startup still
pulls in `malloc`, the handshake has to succeed when `malloc` fails.
`nomalloc_test` is the host proof of that; the chip does not link it.

Bring-up order:

1. Cross-compile the file list above. The link line has no `-lcrypto`.
2. On the host, `make test` is already the known-answer check. On the
   chip, run one sign-then-verify of a fixed message, and one
   AES-256-GCM open of a host-produced vector, before opening the UART.
3. On a later board, loop the UART back, or wire the two boards. One
   sensor reading and one ack cross that wire.
4. Replace the phase 4 numbers in this file with that board's flash,
   RAM, stack high-water, and handshake time.

## Phases

### Phase 1 — host simulation of the two endpoints

Done. `make test` is the record.

Pass criteria, all met:

- B decrypts A's payload and A decrypts B's reply.
- A flipped signature bit is rejected, and A sends no KEM ciphertext.
- A flipped data byte is rejected by AES-GCM.
- A replay of a delivered frame is rejected.
- An offer signed by a different identity is rejected.
- A flipped KEM ciphertext still decapsulates, and the data record then fails.
- The example AES-256 key hex string arrives intact and parses back to the same 32 bytes.
- That same key string is absent from the wire frame, a guessed all-zero key cannot open it, and a flipped ciphertext byte is rejected.

### Phase 2 — two processes and a byte stream

Done. `make test-phase2` is the record. AddressSanitizer is clean,
including the truncated-offer case.

`point_a` and `point_b` are separate processes. `phase2_test` sits
between them on loopback TCP and forwards a byte stream. The stream
frame is `0xA5`, then the same 3-byte header and payload the mailbox
already used. A side that does not receive a whole frame within 800 ms
returns to idle. On that path point B frees the ML-KEM private key.

The eight phase 1 scenarios pass across the socket. A ninth cuts the
offer in half: both sides time out, and point B does not keep the KEM
key (the process exits without an AddressSanitizer leak).

```sh
make test-phase2
```

### Phase 3 — static crypto backend

Done. `make test` is the record, against PQClean instead of OpenSSL.
`include/pqc_crypto.h` did not change, and `endpoint.c` did not move.

ML-KEM-768 and ML-DSA-65 are the PQClean clean implementations,
commit `0586a824fc0d49df0b6b6e9179d8d15d06d0974f`, under
`third_party/pqclean`. The scheme sources are unmodified. Stock
PQClean mallocs each Keccak state; this tree embeds that state in
the context (`common/fips202.c`). HKDF-SHA-256 and AES-256-GCM are
in `src/sym.c`. `sym_kat` checks them against the SHA-256, HMAC-SHA-256
(RFC 4231), HKDF (RFC 5869), AES-256 (FIPS 197 C.3), and AES-256-GCM
known answers. `randombytes` is `getrandom` and does not allocate.

Keys come from a compile-time arena: 2 ML-DSA-65 slots and 2 ML-KEM-768
slots. `nomalloc_test` links with `--wrap=malloc`, `--wrap=calloc`,
and `--wrap=realloc`, arms the guard, and runs one full handshake
(keygen, offer, accept, data, ack). A call to the heap exits 99.
The run printed `handshake without malloc: ok`.

`size -A` on this host, 14 Dec 2026, `-O2`:

| Image | `.text` | `.bss` |
| --- | --- | --- |
| `point_a` | 47721 | 19216 |
| `point_b` | 48417 | 19248 |
| `pqc_sim` | 49798 | 34488 |

The endpoint `.bss` is the key arena (two identity keys and two KEM
keys). `pqc_sim` adds the phase 1 work buffer and both mailboxes,
which `point_a` and `point_b` keep on the stack. Berkeley `size`
reports a larger text column because it folds in `.rodata` and
exception tables: 66847 / 67815 / 69961 for the three images. The
`.bss` column matches the table.

```sh
make test
size -A point_a point_b pqc_sim
```

Pass criteria, all met: `make test` passes, the sizes above are the
linked images, and handshake success does not depend on `malloc`.

### Phase 4 — this machine as the target

Done. There is no UART and no second board. The target is the machine
that built the image: Intel Core i7-8565U, Linux 7.0.0-43-generic,
14 Dec 2026. `point_a` and `point_b` are the two endpoints. The link
is a local byte stream. `phase4_measure` times a `socketpair`.
`phase2_test` times nothing, but it is the same `0xA5` framing over
loopback TCP, and it is the record for a damaged frame.

`./phase4_measure` sends HELLO and stops the clock when B opens the
first data record (`temp=23.5C`). The ack is checked after the clock
stops. The identity already exists, so key generation for ML-DSA is
not in the interval. KEM key generation, the signature, verify,
encapsulate, decapsulate, HKDF, and the AES-GCM open are.

| Path | Samples | Min | Mean | Max |
| --- | --- | --- | --- | --- |
| In-process mailbox | 30 | 620 µs | 1098 µs | 2716 µs |
| `socketpair` and the `0xA5` framer | 20 | 4447 µs | 4735 µs | 5300 µs |

The mailbox figure is the protocol and PQClean. The socket figure is
larger because `src/stream.c` reads one byte per `poll`. That cost is
the host framer, not the lattice arithmetic.

Stack: a 512 KB thread stack painted with `0xCC`. The handshake ran
in a caller frame of 15632 bytes, matching `point_b` (work buffer,
two pipes, the endpoint, the plaintext). Deepest painted byte to the
top of that stack: 100400 bytes. The paint did not reach the bottom
of the region. `gcc -fstack-usage -O2` reports
`crypto_sign_signature_ctx` at 78512 bytes, the largest single frame.
Verify is 56592. The watermark is the call chain, so it is larger
than either frame alone.

ELF sections, `size -A` on the linked images:

| Image | `.text` | `.rodata` | `.data` | `.bss` |
| --- | --- | --- | --- | --- |
| `point_a` | 47721 | 3233 | 16 | 19216 |
| `point_b` | 48417 | 3297 | 16 | 19248 |

`.bss` is the key arena. Static RAM is that plus `.data`. The stack
high-water is on top of `.bss`, not inside it.

`make test-phase2` on this same machine passed, including a signature
byte flipped on the offer, a data byte flipped, a KEM ciphertext byte
flipped, and the offer cut in half. The honest session delivered
`temp=23.5C` and `ack`.

```sh
make test-phase4
make test-phase2
```

### Phase 5 — fit the product constraints

Done for this machine. The phase 4 numbers do not force a smaller
profile or a second framing layer.

- The offer is 4528 bytes. The socket stream on this machine carries
  that in one frame. No fragment layer was added. The cryptographic
  objects were not truncated.
- Static RAM is about 19 KB plus a 100400-byte stack. `.text` is about
  48 KB. This machine has both. The profile stays ML-KEM-768 and
  ML-DSA-65, NIST category 3. ML-KEM-512 and ML-DSA-44 were not built.
- The two points speak this protocol, not TLS. RFC 10024 hybrid groups
  stay the option for a later Linux peer, and they are not the
  implementation on this target.

### Confirmation cases

`make test-confirm` runs `pqc_confirm`. It is part of `make test`.
The cases a classical host can actually decide:

- The objects on the link are ML-KEM-768 and ML-DSA-65 sizes, not an
  X25519 or P-256 share, and the record key is 32 bytes.
- Both endpoints derive the same two direction keys, and those keys
  differ from each other. Empty, 256-byte, and a rejected 257-byte
  plaintext behave as specified.
- Each of the 32 HELLO nonce bytes, each of the 4525 offer bytes, and
  each of the 1088 KEM ciphertext bytes is flipped. A bad offer sends
  no KEM ciphertext. A bad KEM ciphertext still decapsulates, and the
  next record fails the GCM tag.
- Every byte of the hex-key frame, the empty frame, and a 256-byte
  frame is flipped. None of those opens. The hex string and the raw
  key are absent. An all-zero key, `nonce_a`, the KEM public prefix,
  and the KEM ciphertext prefix do not open the record.
- Session 1's traffic key does not open session 2. The tag covers
  direction, sequence, and length. A skipped record, a replay, a
  second HELLO while B is busy, and a reset of B are rejected.

Shor's algorithm and Grover's algorithm are not executed. The suite
does not claim a measurement of lattice security. It shows that a
recording of this link is not an elliptic-curve share, and that the
bytes on the link do not reveal or alter the payload.

### Phase 6 — write the result

Done. The measured target, the profile, the transport, the handshake
time, the stack, and the ELF sizes are in phase 4 and phase 5. Nothing
further is added. A different board would replace those numbers; it
would not add another algorithm.

## References

- FIPS 203, Module-Lattice-Based Key-Encapsulation Mechanism (ML-KEM)
- FIPS 204, Module-Lattice-Based Digital Signature Algorithm (ML-DSA)
- NIST IR 8547 (October 2026), transition to post-quantum standards.
  Quantum-vulnerable signatures are deprecated after 2030 and
  disallowed after 2035 under that guidance.
- RFC 10024 (August 2026), hybrid ML-KEM groups for TLS 1.3, for a
  later Linux peer of these devices.
