# Post-quantum security for O-RAN, private 5G, and sidelink

What a two-point PQC module costs, with 5G sidelink as the example

[Author names, affiliation]

14 December 2026

About 15 minutes. Each rule is one slide.

---

## What this talk answers

Where does post-quantum cryptography actually sit in O-RAN, in a
private 5G network, and in device-to-device communication, and what
does a direct link between two embedded endpoints cost?

The evidence is a C module test: ML-KEM-768, ML-DSA-65, AES-256-GCM,
fixed buffers, no heap on the handshake. It is not an O-RAN build, not
a 5G core, and not a PC5 stack.

---

## Three systems, two different jobs

Shor's algorithm makes the asymmetric pieces polynomial: ECDH, ECDSA,
and ECIES. The symmetric pieces stay. 5G-AKA, NEA, and NIA are
symmetric. AES-256-GCM on a record is symmetric. Post-quantum work
replaces the handshake and the signatures, not the per-slot cipher.

| System | Asymmetric part a recording can attack | What stays symmetric |
| --- | --- | --- |
| O-RAN open interfaces | TLS or IPsec on O1, A1, E2, F1, and the fronthaul M-plane. O-RU and O-DU certificates | User-plane samples on the fronthaul, after the session exists |
| Private 5G | SUCI (ECIES today) on the air interface. TLS on the service-based interfaces. IPsec on N2 and N3 | 5G-AKA, NAS and AS ciphers |
| 5G sidelink, and the same pattern in 6G D2D | PC5 unicast setup between two UEs, including out of coverage. Broadcast messages that carry a signature | The cipher on PC5 user traffic after the security context exists |

O-CU, the RIC, and the 5G core are Linux hosts. Hybrid TLS
(X25519 with ML-KEM, RFC 10024) is the path there. This module is the
other path: an O-RU, a UE modem, or two sidelink UEs, where the image
has a fixed RAM budget and no OpenSSL.

6G air-interface security is not specified yet. The numbers below are
a budget that design can be checked against. They are not a 6G
protocol.

---

## Example: 5G sidelink

NR sidelink is the PC5 link between two UEs. The network may schedule
it (mode 1) or the UEs may select resources themselves (mode 2),
including when the gNB is absent. Security for V2X over PC5 is
specified in 3GPP TS 33.536. This talk does not implement that
specification. It uses PC5 unicast as the system the two-point module
is sized for.

Two cases:

- Unicast, out of coverage. Two UEs must authenticate and agree a
  session key with identities that were provisioned earlier, not
  fetched from the gNB. That is Point A and Point B in this test.
  The long-term public key is the factory credential. ML-KEM is the
  fresh secret. ML-DSA is the check that the offer came from the
  provisioned peer. AES-256-GCM is the traffic cipher after that.
  One millisecond of setup is a session cost. It is not a cost per
  transport block.
- Broadcast, for example a periodic awareness message. There is no
  handshake. There is a signature. An ML-DSA-65 signature is 3309
  bytes, and the signed offer in this test is 4528 bytes on the wire.
  One sidelink transport block is often smaller than that, so the
  offer has to be segmented, the way RLC already segments PC5, or the
  profile has to drop to ML-DSA-44 and the category has to be written
  down. The cryptographic objects were not truncated to force a fit.

Private 5G is the same direct link inside a campus: two vehicles, two
robots, or a robot and a controller, on a non-public network, with
credentials installed locally. O-RAN is the same split one layer up.
The RIC and the CU take hybrid TLS. The radio unit takes a fixed
buffer.

---

## Threat model

The attacker sits on the link.

| They can | The design answers with |
| --- | --- |
| Record now, decrypt later | ML-KEM-768, a fresh key each session |
| Change the responder's offer | ML-DSA-65, checked before any KEM ciphertext is sent |
| Change a record | AES-256-GCM |
| Replay a record that already opened | A sequence number in the AEAD data |

Out of scope, and said so in the talk: side channels, fault injection,
a stolen device, and a break of ML-KEM, ML-DSA, or AES-GCM.

---

## Profile

NIST security category 3 on both asymmetric algorithms. AES-256 for
the records. Grover's algorithm cuts the exponent of a key search in
half, so AES-256 is the margin, not AES-128.

| Object | Algorithm | Bytes |
| --- | --- | --- |
| Ephemeral public key | ML-KEM-768, FIPS 203 | 1184 |
| Ephemeral ciphertext | ML-KEM-768 | 1088 |
| Shared secret | ML-KEM | 32 |
| Identity public key | ML-DSA-65, FIPS 204 | 1952 |
| Identity signature | ML-DSA-65 | 3309 |
| Record | AES-256-GCM, HKDF-SHA-256 | key 32, IV 12, tag 16 |

The signed offer is 4528 bytes on the wire. That does not fit one
CAN frame (8 bytes), one CAN FD frame (64 bytes), or, in general, one
sidelink transport block. The transport has to carry a 5 KB blob, or
a fragment layer has to sit under the frame. RLC segmentation on PC5
is that layer in a real UE. This test did not truncate the
cryptographic objects to force a fit.

---

## Session

This is a study session, not a PC5-S procedure. Point B holds the
ML-DSA-65 private key for the life of the device. Point A stores only
the public key. On a sidelink UE those bytes are the provisioned
identity, not a key fetched over Uu.

```
A                                         B
|  HELLO   nonce_a                        |
| --------------------------------------> |
|  OFFER   kem_pub || nonce_b || sig      |
| <-------------------------------------- |
|  verify, then encapsulate               |
|  ACCEPT  kem ciphertext                 |
| --------------------------------------> |
|  HKDF-SHA-256(shared secret,            |
|    salt = nonce_a || nonce_b)           |
|  DATA    AES-256-GCM, sequence in IV    |
| <-------------------------------------> |
```

A bad signature produces no KEM ciphertext. A modified KEM ciphertext
still decapsulates: FIPS 203 implicit rejection returns 32 bytes that
do not match the peer, and the next record fails the GCM tag.

---

## Where each check stops

Solid arrows are the honest session. Dashed arrows are the stop.
The session does not continue past a dashed arrow.

```mermaid
flowchart TD
  hello["1 HELLO: nonce_a, A to B"]
  offer["2 OFFER: signed key, B to A"]
  badSig["Bad signature sends nothing"]
  cut["Cut offer drops the KEM key"]
  accept["3 ACCEPT: ciphertext, A to B"]
  badCt["Changed ciphertext fails the tag"]
  records["4 Records: AES-256-GCM both ways"]
  badByte["Changed byte fails the tag"]
  replay["Replay rejected by sequence"]
  opened["B opens temp=23.5C. A opens ack"]

  hello --> offer
  offer --> accept
  offer -.-> badSig
  offer -.-> cut
  accept --> records
  accept -.-> badCt
  records --> opened
  records -.-> badByte
  records -.-> replay
```

The hex string and the 32 key bytes are not in the frame. An all-zero
key and IV fail the tag.

---

## What was built

Plain C. Fixed buffers. The handshake does not call `malloc`.

| Piece | Where it lives |
| --- | --- |
| ML-KEM-768 and ML-DSA-65 | PQClean clean sources, vendored |
| SHAKE state | Embedded in the context. Stock PQClean allocates it |
| HKDF-SHA-256 and AES-256-GCM | `src/sym.c`, checked against published vectors |
| Long-term and session keys | A compile-time arena: 2 identity slots, 2 KEM slots |
| Protocol | `endpoint.c`. The crypto API did not change when OpenSSL was removed |

The target image does not link OpenSSL. Random bytes on this host
come from `getrandom`. A microcontroller replaces that one function
with the chip's generator. A short read is not allowed to become a key.

---

## How the module was tested

Six phases, one host, Intel Core i7-8565U, 14 December 2026.
`make test` is the record. AddressSanitizer is clean on phases 1 and 2.

| Phase | What it shows |
| --- | --- |
| 1 | Both endpoints, one process, eight scenarios |
| 2 | Two processes, a byte stream, a 800 ms timeout, a cut offer |
| 3 | PQClean instead of OpenSSL. Handshake still succeeds when `malloc` is wrapped to fail |
| 4 | Time, stack high-water, and ELF size on this machine |
| 5 | This link carries 4528 bytes, so the category-3 profile stays |
| 6 | Those numbers, and no further algorithms |
| Confirm | Every offer byte, every KEM ciphertext byte, every data-frame byte. `make test-confirm` |

The confirm suite does not run Shor or Grover. It shows the recording
is an ML-KEM ciphertext and an ML-DSA signature, and that those bytes
do not open or alter the payload. The wire on this machine is a local
socket, not a UART. There is no second board in this report.

---

## What the attacker on the wire could not do

One application payload is a 256-bit AES key, sent as 64 hex digits.
After a honest session the test reads the frame:

- The hex string is not in the frame.
- The 32 raw key bytes are not in the frame.
- Opening the ciphertext with an all-zero key and IV fails the tag.

Then one byte is changed.

| Fault | Result |
| --- | --- |
| One bit of the ML-DSA signature | A rejects the offer and sends no KEM ciphertext |
| Offer signed by a different identity | A rejects it |
| One byte of the data ciphertext | B rejects the record |
| Replay of a delivered record | Rejected |
| One byte of the KEM ciphertext | Decapsulation returns. The data record then fails the tag |
| Offer cut in half | Both sides time out. B does not keep the KEM key |

Honest path: B opens `temp=23.5C`. A opens `ack`.

---

## Time and memory

Clock starts when HELLO is sent and stops when B opens the first data
record. The long-term ML-DSA key already exists. The interval includes
KEM key generation, sign, verify, encapsulate, decapsulate, HKDF, and
the AES-GCM open.

| Path | Samples | Min | Mean | Max |
| --- | --- | --- | --- | --- |
| In-process mailbox | 30 | 620 µs | 1098 µs | 2716 µs |
| Socket and the byte framer | 20 | 4447 µs | 4735 µs | 5300 µs |

The socket figure is larger because the host framer reads one byte
per `poll`. That is not the cost of the lattice arithmetic.

| Resource | Measured |
| --- | --- |
| Stack high-water, paint `0xCC` | 100400 bytes |
| Largest single frame, ML-DSA sign | 78512 bytes |
| `point_b` `.text` / `.rodata` / `.bss` | 48417 / 3297 / 19248 bytes |

`.bss` is the key arena. The stack is on top of it, not inside it.
An 8 KB stack faults inside the signature. These sizes are gcc `-O2`
on x86-64. A board needs its own paint and its own map.

---

## What this report does not claim

- This is not PC5, not TS 33.536, and not an O-RAN interface. It is
  the cost of the cryptographic module those systems would call.
- The 1.1 ms figure is a session setup on this host, not a per-slot
  cost, and not a measurement on a UE modem or an O-RU.
- The image has not been flashed to a UART, SPI, or PC5 radio.
- PQClean's clean implementation is portable C, not a constant-time
  claim and not a side-channel evaluation.
- Hybrid TLS (RFC 10024) is the path for the RIC, the O-CU, and the
  5G core. It was not the path measured here.
- NIST category 3 is the cost of attacking AES-192, not a proof that
  no quantum algorithm will ever improve on that.
- 5G-AKA is not replaced by this module. A quantum computer does not
  break the symmetric AKA core the way it breaks ECIES and ECDH.

A smaller part that cannot hold about 48 KB of code, 19 KB of arena,
and a 100 KB stack would rebuild the same protocol with ML-KEM-512
and ML-DSA-44, and would record that it dropped to category 1.
This machine did not need that.

---

## Close

O-RAN servers and the private-5G core take hybrid TLS. An O-RU and a
sidelink pair take a fixed-buffer module: ML-KEM-768, ML-DSA-65, then
AES-256-GCM, no heap on the handshake, no OpenSSL in the image.

On this host the module test passes: a recording does not contain the
payload, a changed byte does not open, a cut offer does not leave a
live KEM key. Mean time from HELLO to the first opened record is
1.1 ms in-process. The stack high-water is 100 KB.

The next measurement is the same budget on the two places that are
not Linux servers: an O-RU, and a pair of sidelink UEs that must
segment a 4528-byte offer. Hybrid TLS remains the separate path for
O1, A1, and the private-5G service-based interfaces.

---

## Backup: standards

- FIPS 203, Module-Lattice-Based Key-Encapsulation Mechanism
- FIPS 204, Module-Lattice-Based Digital Signature Algorithm
- NIST IR 8547 (October 2026): quantum-vulnerable signatures deprecated
  after 2030 and disallowed after 2035 under that guidance
- RFC 10024 (August 2026): hybrid ML-KEM groups for TLS 1.3, for O-RAN
  management interfaces and the 5G core, not for the module tested here
- 3GPP TS 33.536: security of 5G V2X, including PC5. The sidelink
  slides use it as the system under discussion. This module does not
  implement it
- 3GPP TS 33.501: 5G security. SUCI is the ECIES encapsulation a
  post-quantum KEM would have to replace. 5G-AKA itself is symmetric

PQClean commit `0586a824fc0d49df0b6b6e9179d8d15d06d0974f`.
Scheme sources unmodified. The Keccak context in this tree does not
allocate.

---

## Backup: if asked for the quantum cost

Not a measurement. Model: one trial costs 1 ns.

| Search | Steps | Years at 1 ns |
| --- | --- | --- |
| Classical AES-128 | 2^128 | 1.08×10^22 |
| Grover on AES-128 | 2^64 | 5.85×10^2 |
| Classical AES-192 (category 3 reference) | 2^192 | 1.99×10^41 |
| Grover on AES-192 | 2^96 | 2.51×10^12 |
| Classical AES-256 | 2^256 | 3.67×10^60 |
| Grover on AES-256 | 2^128 | 1.08×10^22 |

Grover on AES-256 lands on the same year-count as a classical search
of AES-128, under that 1 ns assumption. A real quantum computer spends
far longer than 1 ns on one step. The honest open of a 64-byte record
on this host, measured earlier with OpenSSL, was 0.63 µs. That point
sits on the floor of a plot whose top is 10^60 years.
