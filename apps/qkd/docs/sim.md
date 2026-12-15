# QLS/1 quantum-stage simulation

Classical model of the prepare-and-measure run that leaves module A and module B holding the same `key_id` and the same 32-byte `key`. Each module then deposits that block into the server on its own machine. Server A and server B still follow [protocol.md](protocol.md): they exchange SHA-256 of the key, and they never exchange the key.

The model stores every photon as a classical byte. A reader of the quantum-link socket can see the bits. The run demonstrates sifting, the error-rate abort, reconciliation, privacy amplification, and QLS/1 delivery. It is not a quantum channel and it is not a security proof.

## This model and a real optical plant

On this tree the photon pipe is a TCP connection between the two node processes that hold one SAE pair. The lower SAE id connects to the peer photon port, writes one frame, and closes. The frame is type `0x11`, a 2-byte length, a 2-byte count, and 2048 photon bytes. The L2 pipe is a second connection. It carries BASES, SAMPLE, PARITY, FINISH, and HINT. It does not carry the photon frame.

Each `L_nm` link has its own photon pipe and its own key pool. The six-node site sets every `L_nm` to 1, so one pair of nodes has one photon pipe. A second link between the same nodes is a second SAE pair and a second pipe. The KME-to-KME session does not carry the frame. That session carries CONFIRM after both SAEs have deposited.

A real plant replaces the TCP frame with an optical quantum channel between two QKD modules. The photons travel on a separate dark fiber, or on the same fiber as the OTU traffic at a different wavelength. They are not a field of the OTU frame and they are not the ODU payload. The modules sift, reconcile, and distill the 32-octet block, then each delivers that block to the KME at its own station. From that delivery onward the product is unchanged: the master SAE calls Get key on its KME, sends HINT, and the peer SAE calls Get key with key IDs on its own KME. The encryptor applies the active key to the ODU payload with AES-256-GCM. The OTU wraps that payload for transport.

ETSI GS QKD 014 does not define the `0x11` frame. RFC 9340 does not set the photon count, the sample size, or the error threshold. Those limits are in [standards.md](standards.md).

## Processes

Three processes. Site A and site B are the two machines. The quantum link is a separate forwarder so an eavesdropper model can sit on the photon path without living inside either server.

| Process | Roles on that machine | Talks to |
| --- | --- | --- |
| `qkd_site a` | module A, server A, node A | quantum link, site B classical, site B server, site B node |
| `qkd_site b` | module B, server B, node B | quantum link, site A |
| `qkd_qlink` | photon forwarder | both modules |

Inside one site the module deposits to its server with the HTTPS POST, including when the harness uses loopback. Server A never accepts a deposit from module B.

```mermaid
sequenceDiagram
  participant MA as Module A
  participant Q as qkd_qlink
  participant MB as Module B
  participant SA as Server A
  participant SB as Server B

  MA->>Q: PHOTONS bit and basis
  Q->>MB: PHOTONS after the channel model
  MA->>MB: BASES
  MB->>MA: BASES
  Note over MA,MB: Keep indices where the bases match
  MA->>MB: SAMPLE bits
  MB->>MA: SAMPLE bits
  Note over MA,MB: Abort when the sample error rate is above 11 percent
  MA->>MB: PARITY blocks, then bisection
  MA->>MB: FINISH pa_seed, key_id, checksum
  Note over MA,MB: Both compute the same 32-byte key
  MA->>SA: DEPOSIT
  MB->>SB: DEPOSIT
  SA->>SB: CONFIRM key_id, SHA-256 of key
```

Node A then calls Get key, sends the Key IDs object as HINT, and node B posts that object to Get key with key IDs, as in the QLS/1 sequence. Application data then rides the SAE-to-SAE TLS session. The 32-byte block is the delivered secret. It is not the TLS record key. The payload cipher is the installed key in [supply.md](supply.md).

## Fixed sizes

The photon model uses static buffers and does not call `malloc`. Random bytes come from `pqc_random`. Identities are ML-DSA-65 from `liblightpqc.a`. The TLS stacks that carry the classical messages allocate their own buffers.

| Name | Value | Rule |
| --- | --- | --- |
| Raw photons | 2048 | One byte each on the quantum link: bit in bit 1, basis in bit 0 |
| Basis byte | 0 rectilinear, 1 diagonal | Announced on the classical link, packed 8 per byte, 256 bytes |
| Sample | first 128 sifted positions | Public rule. Both sides select the same positions with no extra message |
| Abort test | `errors * 100 > 11 * 128` | Fifteen or more sample errors abort. Integer arithmetic, no floating point |
| Cascade | 4 passes, first block 16 bits, block doubles each pass | Parity bits announced by either side count as leaked |
| Margin | 64 bits | Subtracted before the length check. A simulation pad, not a finite-key proof |
| `key` | 32 bytes | HKDF-SHA-256 output |
| `key_id` | 16 bytes | Drawn by module A and carried in FINISH |
| Classical messages | TLS application data | The first byte names BASES, SAMPLE, PARITY, FINISH, or ABORT. There is no separate session frame |

The length check, in bits:

```
sifted - 128 - parity_bits - 16 - 64 >= 256
```

The `16` is the confirmation checksum in FINISH. A run that fails this check sends ABORT and does not deposit. With 2048 raw photons and a 2 percent flip rate the sifted string is about 1000 bits, which clears the check. A noiseless run clears it as well.

Default channel noise is 200 in 10000 (2 percent), applied by the forwarder only when module B's basis equals the basis of the state it receives. The draw is one `pqc_random` value modulo 10000. No timer seed.

## Quantum link

`qkd_qlink` accepts one connection from each module. Module A sends one PHOTONS frame. The forwarder applies one mode and writes one PHOTONS frame to module B. The classical link never carries this frame.

The photon forwarder uses this header. CONFIRM, HINT, and the ETSI methods do not. Those are the JSON objects in [protocol.md](protocol.md).

```
type (1) || payload_len (2, big endian) || payload
```

| Type | Name | Payload |
| --- | --- | --- |
| `0x11` | PHOTONS | `count` (2) \|\| `count` bytes |

Two modes, selected when the forwarder starts:

| Mode | What module B receives |
| --- | --- |
| `noise` | A's byte, with the bit flipped when the bases will match and the noise draw hits |
| `intercept-resend` | Eve draws a basis. On a basis match she resends A's byte. On a mismatch she resends a fresh random bit in her basis. The noise flip is applied after that |

Intercept-resend on every photon produces about 25 percent errors on the sifted sample, so the abort test fires and neither server stores a key. That is the modelled attack. It is not a general argument about an unbounded eavesdropper.

## Classical link between the modules

Module B listens. Module A connects. These payloads are TLS application data on the SAE-to-SAE session in [network.md](network.md). The handshake is TLS 1.3 with group `X25519MLKEM768` and ML-DSA-65 certificates. The type byte below is the first byte of that application data. The certificate subject names the peer. Public keys come from the provisioning files.

| Type | Name | Direction | Payload |
| --- | --- | --- | --- |
| `0x01` | BASES | both ways | 256 bytes, raw bases in photon order |
| `0x02` | SAMPLE | both ways | 16 bytes, the 128 sample bits, MSB first |
| `0x03` | PARITY | both ways | `pass` (1) \|\| `block` (2) \|\| `from` (2) \|\| `to` (2) \|\| `parity` (1) |
| `0x04` | FINISH | A to B | `pa_seed` (32) \|\| `key_id` (16) \|\| `checksum` (2) |
| `0x05` | ABORT | either way | `reason` (1) |

ABORT reasons: `1` sample error rate, `2` leftover length, `3` checksum mismatch, `4` reconciliation did not finish.

### Sifting

Both modules keep photon index `i` when `basis_a[i] == basis_b[i]`. The kept list is in increasing index order. The first 128 entries are the sample. The rest are the data string. Module A is the reference copy of the data string. Module B corrects its copy toward A.

Sample bits are published and then discarded. They never enter privacy amplification.

### Reconciliation

A sends a 16-byte shuffle seed inside the first PARITY of pass 0 (`from == 0 && to == 0 && parity == 0` marks that seed message; the seed replaces the five numeric fields and occupies 16 bytes, `pass == 0`). Both sides apply the same Fisher-Yates permutation of the data positions, seeded by those 16 bytes for pass 0 and by SHA-256(`seed` \|\| `pass`) for later passes.

Each pass walks the permuted data in blocks. Both sides send PARITY for the block. On a mismatch they bisect `[from, to)` until one bit remains, and B flips that bit. Every PARITY except the seed message increments `parity_bits`.

After pass 4, A computes SHA-256 of the reconciled data bytes and places the first two bytes in FINISH as `checksum`. B checks its own checksum. A mismatch sends ABORT reason `3`.

### Privacy amplification and key_id

Both sides build `ikm` as the reconciled data bits packed MSB first, sample bits excluded. Salt is `pa_seed`. Info is the 11-byte string `QLS1-PA-v1`. Output length is 32. The construction is HKDF-SHA-256, the same one already implemented in `src/sym.c`.

`pqc_sha256` and `pqc_hkdf_sha256` are file-local today. The simulator needs them as exported functions on `liblightpqc.a` so this tree does not grow a second hash. CONFIRM in QLS/1 uses the same SHA-256 export.

`key_id` is 16 bytes from `pqc_random` on module A, inside FINISH. Module B keeps that value. Both deposits then carry the same identifier and the same key.

## What each server sees

After FINISH, the module sends QLS/1 DEPOSIT to the server in its own process:

```
node_id || peer_id || key_id || key
```

Server A stores the block from module A. Server B stores the block from module B. CONFIRM carries `key_id` and SHA-256(`key`) across the server link. Equal hashes mark both copies ready. The rest of the run is the Reserve, Hint, and Fetch section of [protocol.md](protocol.md).

The final check is a test oracle in the harness, not a protocol message. The harness reads the key each node printed locally and compares the two buffers. The servers do not send the key to each other for that comparison.

## Runs the harness must show

| Command shape | Expected end |
| --- | --- |
| `qkd_qlink noise` and both sites | Sample passes, one `key_id`, harness reports equal keys, then TLS application data on the SAE session |
| `qkd_qlink intercept-resend` | ABORT reason `1`, no DEPOSIT, no KEY |
| noise set to 2000 in 10000 | ABORT reason `1` |
| module B flips one key bit after HKDF and before DEPOSIT | CONFIRM-ACK status `2`, both servers delete the block, no KEY |

Peer public keys and certificates come from the QKMS steps in [qkms.md](qkms.md). The simulator does not ship a long-term secret in the source tree.

Host addresses for the first cut are loopback ports chosen at startup and printed by each process. Replacing a socket with a UART later keeps the same frames. The quantum-link encoding stays a property of `qkd_qlink` and is not reused on a real fiber.
