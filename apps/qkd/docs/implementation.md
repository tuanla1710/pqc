# Implementation design

Build order for the three images and the harness. This file adds no source. The bytes, the state machines, and the tests stay in the documents it names. A phase starts only after the previous phase's exit checks pass.

The node and its SAEs are C and link `liblightpqc.a`. The KME backend and the QKMS backend are C++ and link the same library. The operator console is TypeScript with React, built to static files that the QKMS process serves. The source list is in [program.md](program.md).

`liblightpqc.a` supplies ML-KEM-768 and ML-DSA-65. It does not supply X25519 or a TLS record layer. The QKD TLS stack, written in this tree, combines X25519 with ML-KEM-768 for group `X25519MLKEM768` (4588) and verifies CertificateVerify scheme `mldsa65` (0x0905). That scheme value is draft-ietf-tls-mldsa-06. It is not recorded here as a finished RFC. This tree does not add a second lattice. The photon path uses caller-owned buffers and does not call `malloc`. The TLS stacks may allocate. Key octets are wiped with `pqc_cleanse`. A log line may contain a key id UUID and must not contain the 32 key octets.

The factory gate the images must pass is T1 through T42 in [example.md](example.md). The laboratory catalog is TC-0001 through TC-1000 in [tests.md](tests.md). A passing row prints `PASS` and the id. A failing row prints `FAIL`, the id, and the status. Keys are compared inside the process and are not printed. The harness clock is an integer the test sets. Bringup uses the host clock.

| Phase | Result | Exit |
| --- | --- | --- |
| 0 | SHA-256 and HKDF exported from the existing hash | CONFIRM and privacy amplification call one implementation |
| 1 | Identifiers and key ids | TC-0001, TC-0032 through TC-0054 |
| 2 | TLS profile on every classical session | TC-0068 through TC-0145 |
| 3 | Photon model | TC-0297 through TC-0308 |
| 4 | Node and SAE, including the five-step key update | T27 through T29 and T32 through T42 on one link |
| 5 | KME: ETSI 014, deposit, CONFIRM | TC-0146 through TC-0185, TC-0224 through TC-0233 |
| 6 | Relay | TC-0234 through TC-0246, T12 through T14 |
| 7 | QKMS RESTCONF and inventory | TC-0249 through TC-0276, T17 through T20, T30, T31 |
| 8 | Command line | TC-0402 through TC-0414 |
| 9 | Operator console | The guide pages read the same JSON the CLI prints |
| 10 | Factory harness | T1 through T42, each from a fresh commission |
| 11 | Docker bringup | Ten containers, one process each |
| 12 | Laboratory catalog | TC-0001 through TC-1000 |

## Phase 0. Hash export

`pqc_sha256` and `pqc_hkdf_sha256` become exports of the functions already in `src/sym.c`. Callers are CONFIRM, the photon privacy amplification in [sim.md](sim.md), and the TLS key schedule. Info string `QLS1-PA-v1` stays in the photon caller, not inside the hash function.

Exit: TC-0066 and TC-0067. A second SHA-256 implementation is not added.

## Phase 1. Identifiers

`qln_id.c` packs and parses the 16-octet id in [network.md](network.md). Kinds are KME `0xA0`, node `0xA1`, SAE `0xA2`, app `0xA3`, QKMS `0xA4`, device `0xA5`, operator `0xA6`. Text forms are `k:`, `n:`, `s:`, `a:`, `q:`, `d:`, `o:`. A kind of `0x00` or `0xFF`, or a length other than 16, is rejected before any row is stored. Nothing in the id is an IP, a MAC, a port, or a key.

`key_ID` is a UUID per RFC 4122: 16 octets from `pqc_random`, high nibble of octet 6 equal to 4, two high bits of octet 8 equal to 10. On the ETSI 014 wire it is the `8-4-4-4-12` text. Uppercase hex is accepted. A nil UUID, a bad version nibble, a bad variant, or a hyphen in the wrong place is rejected. The KME API spells `key_ID`. The ETSI 020 API spells `key_id`.

The six-node ids are the fixed values in [example.md](example.md). For L_nm = 1, `local_no` of a conformance SAE is the peer node number. S(1,3) is `s:0001.00000001.0003.b101030000`. S(3,1) is `s:0001.00000003.0001.b103010000`.

Exit: TC-0001 and TC-0032 through TC-0054.

## Phase 2. TLS profile

`qln_session.c` is the TLS 1.3 stack used by SAE-to-KME, SAE-to-SAE, KME-to-KME, QKMS-to-node, QKMS-to-KME, and the operator client. A handshake completes only when all of these are present:

- TLS 1.3
- group `X25519MLKEM768`, value 4588
- an ML-DSA-65 certificate on each side, subject equal to the commissioned peer
- CertificateVerify scheme `0x0905`
- AES-256-GCM

A handshake that offers only TLS 1.2, omits group 4588, offers only X25519, presents Ed25519, RSA-2048, ML-DSA-44, or ML-DSA-87, uses another CertificateVerify scheme, omits the client certificate, or omits AES-256-GCM closes before any HTTP body or application byte. A wrong subject closes the handshake and does not replace the stored peer.

The shared secret for group 4588 is the X25519 shared secret combined with the ML-KEM-768 shared secret from `liblightpqc.a`. The signature is ML-DSA-65 from the same library. The record nonce is the per-direction sequence combined with the traffic IV. The sequence starts at 0 after the handshake and after a successful KeyUpdate. KeyUpdate is handshake type 24 with `request_update` equal to `update_requested` (1). `QLN_SEQ_LIMIT` is 2^20 records in one direction. A write that would reach that count is not sent on the current traffic key. A repeated sequence is dropped. Payload sequence under the active QKD key is a separate counter. A TLS KeyUpdate does not reset it and does not select the ODU key.

Exit: TC-0055 through TC-0065 for the primitive sizes and the rejection cases, then TC-0068 through TC-0145. TC-0287 through TC-0296 and TC-0379 through TC-0383 run again at the end of phase 4, once a session is tied to a link.

## Phase 3. Photon model

`qln_photon.c` follows [sim.md](sim.md). 2048 photon bytes. Sample is the first 128 sifted positions. Abort when `errors * 100 > 11 * 128`. Cascade is 4 passes, first block 16. Leftover check is `sifted - 128 - parity_bits - 16 - 64 >= 256`. Privacy amplification is HKDF-SHA-256 with info `QLS1-PA-v1` and a 32-octet output. Module A draws `key_id` and carries it in FINISH. Default noise is 200 in 10000. `intercept-resend` aborts. Buffers are caller-owned.

Classical bodies BASES, SAMPLE, PARITY, FINISH, and ABORT are TLS application data. The first byte names the type. The photon forwarder header (`0x11`, length, payload) is used only on the photon pipe.

Exit: TC-0297 through TC-0308. A noiseless run and a 2 percent run both finish with equal 32-octet keys. Intercept-resend stores nothing.

## Phase 4. Node and SAE

`qln_commission.c`, `qln_pipe.c`, `qln_sae.c`, and `node.c`. One `node` process holds every SAE of that node. In the six-node profile each node has degree 5, so the process holds five SAEs. Each SAE is one end of one link. S(1,3) lives only in N1. S(3,1) lives only in N3. They share `pipe:L13`. The photon pipe is `photon:L13`.

The durable SAE file keeps the link row. It does not keep `key_id` or the 32-octet key. Hold, active, and standby are RAM of that node process: `key_id` (16) and `key` (32) together. A node restart finds all three empty. Pages that hold those octets are locked out of swap, the process is non-dumpable, and the process user is dedicated to the node. An account that can already read that process memory can still read the key.

The key-update order in [supply.md](supply.md) is the only update while active is set:

1. After every encryptor tick, and whenever active is present and standby is empty, the SAE copies active into standby from its own RAM. The copy does not wait for the peer and does not call the KME.
2. If the link or the peer is down, stop. No Get key and no photon run.
3. The master calls Get status on its own KME. If `stored_key_count` is at least 1, it calls Get key. If the count is 0, one photon run, then deposit, then Get key when the block is ready. A second Get key is not sent while this request or a hold is outstanding.
4. The master sends HINT, the ETSI 014 clause 6.4 Key IDs object. The slave calls `dec_keys` on its own KME.
5. Both send `{ "standby": "<uuid>" }` with no key octets. Each writes the new 32 octets over the standby copy only after the peer has named that same uuid.

The last key is the active register already in RAM. The master also sends `{ "active": "<uuid>" }` with no key octets. If the peer's active uuid equals the local active uuid, both keep the copy. If it equals the local standby uuid, that standby stays for this SAE's next tick. Both wipe active and standby only when the peer's active uuid equals neither, or when the peer is silent for `QLN_KEY_LIFE` (30 seconds). A lost `{ "active" }` message does not remove the local copy.

`switch_seconds` is the encryptor's own interval, 5 to 7200 inclusive, shipped at 60. The SAE cannot cancel a tick. Before the tick, standby on both sides is either a new key both have agreed or a copy of the active key. A key only one SAE has read stays in the hold. `enc` is `active`, `expired`, or `none`. `standby` on the status line is `ready` or `empty`.

The ODU payload is AES-256-GCM under the active key. The L2 session carries key-id notices and does not carry key octets. A HINT that also contains a key field is discarded, and `dec_keys` is not called. The photon bytes that produced the active key travel on the photon pipe in [sim.md](sim.md). They are not placed in the ODU payload or in the OTU frame. The OTU wraps the protected ODU payload for transport.

Exit on L13, with the KME of phase 5 stubbed only as far as Get status, Get key, and deposit: T27 through T29 and T32 through T42. The same five steps then apply to the other fourteen links in phase 10.

## Phase 5. KME

`kme.cpp`. One process per KME. The block table is RAM. A KME restart keeps member, SAE, and neighbor rows and deletes every block. The SAE is the HTTPS client. The KME is the HTTPS server. The KME accepts a call only when the certificate subject is a member SAE.

Get status returns the full Status object: `source_KME_ID`, `target_KME_ID`, `master_SAE_ID`, `slave_SAE_ID`, `key_size` 256, `stored_key_count` 0 to 4, `max_key_count` 4, `max_key_per_request` 4, `max_key_size` 256, `min_key_size` 256, `max_SAE_ID_count` 0. No key and no `key_ID`. HTTP 401 on the Get methods has no JSON body.

Get key is `POST .../enc_keys` with `{ "number": 1, "size": 256 }`. An empty object defaults to number 1 and size 256. Number 0 or 5 is HTTP 400. Size 128 or 512 is HTTP 400. Size 255 or 257 uses the message `size shall be a multiple of 8`. An unknown `extension_mandatory` uses `not all extension_mandatory parameters are supported`. An empty pool is HTTP 503 with `no key available for this slave SAE`. A second fetch of the same id is HTTP 400 with `one or more keys specified are not found on KME`. `dec_keys` takes the clause 6.4 object. A bare `{ "key_ID": ... }` is HTTP 400. Content-Type other than `application/json` is HTTP 400. The URL form of a SAE id is percent-encoded.

Deposit is the product `POST .../deposit` with `key_ID` and Base64 of 32 octets. 31 or 33 octets is HTTP 400. A duplicate `key_ID` is HTTP 409 and the first copy stays. Deposit from a SAE that is not a member is HTTP 401 and stores nothing.

CONFIRM is JSON `{ "key_ID": "<uuid>", "key_hash": "<64 hex digits>" }` on the KME-to-KME HTTPS session. It is not `POST /kmapi/v1/ext_keys`. Matching hashes mark both copies ready and CONFIRM-ACK status is 0. Differing hashes delete both copies and status is 2. Intra-KME links L12, L34, and L56 compare the hash inside that KME. No CONFIRM leaves the KME. An unread ready block is deleted 30 seconds after it became ready. A block both SAEs have read is already gone from the KME.

Exit: TC-0146 through TC-0185 and TC-0224 through TC-0233. T2, T4, T5, T8, T9, T10, and T11 pass.

## Phase 6. Relay

`relay.cpp`. `GET /kmapi/versions` is the first call on a neighbor session and the body must contain `v1`. `POST /kmapi/v1/ext_keys` carries `keys[].key_id` as UUID text and `keys[].value` as Base64 of the 32 key octets. `initiator_sae_id` is at most 64 characters. `target_sae_ids` holds one id. Two ids is HTTP 503. The next KME answers HTTP 202 and then posts `ack_container`. `ack_status` is one of `relayed`, `voided`, `failed`, `failed to void`, `key not present`. Any other string is HTTP 400 `problem_details`. `relayed` is the only success. Otherwise the origin posts `POST /kmapi/v1/ext_keys/void` with `key_ids` as an array of UUID strings. An array of objects is HTTP 400. A path longer than `QLN_MAX_HOP` (8) is refused. A direct SAE pair does not call `ext_keys`. The spelling `key_ID` or the field name `key` inside `ext_keys` is HTTP 400.

T12 relays N1 to N5 on L13 and L35 while L15 stays ready. T13 relays N2 to N6 on L24 and L46 while L26 stays ready. T14 reserves direct S(1,6) and sends no `ext_keys`.

Exit: TC-0234 through TC-0248 and T12 through T14.

## Phase 7. QKMS

`qkms.cpp`. One process listens on TCP 443. It is the RESTCONF client toward each node and each KME. Media type `application/yang-data+json`. Carrying this product's JSON is not a claim that the tree is the etsi-qkd YANG module. The operator client certificate subject must be an enrolled operator id. There is no password. The first operator public key is entered on the local console before the listener accepts the network.

Order for one link: PUT `qln:node`, PUT `qln:member`, PUT neighbor both ways when the KMEs differ, PUT `qln:sae` on each SAE's own KME, PUT `qln:link` on each node, GET public-key, PUT peer-public-key of 1952 octets, PUT the SAE certificate to the node and the KME, and PUT the KME certificate to the node. L2 TLS starts only after those certificates are stored. `peer_pub_set` stays 0 until peer-public-key arrives. A public key whose length is not 1952 is HTTP 400.

A RESTCONF body that contains a 32-octet key, a `key_ID`, or a key hash is HTTP 400 and the store is unchanged. A client that is not the QKMS is HTTP 401 and previous rows stay. A console write that needs a down peer is HTTP 503 and does not change the inventory. DELETE of a link, a SAE row, a neighbor, or a certificate is HTTP 204.

Caps, compiled into the three images: `QLN_MAX_NODE` 32, `QLN_MAX_DEGREE` 16, `QLN_MAX_LINK` 4, `QLN_MAX_SAE` 64, `QLN_MAX_BLOCK` 4, `QLN_MAX_HOP` 8, `QLN_MAX_KME` 32, `QLN_MAX_OPERATOR` 16. Exceeding a cap is HTTP 409 and nothing new is stored. `switch_seconds` outside 5 to 7200 is HTTP 400 and the previous value stays. The QKMS inventory stores public keys, certificates it signed, and `switch_seconds`. It does not store a 32-octet QKD key. A QKMS restart reloads inventory and restores no QKD key.

Exit: TC-0249 through TC-0276, TC-0355 through TC-0373, TC-0394 through TC-0401, T17 through T20, T30, and T31.

## Phase 8. Command line

The Cisco-style modes in [cli.md](cli.md) run on the same listener as the console. `show` reads the inventory the RESTCONF store already holds. `key-switch <seconds>` is the global command that writes `switch_seconds`. Output contains no key octets, no SAE secret, and no operator secret. `show status` columns are Enc and Standby.

Exit: TC-0402 through TC-0414.

## Phase 9. Operator console

`apps/qkd/web` is TypeScript and React. The built files are served by the QKMS process. The browser talks only to the QKMS. Pages are Devices, Nodes, KMEs, Links, SAEs, Topology, States, Status, Server, and Factory. Status shows Enc and Standby and `stored_key_count`. It does not show a key id or key octets. Server accepts `switch_seconds` from 5 to 7200. The static guide under `apps/qkd/web/guide` stays the operator reading copy. It is not the production console.

Exit: each console page shows the same facts as the matching `show` command for the K6 inventory. A value of 4 or 7201 on the key-switch form is HTTP 400 and 60 stays.

## Phase 10. Factory harness

`qkd_example` links the C node objects, the C++ KME and QKMS objects, and `liblightpqc.a`. With no arguments it runs T1 through T42, each from a fresh commission and a clock at 0. The fifteen pipes are memory inside this one process. Each unit still has its own RAM: a SAE does not read another container's key by pointer. The virtual clock does not sleep.

Build flags for this tree are `-Wall -Wextra -Werror`. The phase is done only after the same binary passes under AddressSanitizer. The photon objects are also built once with `malloc` wrapped so a call from the photon path fails the build.

Exit: T1 through T42 print `PASS`. TC-0415 through TC-0424 each rerun T1 through T31 from a fresh commission, which is what those catalog rows say. The harness gate itself remains T1 through T42.

## Phase 11. Bringup

The same three images start as ten containers on one bridge, as in [program.md](program.md): `qkms` at `10.0.0.1`, `kme1` `kme2` `kme3`, and `n1` through `n6`. Each node container holds the five SAEs of that node and one link to every other node container. L2 and photon bytes cross the bridge. No volume is mounted into two containers. The QKMS listener on the host is `127.0.0.1:443`. Node and KME addresses are not published on `0.0.0.0`.

Exit: the operator completes the K6 commission from the console, one link finishes deposit, CONFIRM, HINT, and Get key, and both SAEs hold equal 32-octet keys that the harness compares inside the processes. Stopping `kme1` leaves the active key encrypting on a link that already installed it. Stopping `n1` leaves that node's active and standby empty after the process is gone.

## Phase 12. Laboratory catalog

`qkd_example` grows a catalog mode that runs TC-0001 through TC-1000. Per-link rows TC-0425 through TC-0904 apply the same checks to each of the fifteen links. Per-node rows TC-0905 through TC-0964 apply the same checks to N1 through N6. Per-neighbor rows TC-0965 through TC-1000 apply the same checks to K12, K13, and K23. The photon rows exercise the classical model. They do not measure a quantum channel. Passing the catalog is the evidence handed to a laboratory. It is not itself a certificate, and this build is not a certified FIPS module.

Exit: TC-0001 through TC-1000 print `PASS`. A failed row stops the run and returns that status.
