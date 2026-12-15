# QKD station network

Open design for a station that has many QKD links. Each link endpoint is one SAE. One station server stores every SAE's keys and confirms each block with the peer station's server. QLS/1 in [protocol.md](protocol.md) is the session on a single SAE pair. This document is the network around those sessions. The photon model for one pair is [sim.md](sim.md).

Names line up with the usual split between a key manager and a secure application. The bytes are this tree's framed protocol. This text is not a conformance claim for ETSI GS QKD 014.

## Stations, SAEs, and links

A station is one machine. It has one server and any number of SAEs up to the fixed cap below. A link is one prepare-and-measure association between two stations. Each end of that link is one SAE.

An SAE has one peer SAE, on one peer station, and one quantum module. Two links from station A to station X are two SAE pairs. They do not share a key pool. A key deposited by SAE A1 is readable only by SAE A1 on station A and by the peer SAE on station X.

```mermaid
flowchart LR
  subgraph A [Station A]
    SA[Server A]
    A1[SAE A1]
    A2[SAE A2]
    A3[SAE A3]
    A1 --> SA
    A2 --> SA
    A3 --> SA
  end
  subgraph X [Station X]
    SX[Server X]
    X1[SAE X1]
    X2[SAE X2]
    X1 --> SX
    X2 --> SX
  end
  subgraph Y [Station Y]
    SY[Server Y]
    Y1[SAE Y1]
    Y1 --> SY
  end
  A1 --- X1
  A2 --- X2
  A3 --- Y1
  SA --- SX
  SA --- SY
```

The solid SAE lines are the quantum links. Every classical exchange on those lines, and every classical exchange between two servers, is TLS 1.3 with the mandatory PQC rule in [standards.md](standards.md). Server A has one session with server X for both A1 and A2, and a second session with server Y for A3. CONFIRM on that session carries `key_id` and SHA-256 of the key.

| Object | Count | Holds the key bytes |
| --- | --- | --- |
| SAE | One per link end | After it reserves or fetches from its own station server |
| Station server | One per station | Until the local SAE has read the block, then it deletes that copy |
| Peer station server | One per remote station that shares a link | Its own copy, from its own SAE's module |

Server A answers Get key and Get key with key IDs only from an SAE that belongs to station A. An SAE at X never opens an HTTPS connection to server A.

## Sessions between any two nodes

Every classical connection uses one TLS 1.3 handshake, and that handshake must include PQC. The rule in [standards.md](standards.md) is the same on each row below: version TLS 1.3, group `X25519MLKEM768`, and an ML-DSA-65 certificate on each side. A handshake that omits group 4588 is closed before any application byte. `liblightpqc.a` supplies the ML-KEM-768 half and the ML-DSA-65 signatures. The quantum photon frame stays on the quantum link. That link is the per-SAE-pair photon pipe in [sim.md](sim.md). It is not the KME-to-KME session, and the frame is not a field of the OTU.

The certificate subject is the text form of the peer the QKMS commissioned for that connection. A subject that names any other id closes the handshake. The TLS record is the only cipher on the pipe.

| Pair | Where the TLS records go | What the application data is |
| --- | --- | --- |
| SAE and its peer SAE | The L2 pipe of that ENC link. One session per link | Quantum-stage bodies, HINT (the ETSI GS QKD 014 Key IDs object), and the application plaintext |
| Two applications on a direct link | The same SAE-to-SAE TLS session | The application plaintext |
| Two applications with no direct use of that link | The TLS records are forwarded hop by hop, still encrypted | The envelope below. An intermediate does not decrypt |
| SAE and the KME on the same station | HTTPS to the KME | ETSI GS QKD 014 Get status, Get key, and Get key with key IDs, plus the deposit POST |
| QKMS and a node that holds SAEs | RESTCONF over HTTPS on the node management IP, TCP port 443 | Commission of each SAE, the KME address those SAEs call, and status back. No key octets. The fields are in [qkms.md](qkms.md) |
| QKMS and a KME | RESTCONF over HTTPS on the KME management IP, TCP port 443 | Members, SAE rows, neighbor KME address and public key, and status back. No key octets |
| Two KMEs | HTTPS between the two KME addresses. One session per KME pair. ETSI GS QKD 020 clause 4.3 requires HTTPS and TLS 1.3 with mutual certificates | `GET /kmapi/versions`, product confirm (`key_ID`, SHA-256 of the key), and `POST /kmapi/v1/ext_keys` when a key must cross. Confirm carries no key octets |

On the L2 pipe the TLS records are the pipe bytes. That pipe does not add a second cipher and does not require an IP header. KME-to-KME, SAE-to-KME, and QKMS connections are HTTPS on an IP address, with the same TLS rule.

A forwarded session uses this product envelope. No ETSI GS QKD specification defines hop forwarding of a TLS record. `tls_record` is one untouched TLS record:

```
type 0x40 || payload_len (2, big endian) || dest_node_id (16) || hop_count (1) || station_id[8] || tls_record
```

An intermediate reads `station_id[]`, finds itself, and sends the same envelope to the next station. It does not decrypt `tls_record`. The path is the same for every record of that session, with at most 8 stations. On the six-node complete graph a pair already has a direct link, so application data uses that link's TLS session.

## Identifiers

| Field | Length | Meaning |
| --- | --- | --- |
| `station_id` | 16 | One node, the machine that runs the server. This is `server_id` in QLS/1 |
| `sae_id` | 16 | One link end on that node. This is `node_id` in QLS/1 |
| `peer_sae_id` | 16 | The other end of the same link. This is `peer_id` in QLS/1 |
| `key_id` | 16 | One finished block on that SAE pair. Random each run, not an SAE ID |
| `app_id` | 16 | A local client that asks the server for a relay key. It is not an SAE |

A node is one station. It has one node ID. Each SAE on that node has its own SAE ID. The two IDs are different values in the same 16-byte layout.

## Identifier bytes

An operator assigns the numbers when the node or the link is commissioned. The 6-byte tag comes from `pqc_random` once, and is stored. Nothing in the ID is an IP address, a MAC address, a TCP port, or a key. A new QKD block does not change the SAE ID. Replacing the module on the same fiber keeps the SAE ID when the commission file is kept.

| Offset | Length | Field |
| --- | --- | --- |
| 0 | 1 | Kind: `0xA0` KME, `0xA1` node, `0xA2` SAE, `0xA3` app, `0xA4` QKMS, `0xA5` device, `0xA6` operator |
| 1 | 1 | Format: `0x01` |
| 2 | 2 | `network`, big-endian. One QKD network, chosen by the operator |
| 4 | 4 | `node_no`, big-endian. Unique inside that network |
| 8 | 2 | `local_no`, big-endian. `0` for a node. For an SAE, the link number on that node, starting at 1. For an app, the app number on that node, starting at 1 |
| 10 | 6 | Commission tag |

Canonical text, the form in the commission file and in logs:

```
q:<network>.<qkms_no>.<tag>              QKMS, local_no 0
k:<network>.<kme_no>.<tag>               KME, local_no 0, kme_no in the node_no field
n:<network>.<node_no>.<tag>              node, local_no 0
d:<network>.<device_no>.<tag>            factory device, local_no 0
o:<network>.<operator_no>.<tag>          operator, local_no 0, operator_no in the node_no field
s:<network>.<node_no>.<local_no>.<tag>   SAE
a:<network>.<node_no>.<local_no>.<tag>   app
```

Numbers are lowercase hex without a `0x` prefix. `network` is 4 hex digits, `node_no` is 8, `local_no` is 4, `tag` is 12. The wire value is those fields packed in the order of the table, not the UTF-8 string.

Station A, network `0001`, node number 1, two links toward station X and one toward station Y:

| Role | Text |
| --- | --- |
| Node A | `n:0001.00000001.a1b2c3d4e5f6` |
| SAE A1, first link to X | `s:0001.00000001.0001.11aa22bb33cc` |
| SAE A2, second link to X | `s:0001.00000001.0002.44dd55ee66ff` |
| SAE A3, link to Y | `s:0001.00000001.0003.778899aabbcc` |
| Node X | `n:0001.00000002.001122334455` |
| SAE X1, peer of A1 | `s:0001.00000002.0001.aabbccddeeff` |

A KME is the key server. In the six-node example each KME manages two nodes. That layout, the simulation, and the tests are in [example.md](example.md).

`local_no` is local to the node that owns the ID. A1's link number 1 and X1's link number 1 are not required to match. The commission file states the peer explicitly: A1's peer is X1's full SAE ID. A receiver does not pair links by equal `local_no`.

The server accepts an SAE only when kind is `0xA2`, format is `0x01`, `network` and `node_no` equal its own node ID, and `local_no` is not 0. A deposit that names some other node's SAE ID is dropped. The same check applies to an app ID with kind `0xA3`.

On each TLS connection the lower 16-byte id is the client and the higher id is the server, compared as unsigned bytes. Code does not pick the role from `node_no`. The tag can put a higher node number first.

`key_id` is a UUID as required for `key_ID` by ETSI GS QKD 014, which points at IETF RFC 4122. It is 16 octets from `pqc_random`, with the high nibble of octet 6 set to `4` and the two high bits of octet 8 set to `10`. The field position distinguishes it from a SAE ID. The other parameter references are in [standards.md](standards.md).

The QKMS writes this table with RESTCONF, as in [qkms.md](qkms.md). Each station then holds:

```
sae_id || station_id || peer_sae_id || peer_station_id || peer_server_pub || sae_pub
```

`peer_server_pub` and `sae_pub` are ML-DSA-65 public keys. The peer row is the mirror: X1 names A1, A1 names X1. A CONFIRM, an HTTPS key call, or a HINT for a pair that is not in this table is dropped. The quantum link does not enroll new SAEs. The node machine and the one machine per SAE are in [states.md](states.md). A fault stays on the SAE that saw it.

## Where the peer SAE ID comes from

The QKMS assigns the node ID, the KME ID, and both SAE IDs of an ENC link, then writes that row to each node with RESTCONF. The node stores `peer_sae_id` from that write. The L2 TLS handshake accepts the peer only when the certificate subject equals that stored SAE ID. Any other subject closes the handshake. The steps are in [qkms.md](qkms.md). The peer name comes from the RESTCONF link resource. It does not come from the TLS ClientHello.

A second ENC link on the same node is a second SAE ID and a second row from the QKMS. The first SAE does not gain a second peer.

## Scale

KME A manages N_A nodes. N_A is chosen per KME. Two KMEs may have different N_A.

The deployed nodes form a complete graph. For every pair of distinct nodes n and m, L_nm = L_mn and L_nm is at least 1. L_nn is 0. Each of the L_nm links is its own SAE pair, its own L2 pipe, and its own photon pipe. The i-th link does not share a key pool with the j-th link of the same pair. The degree of node n is the number of other deployed nodes. P1 allows degree 16, so one fully connected network holds at most 17 nodes. A QKMS assignment that would raise the degree past 16 returns HTTP 409.

The number of SAEs on node n is

```
S_n = sum over m ≠ n of L_nm
```

The QKMS writes one link resource per link, so a pair with L_nm = 3 produces three SAE IDs at n and three at m. Reserve on one of those SAE IDs returns a block of that link only.

When KME(n) and KME(m) are different machines, each of the L_nm links is confirmed on the single HTTPS session between those two KMEs. The TLS handshake is the mandatory PQC rule. CONFIRM still names the SAE pair, so the L_nm pools stay separate. When n and m are both managed by KME A, both deposits arrive at A. A marks the block ready when the two local copies of that `key_id` have the same SHA-256. No CONFIRM leaves A.

The shipping images use product profile P1 in [production.md](production.md). Those maxima are fixed in the image and the tables are static. Adding a node past N_A, or a link past L_nm's maximum, returns HTTP 409 and stores nothing. A larger cap is a new profile and a new image.

## Caps

| Name | P1 | Meaning |
| --- | --- | --- |
| `QLN_MAX_NODE` | 32 | Maximum N_A on one KME |
| `QLN_MAX_DEGREE` | 16 | Maximum number of distinct peer nodes m of one node |
| `QLN_MAX_LINK` | 4 | Maximum L_nm |
| `QLN_MAX_SAE` | 64 | `QLN_MAX_DEGREE * QLN_MAX_LINK`, SAEs on one node |
| `QLN_MAX_BLOCK` | 4 | Stored blocks per SAE |
| `QLN_MAX_HOP` | 8 | Nodes on a relay path, including the ends |
| Hold | 30 seconds | |
| Key | 32 bytes | AES-256, `size` 256 bits in [standards.md](standards.md) |

The key table on KME A holds `N_A` nodes, and for each node at most `QLN_MAX_SAE` SAE rows, and for each SAE at most `QLN_MAX_BLOCK` blocks. That table does not grow past the caps. The TLS stacks that carry deposit, confirm, reserve, fetch, and relay allocate their own buffers.

The six-node conformance network is the complete graph on those nodes: 15 links, degree 5, S_n = 5. The three KMEs also form a complete graph, one CONFIRM session per KME pair. The identifiers are in [example.md](example.md). The records each node, KME, and SAE stores are in [database.md](database.md).

## SAE to its KME

The SAE is the HTTPS client. The KME is the HTTPS server. Mutual authentication follows ETSI GS QKD 014 clause 5. The TLS handshake must combine TLS 1.3 with PQC, as required in [standards.md](standards.md): group `X25519MLKEM768` and ML-DSA-65 certificates on both sides. A handshake that does not negotiate that group is closed before any HTTP body.

The SAE checks that the KME certificate is ML-DSA-65, chains to the QKMS public key stored at enrollment, and that the certificate subject is the commissioned `kme_id`. The KME checks the SAE certificate the same way and accepts the call only when that SAE ID is one of its members. A failed check closes the TLS connection. No key octets are written and none are returned.

After that handshake, the SAE uses three ETSI methods and one product method. `{KME}` is the KME address and port. The SAE ID in a URL is the text form from this document, URL-encoded.

| Call | Method and URL | Body |
| --- | --- | --- |
| Deposit a new block | `POST https://{KME}/api/v1/keys/{peer_SAE_ID}/deposit` | `key_ID` (UUID text), `key` (Base64 of the 32 octets). Product method |
| Get status | `GET https://{KME}/api/v1/keys/{slave_SAE_ID}/status` | none. Response is the Status object in [standards.md](standards.md) |
| Get key | `POST https://{KME}/api/v1/keys/{slave_SAE_ID}/enc_keys` | `{ "number": 1, "size": 256 }` |
| Get key with key IDs | `POST https://{KME}/api/v1/keys/{master_SAE_ID}/dec_keys` | The Key IDs object from HINT: `key_IDs` is an array of one object, and that object has `key_ID` |

The SAE ID in each URL is URL-encoded. `Content-Type` is `application/json`. `key_ID` in JSON is the UUID text. `key` is Base64 (RFC 4648).

Deposit is how the SAE registers a block its module just finished. It is not an ETSI GS QKD 014 method. The calling certificate names the local SAE. HTTP 200 stores the block. HTTP 401 means that SAE is not a member of this KME and has no JSON body. HTTP 409 means that `key_ID` is already stored.

Get key is what the initiating SAE uses. The URL names the peer SAE. The 200 response is the Key container in [standards.md](standards.md). The KME then deletes its copy. No ready block is HTTP 503 with `{"message":"no key available for this slave SAE"}`. Get key with key IDs is what the peer SAE uses after HINT. The URL names the initiating SAE. The KME returns that one key and deletes its copy. A `key_ID` the KME cannot return is HTTP 400 with message `one or more keys specified are not found on KME`. Get status returns the Status object and no key octets.

## One link, one QLS/1 session

Each SAE pair runs the quantum stage of [sim.md](sim.md), or a later real module with the same hand-off: both ends finish with the same `key_id` and the same 32-byte `key`. The module then deposits into the server of its own station.

The SAE registers that block with the deposit POST in the section above. The KME checks the pair is in the local table and stores the block under `(sae_id, peer_sae_id, key_id)`. A second deposit of the same triple is HTTP 409 and is not stored again.

CONFIRM is JSON on the HTTPS session between the two KMEs: `key_ID` and `key_hash`. It is not a concatenation of identifiers, and it is not `POST /kmapi/v1/ext_keys`. `key_hash` is SHA-256 of the 32-byte key. The peer KME was named by its ML-DSA-65 certificate. The receiver looks up the block by `key_ID`. Equal hashes mark the block `ready`. Different hashes delete it on both servers. A CONFIRM that arrives before the local deposit is stored under that `key_ID` and becomes `ready` only when the later deposit hashes to the same value.

The initiating SAE calls Get key for that peer. The KME returns the oldest `ready` block for that exact pair and deletes its copy. SAE A1 cannot receive a block that A2 deposited. HINT is the Key IDs object on the SAE-to-SAE session. The peer SAE posts that object to Get key with key IDs on its own KME.

After both SAEs have read the block, each server deletes its copy. An unread block is still deleted at 30 seconds. The first such block is the active AES-256 key in the L1 ODU encryptor. Each later block is the standby key. The ODU encryptor switches on its own `switch_seconds` tick, as in [supply.md](supply.md). Before that tick the key-update process has loaded the same standby key on both sides. A block only one SAE has read does not enter that register. It is not moved to another SAE and is not reused under a new `key_id`.

Application bytes between the two SAEs are further records on that same SAE session. The TLS traffic key protects the records. The ODU payload is AES-256-GCM under the active key, as in [protocol.md](protocol.md). The TLS session carries the switch request and does not carry the key octets. Each direction counts records and sends `KeyUpdate` before `QLN_SEQ_LIMIT`.

## Server associations

A station keeps one TLS session per peer station, not per SAE. CONFIRM objects for A1/X1 and A2/X2 share the HTTPS session between server A and server X. `key_ID` selects the block. The session does not carry a SAE ID.

The session carries no photon bytes and no raw key. A lost session is handshaken again, then CONFIRM is repeated for blocks that are still `deposited`. A block still unconfirmed at 30 seconds is deleted on the station that holds it.

## Direct key

The caller is the SAE of the link it wants to protect.

1. The two modules of that SAE pair finish a quantum stage and each deposits into its own station server.
2. The two servers confirm the hash.
3. The SAE at the initiating end calls Get key, receives the Key container, and sends HINT as that Key IDs object to the peer SAE.
4. The peer SAE calls Get key with key IDs on its own server.
5. Both servers delete their copies. The two SAEs hold the key.

Parallel links between A and X repeat this independently. Four ready blocks on A1 and one ready block on A2 give A1 four reserves and A2 one reserve.

## Relay across stations that share no link

Station A and station Z share a key when every hop between them already has a direct SAE link. The intermediates are trusted: each KME that forwards the key can read it. A station that must not see that key cannot sit on the path.

The requester is a local `app_id`, provisioned at the origin station and at the destination station. It is not an SAE and it has no quantum module. On this API the origin KME uses that `app_id` as `initiator_sae_id`, and the destination `app_id` is the single entry of `target_sae_ids`. Both strings follow ETSI GS QKD 020 clause 4.6: at most 64 characters, and only characters a URI may contain. The origin server reserves one direct block on the first hop and uses it as `K`. Each later station reserves one direct block on the hop toward the next station and deletes it when the acknowledgement is `relayed`. Those hop keys are not a field in the JSON.

The message is ETSI GS QKD 020, not a private relay object. The first call on a new KME session is `GET /kmapi/versions`. The peer must answer 200 with a `version_container` whose `versions` array contains `v1`. This product uses the required asynchronous mode, so it does not require the `synchronous_mode` capability.

`POST /kmapi/v1/ext_keys` then carries one key. `Content-Type` is `application/json; charset=UTF-8`. `key_id` is the UUID text of `K`. `value` is Base64 of those 32 octets, the same octets ETSI GS QKD 014 would return in `key`.

```json
{
  "keys": [
    { "key_id": "550e8400-e29b-41d4-a716-446655440000", "value": "<base64>" }
  ],
  "initiator_sae_id": "<origin app_id>",
  "target_sae_ids": [ "<destination app_id>" ],
  "ack_callback_url": "https://{this_KME}/kmapi/v1/ext_keys/ack"
}
```

The next KME answers HTTP 202. When it has finished, it POSTs an array of one `ack_container` to `ack_callback_url`. `ack_status` is `relayed` only when the target KME holds `K`. The other allowed values are `voided`, `failed`, `failed to void`, and `key not present`. An intermediate that is not the target's KME repeats `POST /kmapi/v1/ext_keys` to the following KME with the same `key_id` and the same `value`, and it sends `relayed` backward only after the next acknowledgement is `relayed`. The path length stays within `QLN_MAX_HOP`.

Any other `ack_status` is followed by `POST /kmapi/v1/ext_keys/void` with that `key_id` in `key_ids` (an array of UUID strings), the same initiator and target, and an `ack_callback_url`. Every KME on the path deletes the hop block it reserved. The origin does not deliver `K`.

The origin delivers `K` to the local `app_id` only after `ack_status` `relayed`. The destination delivers the same `key_id` to its local `app_id`. Delivery is one time. Information between those two apps then uses their end-to-end TLS session. On a direct link that session is the SAE pipe. Otherwise the TLS records are forwarded in the product envelope above. The KMEs that held `value` are not the endpoints of that session and do not hold its TLS keys.

A direct SAE pair does not call `ext_keys`. Its two KMEs already hold the block from deposit and compare hashes with CONFIRM. HTTP errors on `ext_keys` use `problem_details`. HTTP 401 on the ETSI GS QKD 014 methods still has no JSON body.

## Key table

One static row per block:

| Column | Use |
| --- | --- |
| `sae_id`, `peer_sae_id`, `key_id` | Lookup. Unique together |
| `key` | 32 bytes. Wiped on delete |
| `state` | `empty`, `deposited`, `ready`, `reserved`, `relay` |
| `deadline` | Ready time plus 30 seconds |

Reserve for an SAE searches rows of that pair in `ready`, oldest deadline first. Relay reserve searches rows whose `peer_sae_id` belongs to a link to the next station. A row in `relay` is not returned to the SAE data plane.

Wipe uses `pqc_cleanse` on the 32 key bytes before the row returns to `empty`.

## Programs

The images, the languages, and the source paths are in [program.md](program.md). Deposit, Get key, and Get key with key IDs are the HTTPS methods in this file, with the clause 6 JSON in [standards.md](standards.md). CONFIRM is the product hash object on the KME HTTPS session. A key that must cross KMEs uses `POST /kmapi/v1/ext_keys`. HINT is the Key IDs object, and the quantum-stage bodies are TLS application data, both on the L2 pipe. SHA-256 and HKDF come from `liblightpqc.a` once `pqc_sha256` and `pqc_hkdf_sha256` are exported. The photon model is [sim.md](sim.md).

## Worked case

Station A has SAE A1 and SAE A2 toward station X, and SAE A3 toward station Y. No SAE faces station Z. Station X has a link to Z.

| Request | Result |
| --- | --- |
| A1 reserves | Oldest ready block of pair A1/X1. A2's blocks stay put |
| A2 reserves | A block of pair A2/X2 |
| A1 calls Get key again and A2's pool is the only one with keys | HTTP 503, message `no key available for this slave SAE`. No key for A1 |
| App at A asks for a key with Z via path A, X, Z | A reserves one A–X block as `K` and POSTs `ext_keys` with that `value`. X repeats `ext_keys` to Z. Z holds `K` and answers `ack_status` `relayed` |
| CONFIRM for pair A3/Y1 arrives on the association with X | Dropped. A3's peer station is Y |

## Limits

The quantum stage still ends at a 32-byte block per SAE pair. This network design starts at deposit. The photons are the classical model in [sim.md](sim.md).

A peer station server holds the same hop key as the local server, because both modules deposited it. Relay adds every intermediate station to the set of machines that can compute the end-to-end key.

The caps are the embedded profile. A larger table is a different build, still static. SAE enrollment over the network, a key shared across two SAEs of the same pair of stations, and a relay path chosen by a routing protocol are outside this version. The origin KME chooses the next KME for each `ext_keys` call. The path has at most `QLN_MAX_HOP` KMEs.
