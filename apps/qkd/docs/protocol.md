# QLS/1

QKD link session, version 1. One session is one SAE pair. Node A is the SAE at station A and talks only to the server on station A. Node B is the SAE at station B and talks only to the server on station B. The two servers are different machines. A station with several links runs one session per SAE pair; the station key table and the relay across stations are in [network.md](network.md).

## Parties

| Party | Talks to | Holds after a successful run |
| --- | --- | --- |
| Node A | Server A, and node B for the hint | The 32-byte key, read from server A |
| Node B | Server B, and node A for the hint | The same 32-byte key, read from server B |
| Server A | The QKD module at A, server B, and node A | The key only until node A has read it |
| Server B | The QKD module at B, server A, and node B | The key only until node B has read it |

Server A does not accept Get key or Get key with key IDs from node B. Server B does not accept them from node A. A request from the wrong node is rejected by the certificate check.

Each server sees the key bytes deposited by its own module. Server A does not send those bytes to server B. The servers exchange a 32-byte hash. Each site trusts its own server. Trusting server A does not mean trusting server B with A's key store, and the reverse.

## What the QKD modules hand over

The module at A and the module at B finish prepare-and-measure QKD on the quantum link between them (BB84 or a later profile the two modules agree), then sifting, error estimation, information reconciliation, and privacy amplification. Each module keeps the result locally:

| Field | Length |
| --- | --- |
| `key_id` | 16 bytes, identical on both sides |
| `key` | 32 bytes, one AES-256 key, identical on both sides |

How the photons are sent is outside QLS/1.

## Frames

On the network, CONFIRM is JSON on the HTTPS session between the two KMEs, and HINT is TLS application data on the L2 pipe. Both handshakes follow the PQC rule in [standards.md](standards.md). The TLS certificate authenticates the sender. CONFIRM and HINT do not carry a second ML-DSA signature.

The names below are the contents. They are not a length-prefixed frame on the wire.

| Name | Wire | Direction |
| --- | --- | --- |
| CONFIRM | JSON on the KME HTTPS session | server A ↔ server B |
| CONFIRM-ACK | JSON on that same session | server A ↔ server B |
| HINT | TLS application data. The body is the ETSI GS QKD 014 clause 6.4 Key IDs object | node A → node B |

The SAE registers a block, and later reads a block, over HTTPS to its own KME. That TLS 1.3 handshake must use the PQC profile in [standards.md](standards.md). A handshake that does not negotiate group `X25519MLKEM768` is closed. The deposit POST registers the block. Get key is the call the initiating SAE makes. Get key with key IDs is the call the peer SAE makes.

`key_ID` is the UUID from [standards.md](standards.md). `node_id` and `server_id` are the 16-byte identifiers, written in text form inside JSON.

## Deposit

The SAE at A sends the deposit POST only to server A. The SAE at B sends it only to server B. The URL names the peer SAE. The JSON body is `key_ID` and `key`, with `key` the Base64 of the 32 octets. The TLS client certificate is the caller's identity.

A certificate the server rejects closes the connection. The key bytes are not stored. HTTP 200 stores the block on that server alone. The server then sends CONFIRM to the other server. HTTP 401 means the caller is not a member. HTTP 409 means this `key_ID` is already stored.

## Confirm

CONFIRM is a product message between server A and server B. ETSI GS QKD 014 does not define it, and it is not `POST /kmapi/v1/ext_keys`. The JSON body is `key_ID` and `key_hash`. `key_ID` is the UUID text. `key_hash` is 64 hex digits of the SHA-256 of the 32-byte key. The key itself is not in this body. The TLS client certificate subject is the sending KME id. A certificate the peer rejects closes the handshake, so the JSON is never sent.

```json
{ "key_ID": "<uuid>", "key_hash": "<64 hex digits>" }
```

The receiving server compares `key_hash` with SHA-256 of the key it stored for that `key_ID`.

- Hashes equal: both servers mark the block `ready`. Each answers CONFIRM-ACK with status `0`.
- Hashes differ: both servers delete the block. Each answers CONFIRM-ACK with status `2`.
- The local deposit has not arrived yet: the receiver stores the peer hash and answers CONFIRM-ACK with status `0`. The block becomes `ready` only when the later local deposit hashes to the same value. If it does not, both sides delete it.

CONFIRM-ACK is JSON on the same session:

```json
{ "key_ID": "<uuid>", "status": 0 }
```

Either server may send CONFIRM first. A repeated CONFIRM for a block already `ready` is answered `0` and changes nothing.

| Status | Meaning |
| --- | --- |
| `0` | Accepted |
| `1` | Unknown `key_id` |
| `2` | The two hashes disagree. Both copies are deleted |
| `3` | The block was already read by the local node |
| `4` | Not sent. A rejected certificate closes the TLS handshake before CONFIRM |
| `5` | No ready block for this peer |

## Get key

Node A calls Get key only on server A. The URL names node B as `slave_SAE_ID`. The TLS client certificate names node A.

The request body is the Key request object from ETSI GS QKD 014 clause 6.2. `Content-Type` is `application/json`. The SAE ID in the URL is URL-encoded.

```json
{ "number": 1, "size": 256 }
```

A certificate server A rejects closes the connection and returns no key. On success server A selects the oldest `ready` block it holds for that peer. If none exists the response is HTTP 503 and the body is the clause 6.5 Error object, `{"message":"no key available for this slave SAE"}`. A `size` that is not a multiple of 8 is HTTP 400 with message `size shall be a multiple of 8`. Otherwise server A returns one Key container and deletes its copy. `key_ID` in the JSON is the UUID text.

```json
{
  "keys": [
    { "key_ID": "550e8400-e29b-41d4-a716-446655440000", "key": "<base64>" }
  ]
}
```

Server B is not told the key bytes. It already holds its own copy from the module at B.

## Hint

ETSI GS QKD 014 clause 4 requires the master SAE to notify the slave SAE of the key IDs, and leaves the notification channel out of scope. A does not send `key` to B. A sends HINT as TLS application data on the L2 session. The body is the clause 6.4 Key IDs object and nothing else, so B can post that body to its KME without rebuilding it. The peer certificate on that session is the commissioned SAE. A handshake that fails does not deliver HINT. B does not ask its KME for a key that A did not name.

```json
{
  "key_IDs": [
    { "key_ID": "550e8400-e29b-41d4-a716-446655440000" }
  ]
}
```

## Get key with key IDs

Node B calls Get key with key IDs only on server B. The URL names node A as `master_SAE_ID`, URL-encoded. The JSON body is the HINT object. The TLS client certificate names node B.

Server B accepts the call when the certificate matches node B and the block is `ready` for that pair. Server B returns the same Key container, then deletes its copy. A call for a `key_ID` the KME cannot return is HTTP 400 with message `one or more keys specified are not found on KME`, and the body contains no `key`. HTTP 401 on either Get method has no JSON body.

Server A already deleted its copy when Get key succeeded. If server B never receives Get key with key IDs, server B deletes its copy 30 seconds after the block became `ready`. Node A discards the key if no data record arrives from B within those 30 seconds. The key is not reused under a new `key_ID`.

## Data

Information between the two nodes rides the SAE-to-SAE TLS session in [network.md](network.md). That handshake must use TLS 1.3 and group `X25519MLKEM768`. The TLS records are encrypted by the traffic key of that direction. The L1 ODU payload is AES-256-GCM under the active key from [supply.md](supply.md). That key is 32 octets, a full AES-256 key, loaded in the ODU encryptor. The standby register holds the next full AES-256 key. Key update and key switch are separate. A new block both SAEs have read is written to standby by the key-update process. The ODU encryptor switches on its own timer. The SAE cannot hold that select. Before the tick, the key-update process has written the same standby key on both sides: a new key both have agreed, or a copy of the active key when the KME request has not finished. A key only one SAE has read is not written into the encryptor. The first block both have read is written straight to the active register. Both registers stay while the KME is down. They are wiped on node restart. The active key is wiped when the peer reports an active `key_ID` that is neither the local active key nor the local standby key. A block that only one SAE holds is not stored in either register. A TLS `KeyUpdate` does not select the ODU key.

## Record sequence

Each direction has its own traffic key and its own record sequence. The sequence is an unsigned 64-bit count. It starts at 0 after the handshake and again after a successful key update. The per-record nonce is that sequence combined with the traffic IV, as RFC 8446 section 5.3 specifies.

RFC 8446 section 5.5 limits AES-GCM to 2^24.5 full-size records under one key. NIST SP 800-38D section 8.3 limits invocations of one key to 2^32. This image obeys the tighter TLS limit and stops earlier. `QLN_SEQ_LIMIT` is 2^20 records in one direction. A write that would make the sequence equal that limit is not encrypted with the current active key. If both SAEs already hold a new agreed standby key, the next encryptor tick selects it, as in [supply.md](supply.md), and the write is then sent under that key. That tick is not a TLS `KeyUpdate`. If standby holds only a copy of the active key, the write is not sent.

The sender then sends TLS `KeyUpdate` (RFC 8446 section 4.6.3), handshake type `key_update` (24), with `request_update` set to `update_requested` (1). It derives its new write key and the new write sequence starts at 0. The peer must answer with its own `KeyUpdate`. Its write sequence then starts at 0 as well. Records already in flight under the old key are still accepted. When the peer update has been processed, both old traffic keys are wiped with `pqc_cleanse`. Queued application data is then sent under the new write key.

| Event | What the SAE does |
| --- | --- |
| The next write would reach `QLN_SEQ_LIMIT` | Hold that record. Send `KeyUpdate`. Do not encrypt it with the old key |
| A peer `KeyUpdate` arrives with `update_requested` 1 | Finish reading old-key records, wipe the old read key, and send our own `KeyUpdate` before the next application write |
| Both directions reach the limit together | One exchange rotates both. The second side does not start another update until this exchange finishes |
| The peer does not answer within `QLN_KEY_LIFE` | Close the session. Wipe both traffic keys. The link is down. A hold is wiped and the SAE returns to `armed`. The queued plaintext is not sent. Other SAEs on the node stay |
| A record arrives after its key was wiped | Drop it. Do not try the new key on an old record |
| The same sequence appears again under the current key | Drop it as a replay |
| `KeyUpdate` succeeds | Application data continues. `stored_key_count` does not change. No deposit and no CONFIRM |

A log line may contain the SAE id, the direction, the sequence at rotation, and the result. It must not contain a traffic key or a QKD key.

## Sequence

```mermaid
sequenceDiagram
  participant MA as QKD module A
  participant SA as Server A
  participant SB as Server B
  participant MB as QKD module B
  participant A as Node A
  participant B as Node B

  Note over MA,MB: Photons, sifting, reconciliation, privacy amplification
  MA->>SA: HTTPS POST deposit
  MB->>SB: HTTPS POST deposit
  SA->>SB: CONFIRM key_id, SHA-256 of key
  SB->>SA: CONFIRM key_id, SHA-256 of key
  Note over SA,SB: Hashes match. Each server marks its own copy ready
  A->>SA: HTTPS POST enc_keys
  SA->>A: JSON key container
  A->>B: HINT key_id
  B->>SB: HTTPS POST dec_keys
  SB->>B: JSON key container
  Note over SA,SB: Each server deletes its own copy
  A->>B: TLS application data
```

## Failure rules

- A TLS certificate the KME rejects produces no key bytes in an HTTP response.
- Node A never reads a key from server B. Node B never reads a key from server A.
- CONFIRM carries the hash. It does not carry the key.
- HINT carries the clause 6.4 Key IDs object. It does not carry the key.
- If the two hashes differ, both servers delete that `key_id`. Neither node receives a key.
- Each server returns its key to its own node at most once.
- A node that receives HTTP 503 on Get key, HTTP 400 on Get key with key IDs, or CONFIRM status `2`, starts a new QKD run. It does not retry the same `key_ID`. The state names for that return are in [states.md](states.md).
