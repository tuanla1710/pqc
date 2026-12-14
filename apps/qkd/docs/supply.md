# Periodic key supply

Each armed SAE keeps a small pool of ready blocks on its own KME and replaces a block when that block is read or when it ages out. The operator does not start the run. This file adds no source.

## What the standards actually set

ETSI GS QKD 014 V1.1.1 is the API this network uses. Get status returns `stored_key_count` and `max_key_count`. Get key and Get key with key IDs deliver a block when the SAE asks. The specification does not define a refresh timer, and it does not define how long an unread block may sit in the KME.

ETSI GS QKD 004 V2.1.1 is a different interface: `OPEN_CONNECT`, `GET_KEY`, and `CLOSE` on a key-stream session. Its QoS field TTL is a time in seconds after which keys reserved for that `Key_stream_ID` are erased. The same document says the lifetime of the QKD bit pool is not specified. This product does not implement `OPEN_CONNECT`. It does not claim QKD 004 conformance. TTL is cited only as the standard that names "erase unused key material after a stated number of seconds."

ITU-T Y.3803 (12/2020) clause 8.2.6 requires the key manager to record the life cycle: reception, storage, supply, and deletion. Clause 8.2.4 leaves the policy after supply as delete or preserve. Clause 8.2.5 says key relay should be reconsidered when the number of stored keys falls below a threshold. The KME deletes its copy when the SAE reads it, which is the ETSI GS QKD 014 delivery. The SAE preserves the last key that both ends have read. The threshold is `stored_key_count` compared with `max_key_count`.

No IETF RFC sets this period. RFC 9340 is informational and sets no timer.

## Product policy

One number, already required by test T10: an unread ready block is deleted 30 seconds after it became ready. The same 30 seconds is the SAE hold after Get key. The name in the image is `QLN_KEY_LIFE`. It is a product cap, not an ETSI field. A different life is a different image.

| ETSI 014 field | Value on this image |
| --- | --- |
| `key_size`, `min_key_size`, `max_key_size` | 256 bits |
| `number` on each Get key | 1 |
| `max_key_per_request` | 4 |
| `max_key_count` | 4, which is `QLN_MAX_BLOCK` |
| `stored_key_count` | The ready blocks for that SAE pair, from 0 to 4 |

`max_SAE_ID_count` is 0. This image does not multicast a key to extra slave SAEs.

## The cycle

The cycle belongs to one SAE. The other SAEs on the same node keep their own cycles.

The SAE calls Get status on its own KME, the ETSI method, and reads `stored_key_count`. It calls when it enters `armed`, when a local block is deleted, when an encryptor tick leaves `standby` empty, and again every `QLN_KEY_LIFE` while it stays `armed`. Get status does not move a key. While `active` is set, the five steps in [Active key and standby key](#active-key-and-standby-key) are the only update. The photon row below runs when `active` is empty, or when step 3 found `stored_key_count` 0. It does not run while a Get key or a hold is outstanding.

| Condition | Next step |
| --- | --- |
| `node up`, `link up`, `peer up`, and `stored_key_count` is below `max_key_count` | Start at `photons`. One new block. |
| `stored_key_count` is equal to `max_key_count` | Stay `armed`. No photon run. |
| `link down` or `peer down` | Stay `armed`. No photon run. Existing ready blocks still age out at 30 seconds. |
| Photon abort or HTTP 409 on deposit | Return to `armed`. The next attempt waits one `QLN_KEY_LIFE`. |
| An encryptor tick fires, or `active` is set and `standby` is empty | Copy `active` into `standby` from this SAE's RAM before any KME call. Then one key request, if `link` and `peer` are up |
| Get key returns one block | `stored_key_count` drops. The next Get status starts a replacement run. |
| 30 seconds after ready with no Get key | The KME deletes the block. The next Get status starts a replacement run. |

Deposit, CONFIRM, HINT, and the two Get key calls are unchanged. A fifth deposit while four blocks are ready is HTTP 409 and is not stored. The SAE is expected to have seen `stored_key_count` equal to 4 and not started that run.

A KME restart empties the volatile table. The next Get status returns `stored_key_count` 0. Each affected SAE may start a new run when the KME is back. `active` and `standby` in the node process RAM stay, and the encryptor still ticks. SAE ids and certificates stay.

## What is recorded

The KME and the node may log the SAE id, the key id UUID, `stored_key_count`, and the event (`ready`, `supplied`, `expired`). The QKMS status read includes `stored_key_count` and does not include a key id or key octets. ITU-T Y.3803 clause 8.2.6 is met by that log. The key octets are wiped with `pqc_cleanse` on delete.

## Active key and standby key

The KME copy is not required after both SAEs have read the block. Each SAE then keeps two keys in memory. Each key is a full AES-256 key: `key_ID` plus 32 octets. AES-256-GCM uses the active key for the L1 ODU payload. The standby key is the next full AES-256 key, already loaded in that encryptor. The encryptor switches on its own timer. The SAE cannot hold that select. Neither slot is the 30 second hold. The hold still dies at `QLN_KEY_LIFE` if the peer never reads the block. A key that only one SAE holds is wiped with the hold and is not written into the encryptor.

The first block both SAEs have read is written straight into the active register, so encryption can start. Every later block is written into standby only after both SAEs have agreed its `key_ID`. Until that agreement, standby holds a copy of the active key.

`switch_seconds` is the encryptor's own switch interval. The operator sets the same value on the QKMS for both ends. The allowed range is 5 to 7200 seconds. The shipped value is 60. A value outside that range is HTTP 400 and the previous value stays. The QKMS writes the accepted value to each node, and each node programs that interval into its ODU encryptor. The SAE cannot cancel a tick of that interval.

The master SAE is the SAE that calls Get key (`enc_keys`) for this pair.

The encryptor will switch whether or not a new key has arrived. One key update runs per SAE pair. Its order is fixed.

1. After every tick, and whenever `active` is present and `standby` is empty, each SAE copies `active` into `standby` from its own RAM. The copy does not wait for the peer and does not call the KME. The next tick selects this copy unless step 5 replaces it.
2. If `link` or `peer` is down, the update stops. The copy stays. No Get key and no photon run.
3. The master calls Get status on its own KME. If `stored_key_count` is at least 1, it calls Get key. If the count is 0, one photon run starts, then deposit, then Get key when the block is ready. A second Get key is not sent while this request or a hold is outstanding.
4. The master sends HINT, the Key IDs object. The slave calls Get key with key IDs on its own KME. Neither SAE calls the other node's KME.
5. Both send `{ "standby": "<uuid>" }` with no key octets. Each writes the new 32 octets over the standby copy only after the peer has named that same uuid. A tick that arrives before both have written still selects the previous standby.

A new block is written into those registers only after both SAEs have read it. They exchange `{ "standby": "<uuid>" }` on the SAE TLS session, with no key octets. Each side writes its octets only when the peer names the same uuid. The first block both have read is written straight into the active register, so encryption can start. Every later agreed block is written into standby. The encryptor then switches to it on its own tick. Payload sequences under that new active key start at 0. The previous active octets are wiped after ODU frames already on the fiber finish.

If that agreement is not done before the tick, both SAEs load the last key into standby. The last key is the active register each SAE already holds. The KME deleted its copy when the block was read, so the octets are not fetched again and they are not sent to the peer.

The copy in step 1 is taken from the `active` record in the RAM of that node process. It is not read from the SAE file. The RAM rules are in [database.md](database.md). The master also sends `{ "active": "<uuid>" }` with no key octets. When the slave's active `key_ID` is the same, both keep the copy and each sends `{ "standby": "<uuid>" }` for that same uuid. The encryptor still switches, the active `key_ID` does not change, and the payload sequences continue. When the peer's active uuid equals the local active uuid, both keep the copy. When the peer's active uuid equals the local standby uuid, that standby stays for this SAE's next tick. The two encryptors can be one tick apart. That is not a mismatch. Both wipe `active` and `standby` only when the peer's active uuid equals neither, or when the peer is silent for `QLN_KEY_LIFE`. A lost `{ "active" }` message does not remove the local copy. Neither SAE copies a key it does not already hold. A key that only one SAE has read stays in the hold. A node that has restarted has an empty active register, so it cannot reload the last key from the peer's uuid.

The active register and the standby register sit in the L1 ODU encryptor. ITU-T Recommendation G.709 defines the ODU frame. AES-256-GCM over the ODU payload uses the active register. A TLS `KeyUpdate` rotates the TLS traffic keys only. It does not select the ODU key.

A failed step does not write a new key into the encryptor. Standby keeps the copy from step 1, so the next tick stays matched. The failure does not cancel the need for a new key, and it does not start a continuous stream of Get key calls. One request is outstanding at a time. Each retry below is one request. A copy of the active key does not count as a new key. When `link` and `peer` are up again and no new key is agreed, one request is sent. An `expired` enc still retries on this same pace.

| Failure | Next step |
| --- | --- |
| The session to this SAE's own KME is down, the TLS handshake fails, or the response is truncated | Discard any partial body. Standby keeps the active copy. One Get key is sent when that session is up |
| Get key returns HTTP 503, or CONFIRM hashes differ and the pool is empty | One photon run. Standby keeps the active copy until both agree a new uuid |
| Get key or Get key with key IDs returns HTTP 400 or HTTP 401 | Do not write the encryptor. Wipe a one-sided hold at `QLN_KEY_LIFE`. The next try waits one `QLN_KEY_LIFE` |
| HTTP 200 is not one key of 32 octets, or `key_ID` is not a UUID | Discard the body. Standby stays the active copy. The next try waits one `QLN_KEY_LIFE` |
| Only one SAE read the block, HINT is lost, or the slave KME is down | Wipe the hold at 30 seconds. The other SAE does not install it. Standby keeps the active copy. The next request starts after the wipe |
| Both have the octets, and the standby uuid exchange is not finished before the tick | Neither writes the new key. Both wipe those octets with `pqc_cleanse`. Standby stays the active copy. The tick matches |
| Photon abort, deposit HTTP 401, or deposit HTTP 409 | Standby keeps the active copy. The next try waits one `QLN_KEY_LIFE`. HTTP 409 leaves the first KME copy in place |
| `link` down or `peer` down | No Get key and no photon run. Standby keeps the active copy |
| A Get key or a hold is already outstanding | Do not send another request |
| The peer's active uuid equals neither the local active uuid nor the local standby uuid, or the peer is silent for `QLN_KEY_LIFE` | Wipe local `active` and `standby`. `enc` is `none`. No payload. A later block both agree is written to `active`. One tick of skew, where the peer's active uuid is the local standby uuid, does not wipe |
| This node restarts | `active` and `standby` in RAM are empty. The peer wipes its own after `QLN_KEY_LIFE` with no match. `enc` is `none` on both until a new agreed block |
| The tick arrives while the KME is still failing | Standby already holds the active copy. The encryptor switches. The active `key_ID` is unchanged |
| The payload count reaches `QLN_SEQ_LIMIT` and standby is only the active copy | `enc` is `expired`. New ODU frames stop. The tick still selects that same key |
| The payload count reaches `QLN_SEQ_LIMIT` and a new standby uuid is agreed | The next tick selects that key. The waiting payload is sent under it. Sequences start at 0 |

The encryptor tick is not skipped when the KME is down. At the shipped value, 60 seconds of a failed KME still switches the encryptor. The key-update process has already written the current active key into both standby registers, so both sides switch to the same key. `enc` stays `active` until the payload count reaches `QLN_SEQ_LIMIT` and no new key has been agreed.

A new key that only one SAE has read is not written over the standby copy. Both sides would otherwise meet the encryptor tick with different standby keys. The one-sided octets stay in the hold. When the peer's standby `key_ID` differs, each SAE reloads the active key into standby and wipes the unagreed octets with `pqc_cleanse`.

Each SAE sends `{ "active": "<uuid>", "standby": "<uuid>" }` when either slot changes. A field is omitted when that slot is empty. The message carries no key octets. If the peer names a standby `key_ID` this SAE also holds, that key stays in standby for the next tick. If the peer's active `key_ID` equals neither the local active key nor the local standby key, the local active key is wiped and no payload is sent.

If the active payload count would reach `QLN_SEQ_LIMIT` and both SAEs hold a new agreed standby key, the next encryptor tick selects it and the waiting payload is sent under that key. If standby holds only a copy of the active key, new payloads stop, the active octets stay, and `enc` is `expired`. The tick still selects that same key.

| Situation | Application data |
| --- | --- |
| Active keys match, payload count is below the limit | Encrypt with the active key. The KME may be down. A standby key, if present, waits for the switch |
| Standby keys match and `switch_seconds` elapse | The encryptor switches on its own tick. Both sides move that same standby key to active. No Get key is sent by the tick |
| The tick has emptied standby | Each SAE copies `active` into `standby` before any KME call. Then one Get key runs, in the order above |
| That KME request fails, HINT is lost, or the uuid exchange misses the tick | The active copy stays in standby. The new octets are wiped if they were not agreed. One retry follows the failure table. Requests are not continuous |
| `switch_seconds` elapses while that KME failure continues | The encryptor switches. Both standby registers hold the active key, so the active `key_ID` is unchanged |
| The peer is silent for `QLN_KEY_LIFE`, or this node has restarted | `enc` is `none`. No payload until a new block is agreed into `active` |
| A new block is agreed by only one SAE | That block stays in the hold. Standby keeps the active-key copy on both sides |
| KME is down and standby already holds the active key | The tick still runs. No Get key is sent. Both sides stay on that key |
| KME is down, the count would reach `QLN_SEQ_LIMIT`, and no new key is agreed | Do not encrypt another payload. Keep the active octets. Standby still holds a copy of them |
| KME is down and no key was ever stored on both SAEs | Do not encrypt. Wait until the KME is up and a run completes |
| Only one SAE read the block, then the KME goes down | The hold expires at 30 seconds. Active and standby are unchanged |
| This node restarts | Active and standby are gone. They were not on disk |
| The peer's active `key_ID` equals the local standby `key_ID` | Leave that standby key in place for the encryptor's next tick |
| The peer reports an active `key_ID` that is neither the local active key nor the local standby key | Wipe the local active key. Do not send a payload the peer cannot open |
| Another SAE on the same node | Its active key and its standby key are different slots |

The console and `show status` report `enc` as `active`, `expired`, or `none`, and standby as `ready` or `empty`. They also show `switch_seconds`. They do not show the octets or a key id. A log may contain a key id UUID and the event `active`, `standby`, `switched`, or `wiped`.

## Tests

| ID | Setup | Result |
| --- | --- | --- |
| T21 | L13 becomes ready, the clock advances 31 seconds, no Get key | Both KMEs delete the block. The SAE Get status returns `stored_key_count` 0 and starts a new photon run with no operator command |
| T22 | Four ready blocks already stored for S(1,3) | Get status returns `stored_key_count` 4. No fifth photon run. A deposit of a fifth block is HTTP 409 |
| T23 | L25 is peer down. L12 is up | L25 does not start a run. L12 still refills when its count drops |
| T27 | Both ends of L13 have the active key. KME1 and KME2 then stop | S(1,3) and S(3,1) still encrypt with that active key. Standby holds a copy of it. No Get key is sent while the KME session is down |
| T28 | That outage continues, standby holds only the active copy, and the payload sequence is at `QLN_SEQ_LIMIT` | The next payload is not encrypted. The active octets stay. `enc` is `expired`. S(1,2) still encrypts with its own key |
| T29 | Only S(1,3) has read the block when its KME stops. The clock advances 31 seconds | The hold is wiped. Active and standby are unchanged. No payload is sent |
| T32 | Both ends have an active key. A newer block is read by both. `switch_seconds` is 5 | Both SAEs agree the new `key_ID` and write it to standby. At 5 seconds the encryptor switches on its own tick. Both active keys are that new key. The tick sends no Get key |
| T33 | The operator sets `switch_seconds` to 4, then to 7201, then to 60 | 4 and 7201 are HTTP 400 and the stored value does not change. 60 is stored and pushed to the nodes |
| T34 | Both ends hold the same standby key, and one SAE has read a newer block the other has not named | That SAE does not overwrite standby. The tick selects the previous standby key on both sides |
| T35 | Both ends hold the same standby key, and only one SAE has read a newer block before the tick | The newer block stays in the hold. Both standby registers keep the agreed key. The encryptor tick selects that key on both sides |
| T36 | The tick of T32 has finished. The KME still holds a ready block | Each SAE copies the new active key into standby before Get key. Both then read the next block and agree its uuid. That block replaces the copy. The active key stays the key just selected until the next tick |
| T37 | That tick has finished. Get key returns HTTP 503, then the KME session goes down | Standby holds the active copy, not an empty register. ODU frames still use that key. No further Get key is sent until the session is up, and then one request is sent |
| T38 | `switch_seconds` is 60. The KME session stays down, so no new key is agreed | Each SAE has already copied its active register into standby. No key octets are sent. At 60 seconds the encryptor switches. The active `key_ID` is unchanged on both sides |
| T39 | Both SAEs have read a new block. The standby uuid exchange is still open when the tick fires | Neither writes the new key. Both wipe those octets. Standby stays the active copy. The tick matches |
| T40 | N1 restarts. N3 still holds the active key. No active uuid matches for 30 seconds | N1 has empty `active` and `standby`. N3 wipes both. `enc` is `none` on L13. No payload is sent |
| T41 | Get key returns HTTP 200 with 31 key octets | The body is discarded. Standby stays the active copy. The next try waits 30 seconds |
| T42 | A Get key is outstanding and `QLN_KEY_LIFE` elapses | A second Get key is not sent |
