# Six-node example

Three KME servers and six nodes. This page is the conformance profile inside product profile P1 from [production.md](production.md): the nodes are a complete graph, so L_nm = 1 for every n ≠ m. That is 15 ENC links, and each node has degree 5. A pair may still have up to 4 parallel links in P1. A P1 KME may manage up to 32 nodes, while one fully connected network stops at 17 nodes because the degree cap is 16. This file is that profile, the simulation procedure, and the release tests. The programs are specified in [program.md](program.md). Neither file adds source.

A KME is the key server from [network.md](network.md). A node is one machine that KME manages. A node holds its own SAE IDs. The other node on the same KME has a separate pool. SAE IDs are generated when the operator adds the link, then copied into the peer commission file, as in that document.

## Layout

| KME | Nodes it manages |
| --- | --- |
| KME1 | N1, N2 |
| KME2 | N3, N4 |
| KME3 | N5, N6 |

```mermaid
flowchart LR
  subgraph K1 [KME1]
    N1[N1]
    N2[N2]
  end
  subgraph K2 [KME2]
    N3[N3]
    N4[N4]
  end
  subgraph K3 [KME3]
    N5[N5]
    N6[N6]
  end
  N1 --- N2
  N1 --- N3
  N1 --- N4
  N1 --- N5
  N1 --- N6
  N2 --- N3
  N2 --- N4
  N2 --- N5
  N2 --- N6
  N3 --- N4
  N3 --- N5
  N3 --- N6
  N4 --- N5
  N4 --- N6
  N5 --- N6
```

Link Lnm, with n < m, is the one ENC link between those nodes. The SAE on node n facing node m is S(n,m). Its `local_no` is m. The text form is `s:0001.<n as 8 hex digits>.<m as 4 hex digits>.b1<n as 2 hex digits><m as 2 hex digits>0000`.

| Link | SAE pair | Where the hash is compared |
| --- | --- | --- |
| L12, L34, L56 | The two nodes share a KME | Inside that KME, both deposits |
| L13, L14, L23, L24 | KME1 and KME2 | CONFIRM on the KME1–KME2 session |
| L15, L16, L25, L26 | KME1 and KME3 | CONFIRM on the KME1–KME3 session |
| L35, L36, L45, L46 | KME2 and KME3 | CONFIRM on the KME2–KME3 session |

S(1,3) is `s:0001.00000001.0003.b101030000`. S(3,1) is `s:0001.00000003.0001.b103010000`. A reserve on S(3,1) returns a block of L13 only. A reserve on S(3,5) returns a block of L35 only.

Each KME keeps one HTTPS session with each other KME. TLS on that session must use group `X25519MLKEM768`. A CONFIRM for L13 that arrives on the KME2–KME3 session is dropped.

Every pair already has a direct link, so application data uses that link. Relay remains available on a chosen hop path and consumes the hop SAEs only. The direct SAE of the same end nodes is a different pool. N1 reaches N6 on L16 with no relay.

## Identifiers

Network `0001`. Tags are fixed here so a later test log can match this page. A real commission draws the tag from `pqc_random` once and stores it.

| Role | Text |
| --- | --- |
| KME1 | `k:0001.00000001.c0ffee000001` |
| KME2 | `k:0001.00000002.c0ffee000002` |
| KME3 | `k:0001.00000003.c0ffee000003` |
| N1 | `n:0001.00000001.a10000000001` |
| N2 | `n:0001.00000002.a10000000002` |
| N3 | `n:0001.00000003.a10000000003` |
| N4 | `n:0001.00000004.a10000000004` |
| N5 | `n:0001.00000005.a10000000005` |
| N6 | `n:0001.00000006.a10000000006` |
KME1's commission file names N1 and N2 and no other node. The peer row of S(1,3) names S(3,1), N3, and the ML-DSA-65 public key of S(3,1). The photon path does not fill these rows. The other 14 links use the same text rule.

## Simulation

The factory harness is one process. It holds the three KMEs, the six nodes, and the fifteen link models. A virtual clock starts at 0 and moves only when a test says so. No sleep. The photon path is the model in [sim.md](sim.md): 2048 classical photon bytes, sample of 128, abort when `errors * 100 > 11 * 128`. Default noise is 200 in 10000. `intercept-resend` is a mode on one link at a time.

Bringup is the same six-node network in ten containers, specified in [program.md](program.md). One container runs the QKMS. One container runs each KME. One container runs each node. That node container has one link to every other node, and one SAE inside the node process for each of those links. The harness clock is not the bringup clock.

Order of one full run:

1. The QKMS writes the IDs and the peer rows above to each node's management IP with RESTCONF, as in [qkms.md](qkms.md). After that write, each SAE's peer ID is set. The L2 TLS handshake does not take the peer name from the ClientHello.
2. For all 15 links, run the photon model in `noise` mode. Each pair finishes with one `key_id` (a UUID per RFC 4122, as in [standards.md](standards.md)) and one 32-byte key, or aborts.
3. The SAE on each end registers the block with the deposit POST to the KME that manages its node. S(1,3) posts to KME1. S(3,1) posts to KME2. L12 posts both ends to KME1. The call is HTTPS, as in [network.md](network.md).
4. The two KMEs of that link exchange CONFIRM as JSON: `key_ID` and SHA-256 of the key, inside their HTTPS session. Equal hashes mark both copies ready. The key bytes stay off that session.
5. The initiating SAE calls Get key on its KME with the Key request object `{"number":1,"size":256}`. It sends HINT, the Key IDs object, to the peer SAE as TLS application data on the L2 pipe. The peer posts that object to Get key with key IDs on its own KME. Both KMEs delete the copy they held.
6. Direct data from N1 to N6 uses L16. Relay N1 to N5 along N1, N3, N5 is a separate test: KME1 reserves the L13 block as `K` and POSTs `ext_keys` to KME2 with that `value`. KME2 repeats `ext_keys` to KME3. KME3 reads `K` from `value` and answers `ack_status` `relayed`. The hop blocks are deleted. S(1,5) is not touched.
7. N1 and N3 open the TLS session for application data on L13. The lower SAE ID is the client. The server accepts the handshake only when the client certificate subject is S(1,3) and the group is `X25519MLKEM768`. The plaintext is the 11 bytes `temp=23.5C`.

The harness is the only place that compares the two key buffers. That comparison is not a protocol message.

What a log line records, and nothing more: link name, result (`ready` or an abort reason), `key_id` in hex, and whether the harness found the two local keys equal. The 32-byte key is not printed.

## Tests

Each test starts from the commissioned table and a clock at 0. A failed check stops that test. The suite is finished when every row has run.

| ID | Setup | Result the harness requires |
| --- | --- | --- |
| T1 | Pack and print every ID in the table | Kind, network, number, and tag match the text. `key_id` is a version-4 UUID: octet 6 high nibble is `4`, octet 8 high bits are `10` |
| T2 | HTTPS deposit of the block of S(3,1) to KME1 | KME1 returns HTTP 401. KME1's table stays empty of that block. KME2 accepts the same deposit |
| T3 | Offer a TLS certificate whose subject is not S(3,1) on the L2 pipe of S(1,3) | The handshake closes. The stored peer remains S(3,1) |
| T4 | Leave a ready block on S(2,4), then S(1,3) calls Get key | HTTP 503, message `no key available for this slave SAE`. No key. The S(2,4) block is still ready |
| T5 | Leave ready blocks on S(3,1) and on S(3,5). Reserve S(3,1), then S(3,5) | First key is the L13 block. Second key is the L35 block. The two keys differ |
| T6 | Photon model `noise` on all 15 links, then deposit, confirm, reserve, HINT, fetch | Each pair's two nodes hold equal keys. Each KME's copy is gone. A CONFIRM payload has no key bytes. L12 is confirmed inside KME1 |
| T7 | Photon model `intercept-resend` on L13 only | L13 aborts. KME1 and KME2 store no L13 block. L16 still completes |
| T8 | Flip one bit of the S(3,1) key after deposit and before CONFIRM | Both KMEs delete that `key_id`. Get key returns HTTP 503 with message `no key available for this slave SAE` |
| T9 | Complete T6 on L13, then fetch the same `key_id` again | HTTP 400, message `one or more keys specified are not found on KME`. No key is returned |
| T10 | Advance the virtual clock 31 seconds after ready, with no fetch | Both KMEs delete the block |
| T11 | CONFIRM for L13 carried on the KME2–KME3 session | Dropped. The L13 rows stay unconfirmed |
| T12 | Relay N1 to N5 on hops L13 and L35 while L15 is also ready | The relay keys match. KME2 has deleted the L13 and L35 blocks it used. The L15 block is still ready |
| T13 | Relay N2 to N6 on hops L24 and L46 while L26 is also ready | The relay keys match. The direct L26 block is still ready |
| T14 | Reserve the direct SAE S(1,6) toward N6 | N1 and N6 hold equal keys from L16. No `ext_keys` request is sent |
| T15 | TLS session N1–N3, certificate subject S(3,1), group `X25519MLKEM768`, then application data `temp=23.5C` | N3 opens the plaintext. The record key is the TLS traffic key |
| T16 | Same session, certificate subject is S2 | Handshake closes. The plaintext is not delivered |
| T17 | QKMS `PUT`s the L13 link on N1 | N1 stores peer S(3,1). A later L2 ClientHello leaves that peer in place |
| T18 | A RESTCONF body carries a 32-byte key | HTTP 400. The KME table is unchanged |
| T19 | The client certificate is not the QKMS | HTTP 401. N1 keeps the previous link row |
| T20 | Both ends return `public-key` | Each node receives the peer public key in `peer-public-key` |
| T21 | L13 ready, clock at 31 seconds, no Get key | Both KMEs delete the block. Get status returns `stored_key_count` 0 and the SAE starts a new photon run |
| T22 | Four ready blocks for S(1,3) | `stored_key_count` is 4. No fifth run. A fifth deposit is HTTP 409 |
| T23 | L25 peer down, L12 up | L25 does not start a run. L12 refills when its count drops |
| T24 | L13 write sequence is `QLN_SEQ_LIMIT` minus 1 | The next application record is held. `KeyUpdate` runs. That record is then delivered under the new write key. The old traffic keys are wiped. `stored_key_count` is unchanged |
| T25 | The peer does not answer `KeyUpdate` within 30 seconds | The session closes. The queued plaintext is not sent. S(1,2) on the same node stays up |
| T26 | A stack attempts a write at `QLN_SEQ_LIMIT` without `KeyUpdate` | The record is not sent |
| T27 | Both ends of L13 have the active key. KME1 and KME2 stop | A payload still encrypts under that key. Standby holds a copy of it. No Get key is sent while the session is down |
| T28 | That outage continues and the payload sequence reaches `QLN_SEQ_LIMIT` | The next payload is not encrypted. `enc` is `expired`. The active octets stay. S(1,2) still encrypts |
| T29 | Only one SAE has read the block when its KME stops. Clock advances 31 seconds | The hold is wiped. No payload is sent |
| T30 | QKMS names KME2 as a neighbor of KME1 at `10.0.2.10` | The confirm session uses that address. Another certificate subject does not become a neighbor |
| T31 | N1's assignment names KME1 at `10.0.1.10` | Deposit from S(1,3) goes to that address. The QKMS RESTCONF body has no key octets |
| T32 | L13 has an active key. Both ends then read a newer block. `switch_seconds` is 5 | Both ends write that key to standby. At 5 seconds the encryptor switches on its own tick. Both active keys match. The tick sends no Get key |
| T33 | Set `switch_seconds` to 4, then 7201, then 60 | 4 and 7201 are HTTP 400. 60 is stored and pushed to the nodes |
| T34 | L13 standby is due, and one SAE has read a newer block the other has not named | That SAE does not overwrite standby. The tick selects the previous standby key on both ends |
| T35 | Both ends of L13 hold the same standby key. Only one SAE has read a newer block before the tick | The newer block stays in the hold. The encryptor tick selects the agreed standby key on both ends |
| T36 | The L13 tick has finished. The KME holds a ready block | Each end copies the new active key into standby, then S(1,3) calls Get key on KME1 and S(3,1) calls Get key with key IDs on KME2. The new block replaces the copy after both name its uuid |
| T37 | That tick has finished and Get key returns HTTP 503. The KME session then goes down | Standby holds the active copy. ODU frames still use that key. One Get key is sent when the session is up |
| T38 | `switch_seconds` is 60. The KME session stays down, so no new key is agreed | Each end has copied its active register into standby. The encryptor switches. The active `key_ID` is unchanged |
| T39 | Both ends have read a new block. The uuid exchange is still open at the tick | Neither writes the new key. Standby stays the active copy. The tick matches |
| T40 | N1 restarts. N3 still holds the L13 active key. No match for 30 seconds | Both ends wipe the key. `enc` is `none`. No payload is sent |
| T41 | Get key returns HTTP 200 with 31 key octets | The body is discarded. Standby stays the active copy |
| T42 | A Get key is outstanding when 30 seconds elapse | A second Get key is not sent |

T6, T12, T13, and T15 are the full run split into checks a harness can fail one at a time. T15 is the L2 application session. T17 is the RESTCONF write. The requests are in [qkms.md](qkms.md). The refill cycle is in [supply.md](supply.md). The laboratory catalog that expands this gate to one thousand rows is [tests.md](tests.md). TC-0001 through TC-0031 are T1 through T31. A factory build runs the gate. A laboratory run uses the catalog.
