# State machines

One node process and one state machine per SAE. A fault on one SAE does not change another SAE on the same node, and it does not clear the node assignment. Key octets and `key_id` for `hold`, `active`, and `standby` live in the RAM of that node process. The KME keeps unread blocks in its own process RAM. Every path that drops a key wipes those octets with `pqc_cleanse` before the state changes. The same `key_ID` is not tried again.

The TLS rule in [standards.md](standards.md) is checked before any of the bodies below. A handshake that is not TLS 1.3, that does not negotiate group `X25519MLKEM768`, or whose certificate subject is not the commissioned peer, closes. No HTTP body and no L2 application byte is read. The stored peer id stays as the QKMS wrote it.

## Node

The node machine is the durable identity of one machine. It is not a key state.

```mermaid
stateDiagram-v2
  [*] --> blank
  blank --> personalized: factory writes the device key and the QKMS public key
  personalized --> reachable: local console sets the management address
  reachable --> assigned: RESTCONF PUT node is accepted
  assigned --> assigned: link PUT, certificate PUT, or a SAE fault
  assigned --> reachable: operator points this device at a new node id
  personalized --> blank: image reflash
```

| State | Durable rows | RESTCONF server | SAE files |
| --- | --- | --- | --- |
| `blank` | none | down | none |
| `personalized` | `device` | down until an address exists | none |
| `reachable` | `device`, management address | listening | none |
| `assigned` | `device` and `assignment` | listening | one file per row in `sae_index` |

`assigned` is the mass-production running state. Adding a link, losing one SAE, or restarting the process does not leave `assigned` while `assignment` is filled. Restart reloads the durable rows and starts every SAE again from the commission checks below. The volatile hold of every SAE is empty after restart because it was never written to the file.

### Management session

This session is the RESTCONF TLS connection from the QKMS. It flaps on its own. A flap does not edit `assignment` or any SAE file.

```mermaid
stateDiagram-v2
  [*] --> down
  down --> handshake: QKMS connects
  handshake --> up: TLS 1.3, group X25519MLKEM768, QKMS certificate matches the enrolled key
  handshake --> rejected: version, group, or certificate fails
  rejected --> down: close, keep the previous rows
  up --> down: TCP drop or QKMS close
  up --> up: PUT node, PUT link, PUT certificate, GET status
```

| Event | Result |
| --- | --- |
| Client certificate is not the enrolled QKMS | HTTP 401. Previous link row and previous assignment stay. |
| JSON body contains a 32-byte key | HTTP 400. No store changes. |
| PUT would pass `QLN_MAX_NODE`, `QLN_MAX_DEGREE`, `QLN_MAX_LINK`, or `QLN_MAX_SAE` | HTTP 409. The new row is not written. Existing SAE files stay. |
| PUT node accepted | `assignment` is filled. State becomes `assigned` if it was `reachable`. |
| PUT link accepted | A new SAE file is created in state `named`. Other SAE files stay in whatever state they were in. |
| `peer-public-key` accepted | That SAE moves from `named` to `keyed`. |
| Certificate PUT accepted for that SAE and for its KME | That SAE moves from `keyed` to `armed`. |
| GET status | Returns `node`, `link`, `peer`, and `kme`, each `up` or `down`, plus `stored_key_count`, `enc`, and `standby`. `enc` is `active` while the active key is in use and the payload count is below `QLN_SEQ_LIMIT`, `expired` when that count has reached the limit and standby is not a new agreed key, and `none` when no active key is stored. `standby` is `ready` when the register holds a new agreed key or a copy of `active`, and `empty` when the register is empty. No key and no key id. |

## Node up and node down

`node up` means the process is `assigned` and the management TLS session is `up`. The QKMS can read status. `node down` means the process is stopped, the management address does not answer, or the management handshake is `rejected` or `down`. The QKMS records `node down` because the GET failed. The dead process does not send that word.

| Edge | What the node does | What each SAE does | Key octets |
| --- | --- | --- | --- |
| `node down` to `node up` | Reload `device`, `assignment`, and `sae_index`. Management session starts at `down` and waits for the QKMS. | Each SAE starts at `named`, `keyed`, or `armed` from its file. Holds are empty. | none restored |
| `node up` to `node down` | The process is gone or the management session leaves `up`. Durable rows on disk stay. | Every L2 session and every KME call stops with the process. | holds disappear with the process memory. They were never on disk |

A node that is `up` keeps serving the SAEs whose own links are still up. One SAE going down does not make the node `down`.

## Link up, link down, peer up, peer down

These three are per SAE. `link` is the L2 TLS session of that SAE pair. `peer` is the SAE at the other end of that same link.

`link up` is allowed only while `peer up`. The handshake completes only when the peer answers with the commissioned certificate. `peer down` forces `link down`. `link up` does not by itself mean the photon pipe is passing bits. Photon loss returns the SAE to `armed` and leaves a finished L2 session `link up`.

```mermaid
stateDiagram-v2
  [*] --> peer_down
  peer_down --> peer_up: peer completes TLS 1.3 with group X25519MLKEM768 and the commissioned subject
  peer_up --> peer_down: peer node down, peer SAE closes, or the handshake is rejected
  peer_down --> link_down: forced
  peer_up --> link_up: session accepts application data
  link_up --> link_down: local pipe fault or peer_down
  link_down --> link_up: new handshake and peer_up
```

| Condition | SAE state | What it may do | What it must not do |
| --- | --- | --- | --- |
| `node up`, `link up`, `peer up` | `armed` or a run state | Open the photon pipe, reconcile, deposit, HINT, application data | Call the peer's KME |
| `node up`, `link down`, `peer up` | `armed` if a run was in progress and the hold is wiped. `named` or `keyed` if commission is incomplete | Retry the L2 handshake | Send HINT, FINISH, or application data. Deposit a half-finished reconciliation |
| `node up`, `peer down` | same as `link down` | Retry the handshake. Report `peer down` and `link down` | Keep a hold. Treat a timeout as a new peer id |
| `node down` | no running SAE | Nothing until `node up` | Report status. The QKMS already marked the node down |

From `reconciling`, `depositing`, `holding`, `hinting`, or `applying`, `link down` or `peer down` wipes any key octets and the SAE returns to `armed` when the node is still `up`. The other SAEs on that node are not moved. Their links stay `up` if their own peers are `up`.

The QKMS shows the three words and nothing else. A GET that fails is `node down` for that machine, and every SAE facing it is shown `peer down` with `link down`.

## SAE

Each SAE file has its own machine. S_n machines run in one node process. They do not share a hold slot, a photon pipe, or an L2 session.

```mermaid
stateDiagram-v2
  [*] --> named: link PUT stored, SAE secret generated on this node
  named --> keyed: peer public key stored
  keyed --> armed: SAE certificate and KME certificate stored
  armed --> photons: Get status shows stored_key_count below max_key_count, and link and peer are up
  photons --> reconciling: both ends have a sifted block and the L2 TLS session is up
  photons --> armed: abort, noise over the threshold, or photon pipe down
  reconciling --> depositing: privacy amplification produced one key_ID and 32 octets
  reconciling --> armed: L2 TLS drops before FINISH
  depositing --> awaiting: KME returns HTTP 200 and the local buffer is wiped
  depositing --> armed: KME TLS fails, HTTP 401, or HTTP 409
  awaiting --> holding: Get key or Get key with key IDs returns the container
  awaiting --> armed: HTTP 503, or 30 seconds elapse on the KME with no read
  holding --> hinting: this SAE is the initiator and HINT is written on L2
  holding --> applying: this SAE is the peer and the application plaintext is next
  hinting --> applying: peer has fetched, application plaintext is sent
  hinting --> armed: L2 drops or the 30 second hold elapses
  applying --> armed: plaintext delivered, or delivery fails, hold wiped
```

| State | L2 TLS | Photon | Key octets on this SAE | Reported status |
| --- | --- | --- | --- | --- |
| `named` | down. `peer_pub_set` is 0 | down | none | down |
| `keyed` | down. Peer public key is stored, certificates are not both present | down | none | down |
| `armed` | may handshake | may open | none | down until the L2 handshake completes |
| `photons` | up or still connecting | up | none | up once L2 is up |
| `reconciling` | up. BASES, SAMPLE, PARITY, FINISH, or ABORT are application data | up | the module buffer only, wiped on abort | up |
| `depositing` | up | idle | module buffer until HTTP 200, then wiped | up |
| `awaiting` | up | idle | none. The KME holds the block | up |
| `holding` | up | idle | volatile `hold`, deadline 30 seconds | up |
| `hinting` | up. HINT is the Key IDs object | idle | volatile `hold` | up |
| `applying` | up. Application plaintext | idle | volatile `hold` until the send completes, then wiped | up |

`armed` is the state a SAE returns to after every finished run and every fault that does not remove the commission. The next run starts at `photons` only when Get status reports `stored_key_count` below `max_key_count` and the link and the peer are up. The period and the 30 second life are in [supply.md](supply.md). The SAE id, the peer id, and the ports stay.

### L2 session of one SAE

| From | Event | To | Kept |
| --- | --- | --- | --- |
| any before `armed` | peer tries to connect | stay. No handshake. | commission as far as it has been written |
| `armed` or later | handshake succeeds and the peer subject is the stored SAE id | session up | peer id |
| `armed` or later | group, version, or subject is wrong | session closed | the stored peer id. A ClientHello does not replace it |
| `reconciling` | TCP drop or alert before FINISH | `armed` | no key. Both ends start a new run |
| `holding`, `hinting`, or `applying` | TCP drop | `armed` after the hold is wiped | no key. The peer's KME deletes its unread copy at 30 seconds |
| `applying` | plaintext of this run delivered | `armed` | hold wiped. The key is not reused |
| session up | write sequence would reach `QLN_SEQ_LIMIT` | session stays up after `KeyUpdate` | old traffic keys wiped once the peer update is in. Queued data uses the new write key. No QKD block is consumed |
| session up | peer does not answer `KeyUpdate` within `QLN_KEY_LIFE` | `armed`, link down | both traffic keys wiped. Queued plaintext is not sent. Other SAEs stay |

### KME calls of one SAE

The SAE is the HTTPS client. It calls only its own KME.

| Call | Response | Next state | Key octets |
| --- | --- | --- | --- |
| Deposit | HTTP 200 | `awaiting` | wiped from the module buffer. The KME keeps its copy |
| Deposit | HTTP 401, SAE is not a member | `armed` | wiped. Nothing stored |
| Deposit | HTTP 409, this `key_ID` is already stored | `armed` | wiped. The first copy is left as it was |
| Deposit | TLS close before a status | `armed` | wiped |
| Get key or Get key with key IDs | HTTP 200, one container | `holding` | written to `hold` |
| Get key | HTTP 503, no ready block | `armed` | none were written |
| Get key with key IDs | HTTP 400, key not found | `armed` | none were written |
| Get status | ETSI status object | stay | none. This call does not move a key |
| Any call | body would be a second read of the same `key_ID` | `armed` | the KME already deleted its copy on the first read |

The initiator uses Get key. The peer uses Get key with key IDs after HINT. A SAE never calls the other node's KME. A call aimed at the wrong KME is the HTTP 401 row.

CONFIRM is not a SAE state. The two KMEs compare SHA-256 on their own HTTPS session. The SAE learns the result by the next Get key. Hash mismatch deletes both KME copies, so Get key returns HTTP 503 and the SAE goes to `armed` for a new run.

### Hold

`holding`, `hinting`, and `applying` share one volatile hold and one deadline. The deadline is 30 seconds from the Get key response. If the peer has not read the block when it fires, the hold is wiped and the state becomes `armed`. The hold is not the active key and not the standby key. After both SAEs have read the block, the octets move into the active slot or the standby slot in [supply.md](supply.md), and the 30 second timer no longer applies to them. A key only one SAE has read stays in the hold and is not written into the ODU standby register. Before the encryptor tick, standby on both sides is either a new key both have agreed or a copy of the active key. None of these slots is written to the SAE file. They are RAM of the node process. A node restart finds them empty.

HINT carries the Key IDs object and no key. If HINT is not accepted by the peer, the initiator still drops the hold at the deadline and does not send the key by another message.

### What one fault does not do

| Fault | Left unchanged |
| --- | --- |
| SAE S(1,3) aborts photons | S(1,2), S(1,4), S(1,5), S(1,6) and their holds |
| L2 of one link closes (`link down` or `peer down`) | the other L2 sessions, the node `up` state, the RESTCONF assignment |
| This node goes `node down` | durable rows. The QKMS marks every opposite SAE `peer down` |
| KME restarts and drops its volatile blocks | SAE ids, certificates, and each active key and standby key already held by a SAE pair. New Get key calls fail until a new run. Payload encryption uses the active key |
| HTTP 409 on a new link | every SAE that was already `armed` or later |
| HTTP 401 on the management session | `assignment` and every SAE file |
| Node process restart | durable rows. Holds are empty because they were memory |

## KME

The KME uses the same three words. Here `node` means this KME server, `link` means the HTTPS confirm session to one neighbor KME, and `peer` means that neighbor KME. A member node going down does not make the KME `down`.

`kme up` means the process is serving its members and the management TLS session from the QKMS is `up`. `kme down` means the process is stopped, the management address does not answer, or that handshake is rejected. The QKMS records `kme down` because its GET failed.

| Edge | Key table | Confirm sessions | Member SAEs |
| --- | --- | --- | --- |
| `kme down` to `kme up` | Empty. Blocks are memory only and were wiped with the process. | Each neighbor starts at `peer down` and `link down` until the handshake succeeds. | The next deposit is a new run. Get key for a missing block is HTTP 503. Get key with key IDs for an old `key_ID` is HTTP 400. |
| `kme up` to `kme down` | Wiped on process exit. Durable member rows stay on disk. | All confirm sessions stop. | Deposits and Get key fail closed. Each SAE that was `depositing`, `awaiting`, or `holding` returns to `armed` and wipes its hold. |

One neighbor is one pair of flags. `link up` to that neighbor is allowed only while that `peer` KME is `up`. The handshake is TLS 1.3, group `X25519MLKEM768`, and the peer certificate subject is the commissioned KME id.

| Condition | Confirm and relay | Blocks for links that use this neighbor |
| --- | --- | --- |
| `kme up`, `link up`, `peer up` | CONFIRM JSON and `POST /kmapi/v1/ext_keys` may be sent. The key octets stay out of CONFIRM. `ext_keys` carries them in `value`. | A hash match marks the local copy ready. `ack_status` `relayed` is the only success for a crossed key. |
| `kme up`, `peer down` | `link down` is forced. No CONFIRM and no `ext_keys` request is sent. | An unconfirmed block is deleted at 30 seconds. A ready block stays until it is read or its own 30 seconds elapse. |
| `kme up`, member node `down` | Confirm sessions to other KMEs stay as they are. | No new deposit is accepted from that node, because its SAE TLS is gone. Blocks already stored still age out. |
| `kme down` | Nothing is sent. | The table is empty when the process returns. |

A confirm session that is `link down` does not change the member list and does not change the other neighbor sessions. KME1 can be `link down` toward KME3 while `link up` toward KME2.

## QKMS

`qkms up` means the C++ server has loaded the inventory file, bound TCP port 443, and can open RESTCONF. The console accepts an enrolled operator certificate. `qkms down` means that process is stopped or the listener does not answer. The console is then unreachable. Nodes and KMEs keep the durable rows they already accepted and keep running the L2 and confirm sessions that are already up. No new PUT is sent while the QKMS is `down`. The QKMS inventory is durable. A restart reloads it and does not restore a key, because this server never stored one.

On the QKMS, `link` is the RESTCONF HTTPS session to one node or one KME. `peer` is that node or that KME. `link up` requires `peer up`, the same TLS 1.3 rule, and a certificate subject equal to the enrolled device.

| Condition | What the QKMS does | What the peer keeps |
| --- | --- | --- |
| `qkms up`, `link up`, `peer up` | PUT and GET for that peer. Status shows the peer's own node, link, and peer words. | The last accepted rows. |
| `qkms up`, `peer down` | Mark that machine `node down` or `kme down`. Force this management `link down`. A console write that needs this peer returns HTTP 503 and does not change the inventory. Every SAE facing a down node is shown `peer down` and `link down`. | Durable rows. The peer applies them again when it is `up`. |
| `qkms up`, `link down`, `peer up` | Retry the RESTCONF handshake. Do not write a new row for that peer until `link up`. | The previous rows. HTTP 401 and HTTP 409 still apply once the link is up. |
| `qkms down` | No PUT, no GET, no console. | Nodes and KMEs stay in their last `up` or `down`. They do not invent a new assignment. |

One peer being `down` does not make the QKMS `down`, and it does not mark the other peers `down`.

## Add and remove a SAE pair

Add and remove are operator actions on the SAEs page. Add is the link `PUT` already defined: two SAE ids, two SAE files in `named`, then `keyed`, then `armed` as the public keys and certificates arrive. The node stays `assigned`. Other SAE files stay in their current state.

Remove names one SAE and deletes the pair.

| Step | Result |
| --- | --- |
| Either management session is `link down` | The inventory row stays. Nothing is deleted. |
| Both sessions are `link up` | The QKMS `DELETE`s `qln:link={sae_id}` on both nodes and `DELETE`s each SAE certificate on the node and on its KME. |
| HTTP 204 on both nodes | Each SAE closes L2, wipes any hold, and deletes its SAE file. The KME deletes unread blocks for that pair. Degree drops by one. |
| HTTP 401 | The SAE files stay. The previous certificates stay. |

The node stays `assigned` and `node up`. Every other SAE on those two nodes stays in its own state. A new add for the same nodes allocates new SAE ids.

Logs on these transitions may contain the SAE id, the KME id, the key id UUID, and the HTTP status. They must not contain the 32 key octets or an ML-DSA secret.
