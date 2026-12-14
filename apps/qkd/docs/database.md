# Databases

Each node n, each KME k, and each SAE has its own store. This file names the records. It adds no source and no database server.

A store is a fixed-size record file on that machine. The running program maps the same records into the static tables in [network.md](network.md). Rows past `QLN_MAX_NODE`, `QLN_MAX_SAE`, or `QLN_MAX_BLOCK` are not written. The file of node n is opened only by the C `node` program for n. The file of SAE s is opened only by the C SAE code in that same program. The file of KME k is opened only by the C++ `kme` program for k. The QKMS inventory is opened only by the C++ QKMS backend that also serves the web UI.

Two kinds of records:

| Kind | Written to the file | Cleared with |
| --- | --- | --- |
| Durable | Yes. Survives restart | Replacement of the row by a new QKMS RESTCONF write, or removal of the link |
| Volatile | No. RAM of that process | `pqc_cleanse` on the key bytes, then the row returns to empty |

The 32-byte QKD key is in the RAM of the KME process until a SAE reads it. After both SAEs have read it, each SAE keeps `key_id` (16 octets) and the key (32 octets) together in the RAM of its node process, in `active` and in `standby`. A key only one SAE has read stays in `hold` in that same RAM until `QLN_KEY_LIFE`. None of these three records is written to the SAE file on disk. The QKMS store in [qkms.md](qkms.md) does not receive the key.

## Node n

One file. It holds who the node is and the index of its SAE files. It does not hold a QKD key and it does not hold another node's rows.

| Record | Rows | Kind | Fields |
| --- | --- | --- | --- |
| `device` | 1 | Durable | `device_id` (16), device secret (4032), device public key (1952), `qkms_id` (16), QKMS public key (1952), management address (16) and port (2) |
| `assignment` | 1 | Durable | `node_id` (16), `kme_id` (16), KME management address (16) and port (2). Empty until the node `PUT`. The SAEs open ETSI GS QKD 014 to that address |
| `sae_index` | S_n | Durable | `sae_id` (16), `peer_node_id` (16), link index `i` in `1 .. L_nm` (2), SAE file name (16) |

S_n is the sum of L_nm from [network.md](network.md). The SAE file name selects that SAE's store on the same machine. The node program opens a SAE file only while it is serving that SAE.

On the six-node complete graph, every `sae_index` has five rows, one SAE facing each other node.

## SAE

One file per SAE. Node n has S_n of these files. The peer SAE on node m has a different file, on m.

| Record | Rows | Kind | Fields |
| --- | --- | --- | --- |
| `link` | 1 | Durable | `sae_id`, `node_id`, `kme_id`, `peer_sae_id`, `peer_node_id`, `peer_kme_id`, L2 port (16), photon port (16), SAE secret (4032), SAE public key (1952), peer public key (1952), `peer_pub_set` (1) |
| `hold` | 1 | RAM | `key_id` (16), key (32), deadline. RAM of the node process. Present only until both SAEs have read the block, or until `QLN_KEY_LIFE`. A key only one SAE has read stays here and is not copied into the ODU standby register. Lost when the node process stops |
| `active` | 1 | RAM | `key_id` (16) and key (32) together, plus payload sequence each direction. RAM of the node process. The AES-256 key selected in the L1 ODU encryptor. Survives a KME restart. Lost when the node process stops or the machine restarts |
| `standby` | 1 | RAM | `key_id` (16) and key (32) together. RAM of the node process. The encryptor selects it on its own tick. It is a new key both SAEs have agreed, or a copy of `active` when no new key is agreed. Lost when the node process stops or the machine restarts |

`peer_pub_set` is 0 after the link `PUT` and becomes 1 when `peer-public-key` arrives. The L2 session stays down while it is 0. The SAE secret is generated on this node and is not sent to the QKMS. The QKMS receives the public key only.

`hold`, `active`, and `standby` are RAM of the node process that serves that SAE. The durable SAE file keeps the `link` row and does not keep `key_id` or the 32-octet key. A copy of the last key into standby reads those octets from the `active` record in this RAM. Stopping the node process clears all three records.

A reader that can see this process's memory can read the 32 octets. The node process limits that window as follows. The three records sit in pages locked with `mlock`, so they are not written to swap. The process sets itself non-dumpable, and those pages are excluded from a core dump. The process user is dedicated to the node. Another user on the machine cannot open the process memory. On every replace, and on process exit, the 32 octets are wiped with `pqc_cleanse`. Logs, the SAE file, argv, and the environment do not receive the 32 octets. A `key_id` UUID may appear in a log. An account that already controls this process, including root on this machine, can still read the RAM. This design does not claim otherwise. The same rules apply to unread blocks in the KME process RAM.

Two SAEs of the same L_nm pair do not share a file. SAE i of node n and SAE j of node n do not share a file. A Get key for SAE i is an HTTPS call to that SAE's KME and writes `hold` only in i's memory.

## KME k

One file. It holds the KME identity and the N_k nodes assigned to it. Key blocks are a memory table, not rows in the file.

| Record | Rows | Kind | Fields |
| --- | --- | --- | --- |
| `kme` | 1 | Durable | `kme_id` (16), KME secret (4032), KME public key (1952), management address (16) and port (2), `qkms_id` (16), QKMS public key (1952) |
| `member` | N_k | Durable | `node_id` (16), index (2) in `1 .. N_k` |
| `sae` | one per SAE whose node is a member | Durable | `sae_id` (16), `node_id` (16), `peer_sae_id` (16), `peer_kme_id` (16). No key and no port |
| `neighbor` | one per other KME that shares a SAE pair with a member | Durable | `peer_kme_id` (16), peer address (16) and port (2), peer KME public key (1952) |
| `block` | up to `N_k * QLN_MAX_SAE * QLN_MAX_BLOCK` | Volatile | `sae_id`, `peer_sae_id`, `key_id`, key (32), state, deadline |

`member` is filled by the member `PUT`. A deposit whose `sae_id` belongs to a node that is not in `member` is dropped. `block` is keyed by `(sae_id, peer_sae_id, key_id)`. State is `empty`, `deposited`, `ready`, `reserved`, or `relay`. On delete, the 32 key bytes are cleansed before the row becomes `empty`. Restart of the KME drops every `block` row. Durable rows are loaded again. A key that was ready at shutdown is gone, and the modules run a new quantum stage.

On the example, KME1's `member` rows are N1 and N2. KME1's `neighbor` rows are KME2 and KME3. Blocks for two SAEs are separate rows.

## QKMS server

One file, opened only by the `qkms` process. It is sized to `QLN_MAX_KME`, `QLN_MAX_OPERATOR`, and the node and SAE caps. A row past a cap is not written.

| Record | Rows | Kind | Fields |
| --- | --- | --- | --- |
| `qkms` | 1 | Durable | `qkms_id` (16), QKMS secret (4032), QKMS public key (1952), listen address (16) and port (2), image version, `switch_seconds` (2). Shipped at 60. Legal range 5 to 7200 |
| `operator` | up to 16 | Durable | `operator_id` (16), operator public key (1952) |
| `device` | one per enrolled unit | Durable | `device_id` (16), device public key (1952), management address (16) and port (2) |
| `node` | one per assigned node | Durable | `node_id` (16), `device_id` (16), `kme_id` (16) |
| `kme` | up to 32 | Durable | `kme_id` (16), management address (16) and port (2) |
| `link` | one per SAE pair | Durable | `sae_id`, `peer_sae_id`, both node ids, both KME ids, both L2 ports, both photon ports, both SAE public keys |

The QKMS secret stays in this file. An operator secret does not. A 32-byte QKD key does not. Restart loads these rows and does not restore a key.

## Who writes which row

| Event | Store that changes |
| --- | --- |
| Factory enrollment | `device` on the node, `kme` identity on the KME |
| Node `PUT` | `assignment` on that node, including the KME address |
| Member `PUT` | `member` on that KME |
| SAE `PUT` on the KME | `sae` row on that KME |
| Neighbor `PUT` | `neighbor` on that KME. The confirm session uses that address |
| Link `PUT` | `sae_index` on the node, new SAE file with `link` and `peer_pub_set = 0` |
| `GET public-key`, then `PUT peer-public-key` | `peer_pub_set` and the peer public key in that SAE file. The SAE secret stays in the file that generated it |
| Deposit, confirm, reserve, fetch, timeout | `block` on the KME, in memory. Reserve and fetch also fill `hold` on that SAE, in memory |
| Key used or hold ended | `hold` cleansed. The KME copy was already cleansed at delivery |

A RESTCONF body that carries a 32-byte QKD key changes no store. The node answers HTTP 400, as in T18.
