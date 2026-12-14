# QKMS

The QKMS is one mass-production server image. Every site runs that same image. The site differs by the inventory file and by the management address, not by a rebuild. The process is C++. It listens on its management address, TCP port 443, serves the operator console, and is the RESTCONF client toward every node and every KME. The production rules for the image are in [production.md](production.md). This file adds no source.

## The server

One process. It loads the inventory file, binds the listener, then opens a management session to each stored node and each stored KME. A session that fails leaves that peer `down` and leaves the inventory row in place. The console can be read while peers are down. A write that needs a peer which is down returns HTTP 503 and does not change the inventory.

The listener is HTTPS. TLS is 1.3 with group `X25519MLKEM768` and an ML-DSA-65 certificate whose subject is the commissioned `qkms_id`. The operator presents an ML-DSA-65 client certificate whose subject is an enrolled operator id. A handshake that omits the group, or a client certificate the server has not enrolled, closes before a page or a JSON body. There is no password.

The console, the operator API, and the command line share that listener. The browser does not open RESTCONF to a node or a KME. The server performs those calls itself. The command line is the Cisco-style session in [cli.md](cli.md). Every page has a command. An accepted command is the same inventory write as the matching API call.

| Console call | Server work |
| --- | --- |
| `GET /api/v1/server` | Returns `qkms_id`, the listen address, the image version, and the inventory counts. No key. |
| `POST /api/v1/devices` | Stores one device row |
| `POST /api/v1/nodes` | Stores the assignment and `PUT`s `qln:node` on that node |
| `POST /api/v1/members` | Stores the member and `PUT`s one member resource on that KME |
| `POST /api/v1/saes` | Allocates the SAE pair and runs the link steps below |
| `DELETE /api/v1/saes/{sae_id}` | Deletes both ends, as on the SAEs page |
| `GET /api/v1/status` | Reads each SAE on its node and each KME. Returns node, link, peer, the SAE-to-KME session, pool, `enc` (`active`, `expired`, or `none`), standby `ready` or `empty`, `switch_seconds`, and each KME neighbor. No key id |
| `PUT /api/v1/key-switch` | Stores `switch_seconds` and `PUT`s it to every node. 5 to 7200 inclusive. Any other integer is HTTP 400 and the stored value stays |

A body that contains a 32-byte key is HTTP 400. Nothing is stored. A row past a P1 cap is HTTP 409. Nothing is stored. An operator certificate that is not enrolled is HTTP 401. The media type is `application/json`.

The server caps compiled into the image are `QLN_MAX_KME` 32 and `QLN_MAX_OPERATOR` 16, plus the node and SAE caps in [production.md](production.md). The inventory file is sized to those caps. A 33rd KME or a 17th operator is HTTP 409.

On restart the process loads the inventory again, binds the listener again, and marks every peer down until its management handshake succeeds. It does not restore a QKD key, because this file never stored one. The SAE secrets and the KME secrets stay on their own machines. The server stores the public keys and the certificates it signed.

## Web UI

The operator console is a TypeScript application built with React. TypeScript keeps the forms and the inventory types checked as the number of nodes and links grows. React is the component model used for this kind of production console. The build emits static files. The C++ backend serves those files and applies each action. The UI source lives in `apps/qkd/web` and is not linked into the node or the KME. The operator guide for those pages, with the P1 conformance inventory, is the HTML set in `apps/qkd/web/guide/`. Open `index.html`. Each page links to the next.

The pages are:

| Page | Operator action | Backend result |
| --- | --- | --- |
| Devices | Enter a factory device id, its public key, and its management IP | One inventory row |
| Nodes | Assign that device a node id and a KME | `PUT` the node resource on that node's management IP |
| KMEs | Name a KME and the nodes it manages | One `PUT` of a member resource per node, to that KME's management IP |
| Links | Choose node n, node m, and the next free index of L_nm, plus the L2 port and the photon port on each end | One `PUT` of the link resource on each node, then `GET` of each SAE public key and `PUT` of the peer public key |
| SAEs | Add a SAE pair, or remove one | Add runs the same link `PUT`s. Remove sends `DELETE` of `qln:link={sae_id}` to both nodes and `DELETE` of each SAE certificate on the node and on its KME |
| Status | Read SAE status and KME status | The page shows node, link, peer, the session to the SAE's KME, `stored_key_count` from 0 to 4, `enc` as `active`, `expired`, or `none`, and standby as `ready` or `empty`. No key id |
| Topology | Read the commissioned graph | No write |
| States | Read the fault rules | No write |
| Server | Read this QKMS image, its listener, and its caps. Set `switch_seconds`. Enroll a further operator public key | One integer from 5 to 7200, shipped at 60, pushed to every node. One operator row. The operator secret stays on that workstation |
| Factory | Read the flash and replacement steps | No write |

The browser talks only to this server. It does not receive a 32-byte key, a key id, or a SAE secret. Those values are not fields on any page.

The management IP is how the server finds a node or a KME. It is not a SAE ID, not a KME ID, and not the address of an ENC link. The ENC link stays the L2 pipe in [program.md](program.md). That pipe carries TLS 1.3 records under the same group and the same certificate rule. The server's own listener uses that rule for the console.

## What the QKMS stores

| Record | Fields |
| --- | --- |
| QKMS | `qkms_id`, its own ML-DSA-65 key, listen address |
| Operator | `operator_id`, operator public key. The secret is not uploaded |
| Device | factory `device_id`, device public key, management IP |
| Node | `node_id` assigned to one device, `kme_id` |
| KME | `kme_id`, management IP, the N_k `node_id` values it manages |
| ENC link | `sae_id`, `peer_sae_id`, both node ids, both KME ids, L2 port name, photon port name, both SAE public keys once the nodes have returned them |

The 32-byte QKD key and its `key_id` are absent from this table. Those stay in the KME key table. A RESTCONF body that contains a 32-byte key is rejected by the node and by the KME.

Identifiers use the layout in [network.md](network.md). QKMS kind is `0xA4`. Device kind is `0xA5`. Operator kind is `0xA6`. Text forms are `q:<network>.<qkms_no>.<tag>`, `d:<network>.<device_no>.<tag>`, and `o:<network>.<operator_no>.<tag>`.

## Before the first push

The QKMS unit leaves the factory with its own ML-DSA-65 key and a listen address set on the local console. The first operator public key is entered on that same local console. That is the one out-of-band step for the server. After the listener is up, further operators are enrolled from the console, and the server signs their certificates. The operator secret is generated on the workstation and is not sent.

Each node leaves the factory with a device id, a device ML-DSA-65 key, and the QKMS public key. The operator types the management IP on the node and enters the same IP plus the device public key into the QKMS inventory. After that, the server assigns every later id.

## Management connection

ETSI GS QKD 015 is the control interface between a controller and an SD-QKD node. This QKMS is the controller. Each node and each KME is a RESTCONF server on its management IP, TCP port 443. The QKMS is the RESTCONF client. The transport rules are in [standards.md](standards.md): HTTPS, and a TLS 1.3 handshake that must use group `X25519MLKEM768` and ML-DSA-65 certificates on both sides. A handshake without that group is closed before the RESTCONF body. The media type is `application/yang-data+json`.

The node checks that the client certificate chains to the QKMS public key stored at enrollment and that the certificate subject is the enrolled `qkms_id`. The KME does the same. Any other client certificate is HTTP 401. The previous configuration stays. The QKMS checks the server certificate the same way against the device public key entered at enrollment.

A JSON body that contains a 32-byte key is HTTP 400. Nothing is stored. A request that would pass `QLN_MAX_NODE`, `QLN_MAX_DEGREE`, or `QLN_MAX_LINK` is HTTP 409. Nothing is stored.

`{N}` is the node management IP. `{K}` is the KME management IP. Identifier values in JSON are the text forms from [network.md](network.md). A public key is Base64 of the 1952-octet ML-DSA-65 key. A certificate is the ML-DSA-65 X.509 certificate (RFC 9881) whose subject is that identifier. The QKMS signs the certificate. The SAE secret and the KME secret stay on their own machines.

| Action | Request | JSON fields |
| --- | --- | --- |
| Assign a node | `PUT https://{N}/restconf/data/qln:node` | `qkms_id`, `node_id`, `kme_id`, `kme_address`, `kme_port` |
| Assign one node to a KME | `PUT https://{K}/restconf/data/qln:member={node_id}` | `kme_id`, `node_id` |
| Register one SAE on its KME | `PUT https://{K}/restconf/data/qln:sae={sae_id}` | `sae_id`, `node_id`, `peer_sae_id`, `peer_kme_id` |
| Name one neighbor KME | `PUT https://{K}/restconf/data/qln:neighbor={peer_kme_id}` | `peer_kme_id`, `address`, `port`, `public_key` |
| Assign one link end | `PUT https://{N}/restconf/data/qln:link={sae_id}` | `sae_id`, `peer_sae_id`, `peer_node_id`, `peer_kme_id`, `l2_port`, `photon_port` |
| Read the SAE public key | `GET https://{N}/restconf/data/qln:link={sae_id}/public-key` | response: `sae_id`, `public_key` |
| Install the peer public key | `PUT https://{N}/restconf/data/qln:link={sae_id}/peer-public-key` | `peer_sae_id`, `public_key` |
| Install a certificate | `PUT https://{N}/restconf/data/qln:certificate={subject_id}` or the same path on `{K}` | `subject_id`, `certificate` |
| Read one SAE on its node | `GET https://{N}/restconf/data/qln:link={sae_id}/status` | `sae_id`, `node`, `link`, `peer`, `kme` (each `up` or `down`), `stored_key_count` (0 to 4), `enc` (`active`, `expired`, or `none`), `standby` (`ready` or `empty`). No key id |
| Set the switch interval | `PUT https://{N}/restconf/data/qln:key-switch` | `switch_seconds`, an integer from 5 to 7200. The same value is written to every node |
| Read a KME | `GET https://{K}/restconf/data/qln:status` | `kme` (`up` or `down`), each neighbor (`peer_kme_id`, `link`, `peer`), each SAE (`sae_id`, `stored_key_count`). No key id |
| Remove one SAE end | `DELETE https://{N}/restconf/data/qln:link={sae_id}` | no body. HTTP 204 deletes that SAE file and wipes any hold |
| Remove one SAE from its KME | `DELETE https://{K}/restconf/data/qln:sae={sae_id}` | no body. HTTP 204 drops that SAE row. Ready blocks for it are wiped |
| Remove one neighbor | `DELETE https://{K}/restconf/data/qln:neighbor={peer_kme_id}` | no body. HTTP 204 drops that neighbor and closes its confirm session |
| Remove one certificate | `DELETE https://{N}/restconf/data/qln:certificate={subject_id}` or the same path on `{K}` | no body. HTTP 204 deletes that certificate |

## What the three sessions carry

QKMS is the only writer of commission data. A node does not tell a KME which peer SAE it has, and a KME does not learn a neighbor from a ClientHello. The TLS certificate subject must already be one of the identifiers in the tables below.

### QKMS and a node

The node is the machine that holds the SAEs. One RESTCONF session carries every SAE on that node. The SAE secret stays on the node. The QKD key stays off this session.

| Direction | Information |
| --- | --- |
| QKMS to the node | `node_id`, `kme_id`, and the KME management address the SAEs use for ETSI GS QKD 014. For each SAE: `sae_id`, `peer_sae_id`, `peer_node_id`, `peer_kme_id`, L2 port, photon port, the peer ML-DSA-65 public key, the SAE certificate, and the KME certificate |
| Node to the QKMS | The SAE public key after the node generates it. Status of that SAE: node, L2 link, peer SAE, the HTTPS session to its own KME, `stored_key_count`, `enc`, and `standby` |
| QKMS to every node | `switch_seconds`, the interval before a standby AES-256 key becomes the active key |

A body on this session that contains a 32-byte key or a `key_ID` is HTTP 400. The node does not send photon bytes, HINT, or application plaintext to the QKMS.

### QKMS and a KME

The KME learns its members, the SAE pairs those members serve, and the other KMEs it may open a confirm session toward. It does not learn L2 ports or photon ports. Those stay on the node.

| Direction | Information |
| --- | --- |
| QKMS to the KME | Each member `node_id`. Each SAE row: `sae_id`, `node_id`, `peer_sae_id`, `peer_kme_id`. Each neighbor: `peer_kme_id`, management address, port, and ML-DSA-65 public key. Certificates whose subjects are those SAE ids and those neighbor KME ids |
| KME to the QKMS | Whether this KME is up. For each neighbor, whether the confirm session and the peer are up. For each SAE, `stored_key_count` from 0 to 4 |

A body on this session that contains a 32-byte key, a `key_ID`, or a key hash is HTTP 400. Intra-KME pairs, such as N1–N2 on KME1, have two SAE rows and no neighbor row. The hash comparison for those pairs stays inside that KME.

Removing one SAE deletes `qln:sae={sae_id}` on its KME and `qln:link={sae_id}` on its node. The neighbor row remains while any other SAE pair still names that `peer_kme_id`. When the last such pair is gone, the QKMS deletes the neighbor.

### KME and KME

This session opens only to the address in the neighbor row, and only after that neighbor's certificate is stored. The certificate subject is `peer_kme_id`. The bytes are the methods in [standards.md](standards.md) and [network.md](network.md).

| Direction | Information |
| --- | --- |
| Either KME to the other | `GET /kmapi/versions`. The answer lists `v1` before any key method |
| Either KME to the other | CONFIRM: `key_ID` and 64 hex digits of SHA-256 of the key. CONFIRM-ACK: `key_ID` and the product status integer. No key octets |
| Origin toward the target | `POST /kmapi/v1/ext_keys` when the two applications do not share a QKD link. `key_id`, `value` (Base64 of the 32 octets), `initiator_sae_id`, `target_sae_ids`, `ack_callback_url` |
| Target toward the origin | `POST` to `ack_callback_url` with `ack_status`. A failed relay is `POST /kmapi/v1/ext_keys/void` |

This session does not carry the QKMS inventory, a node management address, an SAE secret, a photon byte, or HINT. A CONFIRM whose `key_ID` is not a block this KME holds for a SAE row that names this neighbor is dropped. A direct SAE pair never uses `ext_keys`.

## Order for one ENC link

1. The operator adds the link on the QKMS, naming the two devices and the L2 port on each.
2. If the two KMEs differ and the neighbor row is missing, the QKMS `PUT`s `qln:neighbor` on each KME with the other's address and public key, then `PUT`s that KME's certificate on the other. The confirm session may start. A ClientHello does not add a neighbor.
3. The QKMS allocates two SAE IDs. It `PUT`s `qln:sae` on each SAE's own KME, and `PUT`s the link resource on each node. The peer public key is empty at this step. The node already has its KME address from the node `PUT`.
4. Each node generates the ML-DSA-65 key for its new SAE and stores the SAE ID and the peer SAE ID. The QKMS `GET`s `public-key` from each node.
5. The QKMS stores both public keys and `PUT`s `peer-public-key` on each node.
6. Each node writes the peer public key next to the peer SAE ID. The QKMS `PUT`s the SAE certificate on that node and on its KME, and `PUT`s the KME certificate on that node. The L2 TLS session may start. The peer certificate subject must equal the SAE ID from the link resource. A handshake that omits group `X25519MLKEM768` is closed. The SAE opens HTTPS to the KME address from the node assignment, and only after both certificates are stored.

A pair of nodes with L_nm links gets L_nm of these exchanges. Each exchange allocates a new SAE ID at n and a new SAE ID at m, and names a distinct L2 port and a distinct photon port. HTTP 409 means the node or the KME has hit `QLN_MAX_NODE`, `QLN_MAX_DEGREE`, or `QLN_MAX_LINK` from [network.md](network.md). The QKMS keeps that link out of the stored table.

## Six-node management addresses

These addresses are reachability for the QKMS. The IDs remain the values in [example.md](example.md).

| Element | Management IP |
| --- | --- |
| QKMS | `10.0.0.1` |
| N1 | `10.0.1.1` |
| N2 | `10.0.1.2` |
| KME1 | `10.0.1.10` |
| N3 | `10.0.2.1` |
| N4 | `10.0.2.2` |
| KME2 | `10.0.2.10` |
| N5 | `10.0.3.1` |
| N6 | `10.0.3.2` |
| KME3 | `10.0.3.10` |

KME membership is one node per `PUT`. KME1 at `10.0.1.10` receives one for N1 and one for N2. The console then `PUT`s one link resource per directed end of each of the 15 links. The L13 request to `10.0.1.1` names S(1,3) and peer S(3,1). The matching request to `10.0.2.1` names S(3,1) and peer S(1,3).

## Checks

| ID | Setup | Result |
| --- | --- | --- |
| T17 | QKMS `PUT`s the L13 link on N1 at `https://10.0.1.1` | N1 stores peer SAE S(3,1). A later L2 ClientHello does not replace it |
| T18 | A RESTCONF body on `10.0.1.1` contains a 32-byte key | HTTP 400. The KME key table is unchanged |
| T19 | A client certificate other than the QKMS calls `PUT` on `https://10.0.1.1` | HTTP 401. N1 keeps the previous link row |
| T20 | QKMS `GET`s `public-key` from N1 and from N3 | QKMS `PUT`s each public key to the other node. The L2 handshake checks the peer certificate against that key |
| T30 | QKMS `PUT`s neighbor KME2 on KME1 with address `10.0.2.10` | KME1 opens the confirm session to that address. A ClientHello from any other subject does not create a neighbor |
| T31 | The node `PUT` for N1 names KME1 at `10.0.1.10` | S(1,3) sends deposit to `10.0.1.10`. The RESTCONF body toward the QKMS still has no key octets |
