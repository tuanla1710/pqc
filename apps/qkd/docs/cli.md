# QKMS command line

The command line does every operator action the console does. The pages and the calls are in [qkms.md](qkms.md). This file adds no source.

The style is Cisco IOS: a prompt per mode, `?` for the commands of that mode, a unique prefix in place of the full word, `no` to remove, and `show` to read. An accepted command is written to the inventory file before the prompt returns. There is no second startup file and no password.

## Where the session runs

The local console of the QKMS unit is open before the listener. It is the setup mode below. That is how the listen address and the first operator public key are entered.

After TCP 443 is up, a remote session is the same command line on that TLS listener. The handshake is TLS 1.3, group `X25519MLKEM768`, and ML-DSA-65 certificates. The client certificate subject must be an enrolled operator id. A handshake that fails closes before a prompt. The browser and this session share the listener. Neither one opens RESTCONF to a node or a KME.

A command that would store a 32-byte key, a key id, or a secret is rejected. `show` output does not print key octets, a key id, or an ML-DSA secret. A public key is reported as `enrolled`.

## Modes

| Prompt | Mode | How to enter | How to leave |
| --- | --- | --- | --- |
| `qkms>` | User EXEC | Session start | `logout` |
| `qkms#` | Privileged EXEC | `enable` | `disable` or `logout` |
| `qkms(config)#` | Global configuration | `configure terminal` | `end` or `exit` |
| `qkms(config-device)#` | Device | `device <id>` | `exit` |
| `qkms(config-node)#` | Node | `node <id>` | `exit` |
| `qkms(config-kme)#` | KME | `kme <id>` | `exit` |
| `qkms(config-link)#` | Link and its SAE pair | `link <name>` | `exit` |
| `qkms(config-operator)#` | Operator | `operator <id>` | `exit` |
| `qkms(setup)#` | Local setup, before the listener | Power-on, listener not bound | `end` |

`exit` climbs one mode. `end` returns to privileged EXEC from any configuration mode. From configuration mode, `do` runs one privileged `show` without leaving the mode. A word may be shortened to a unique prefix: `conf t`, `sh run`, `sh stat`.

## User EXEC

```
qkms> ?
  enable   Enter privileged mode
  logout   Close this session
  show     version, server
```

`show version` and `show server` are the Overview and Server reads that do not change the site.

## Privileged EXEC

```
qkms# ?
  configure   Enter configuration mode
  disable     Return to user EXEC
  logout      Close this session
  ping        Management address reachability
  reload      Restart this QKMS process
  show        Running configuration and live state
```

| Command | Console page |
| --- | --- |
| `show version` | Overview. Image name, profile P1, `qkms_id` |
| `show server` | Server. Listen address, operator count, inventory counts, node up or down |
| `show caps` | Overview profile table. Each cap and the configured count |
| `show running-config` | The inventory, in the stanzas below |
| `show devices` | Devices table |
| `show nodes` | Nodes table |
| `show kmes` | KMEs table |
| `show links` | Links table, including both SAE ids |
| `show saes` | SAEs table |
| `show topology` | Topology. One row per ENC link, same KME or cross KME |
| `show neighbors` | One row per node: degree, KME, peer nodes |
| `show status` | Status. Node, link, peer, the SAE session to its KME, and photon, each up or down, plus `stored_key_count`, `enc` (`active`, `expired`, or `none`), and standby `ready` or `empty`. KME rows show each neighbor |
| `key-switch <seconds>` | Global configuration. Stores `switch_seconds` and pushes it to every node. 5 to 7200. Any other value prints an error and leaves the stored value |
| `show status link <name>` | One status row |
| `show sae <sae-id>` | States. Commission state, node, link, peer, `stored_key_count`, installed present or absent, and the write sequence of each direction against `QLN_SEQ_LIMIT`. No key octets |
| `show node <node-id>` | Node commission state and management session |
| `show kme <kme-id>` | KME session, each neighbor link, each neighbor peer |
| `show operators` | Operator ids. Public keys print as `enrolled` |
| `ping <management-ip>` | One reachability check on the management network. No inventory change |
| `reload` | Asks `Proceed with reload? [confirm]`. The process loads the inventory again and marks every peer down until the handshake succeeds |

`show sae` reports the live name from [states.md](states.md): `named`, `keyed`, `armed`, or a run state. It does not print the transition essay.

## Global configuration

```
qkms(config)# ?
  device      Enroll or edit a factory device
  end         Return to privileged EXEC
  exit        Return to privileged EXEC
  kme         Name a KME or edit its members
  link        Add or edit one ENC link and its SAE pair
  no          Remove an operator, device, node, kme, link, or sae
  node        Assign a node id
  operator    Enroll a further operator public key
  key-switch  Seconds before standby becomes the active AES-256 key
```

| Command | When it is stored |
| --- | --- |
| `no operator <id>` | Removes that operator. The last enrolled operator cannot be removed |
| `no device <id>` | Removes the device row. Refused while a node still names it |
| `no node <id>` | Removes the assignment. Refused while a SAE still names it |
| `no kme <id>` | Removes the KME. Refused while a member or a link still names it |
| `no link <name>` | Deletes both SAE ends. Same work as `DELETE /api/v1/saes/{sae_id}` |
| `no sae <sae-id>` | Same delete, named from either SAE id of the pair |
| `no member <node-id>` | Used inside KME mode. One member DELETE |

A refused `no` prints an error and leaves the stanza in place.

## Device mode

Matches Devices. Stores one inventory row. No RESTCONF call yet.

```
qkms(config)# device d:0001.00000001.a50000000001
qkms(config-device)# ?
  exit                  Leave device mode
  management-address    IPv4 address of this unit
  public-key            Base64 of the 1952-octet ML-DSA-65 public key
```

```
qkms(config-device)# management-address 10.0.1.1
qkms(config-device)# public-key <base64>
qkms(config-device)# exit
```

The secret is not a command. `show devices` prints `public-key enrolled`.

## Node mode

Matches Nodes. When both `device` and `kme` are set, the server stores the assignment and sends `PUT https://{node}/restconf/data/qln:node`.

```
qkms(config)# node n:0001.00000001.a10000000001
qkms(config-node)# device d:0001.00000001.a50000000001
qkms(config-node)# kme k:0001.00000001.c0ffee000001
qkms(config-node)# exit
```

Changing `device` on an existing node is the replacement step on Factory. SAE ids that are still in the inventory stay. A missing SAE file is a new SAE id, allocated by `link`, and the peer public key is written again before L2 comes up.

## KME mode

Matches KMEs. `management-address` stores the KME listen address. Each `member` line is one `PUT` of `qln:member={node_id}`.

```
qkms(config)# kme k:0001.00000001.c0ffee000001
qkms(config-kme)# management-address 10.0.1.10
qkms(config-kme)# member n:0001.00000001.a10000000001
qkms(config-kme)# member n:0001.00000002.a10000000002
qkms(config-kme)# no member n:0001.00000002.a10000000002
qkms(config-kme)# exit
```

## Link mode

Matches Links and the Add action on SAEs. The operator does not type the SAE ids. On `exit`, if the four fields are set, the server allocates the pair and runs the RESTCONF steps in [qkms.md](qkms.md): link `PUT` on each node, `GET` of each public key, `PUT` of each peer public key, then the certificates. The allocated ids appear in `show running-config` after that succeeds.

```
qkms(config)# link L13
qkms(config-link)# ?
  exit            Leave link mode and apply
  l2-port         L2 port name on the first node
  node            First node id
  peer-l2-port    L2 port name on the peer node
  peer-node       Peer node id
  peer-photon-port Photon port name on the peer node
  photon-port     Photon port name on the first node
```

```
qkms(config-link)# node n:0001.00000001.a10000000001
qkms(config-link)# peer-node n:0001.00000003.a10000000003
qkms(config-link)# l2-port pipe:L13
qkms(config-link)# photon-port photon:L13
qkms(config-link)# peer-l2-port pipe:L13
qkms(config-link)# peer-photon-port photon:L13
qkms(config-link)# exit
```

`no link L13` and `no sae s:0001.00000001.0003.b101030000` are the Remove action. Both SAE files are deleted, any hold is wiped, and the node stays assigned. Other SAE pairs stay. If either management session is down, the command fails and both rows stay.

## Operator mode

Matches Server, Enroll another operator. The workstation keeps the secret.

```
qkms(config)# operator o:0001.00000002.a60000000002
qkms(config-operator)# public-key <base64>
qkms(config-operator)# exit
```

The server stores the public key and signs the certificate. A 17th operator is refused.

## Setup mode

Matches the factory steps for the QKMS unit itself. This prompt exists only on the local console, and only while the listener is not bound.

```
qkms(setup)# listen-address 10.0.0.1
qkms(setup)# operator o:0001.00000001.a60000000001
qkms(setup-operator)# public-key <base64>
qkms(setup-operator)# exit
qkms(setup)# end
```

`end` binds TCP 443. Further operators use privileged configuration.

## Running configuration

`show running-config` prints the inventory. Comments start with `!`. The SAE ids in a link stanza are the ones the server allocated.

```
!
version P1
listen-address 10.0.0.1
!
operator o:0001.00000001.a60000000001
 public-key enrolled
!
device d:0001.00000001.a50000000001
 management-address 10.0.1.1
 public-key enrolled
!
kme k:0001.00000001.c0ffee000001
 management-address 10.0.1.10
 member n:0001.00000001.a10000000001
 member n:0001.00000002.a10000000002
!
node n:0001.00000001.a10000000001
 device d:0001.00000001.a50000000001
 kme k:0001.00000001.c0ffee000001
!
link L13
 node n:0001.00000001.a10000000001
 peer-node n:0001.00000003.a10000000003
 l2-port pipe:L13
 photon-port photon:L13
 peer-l2-port pipe:L13
 peer-photon-port photon:L13
 sae s:0001.00000001.0003.b101030000
 peer-sae s:0001.00000003.0001.b103010000
!
```

The other fourteen conformance links use the same stanza. `show status` is not part of the configuration. Up and down are live.

## Show status

```
qkms# show status
Link  Ends   Node  Link  Peer  Photon  Pool  Enc      Standby
L12   N1-N2  up    up    up    up      1     active   empty
L13   N1-N3  up    up    up    up      4     active   ready
L15   N1-N5  up    up    up    down    0     expired  empty
L25   N2-N5  up    down  down  down    0     none     empty

qkms# show kme k:0001.00000001.c0ffee000001
Node  up
Link  KME2 up
Peer  KME2 up
Link  KME3 up
Peer  KME3 up

qkms# show server
Image    qkms
Profile  P1
Id       q:0001.00000001.a40000000001
Listen   10.0.0.1:443
Node     up
KMEs     3
Nodes    6
Links    15
```

## Errors

The command is not stored when the server rejects it. The prompt returns one line.

| Condition | Line |
| --- | --- |
| Unknown word | `% Invalid input detected at '^' marker.` |
| Ambiguous prefix | `% Ambiguous command.` |
| Missing argument | `% Incomplete command.` |
| Cap exceeded, HTTP 409 | `% QKMS-3-CAP: command exceeds a P1 cap. Nothing stored.` |
| Peer management session down, HTTP 503 | `% QKMS-3-PEERDOWN: management session down. Inventory unchanged.` |
| Operator certificate not enrolled | The TLS session closes. There is no prompt |
| Body would carry a 32-byte key | `% QKMS-3-KEY: key material is not a command.` |
| `no` refused because another row still names it | `% QKMS-3-INUSE: remove the dependent row first.` |

A link or a peer that is down does not by itself fail `show`. The row prints `down`.
