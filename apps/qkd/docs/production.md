# Production design

This is the design of the system that is built once and shipped to many sites. The six-node pages are the conformance profile that every release must pass: a complete graph, 15 ENC links, each node of degree 5. They are not a separate product. Protocol bytes stay in [network.md](network.md), [protocol.md](protocol.md), and [qkms.md](qkms.md). Parameter names stay in [standards.md](standards.md).

## One image per role

| Image | Language | How many units run it |
| --- | --- | --- |
| `node` | C, linked with `liblightpqc.a` | One process on every node. Every SAE of that node is code in this same image |
| `kme` | C++ , linked with `liblightpqc.a` | One process on every KME |
| `qkms` | C++ backend, with the TypeScript/React console built into static files inside the image | One management server |

A unit is personalized by the records in [database.md](database.md), not by a rebuild. Two nodes in the field run the same `node` bytes. Two KMEs run the same `kme` bytes. `qkd_example` is the release harness. It is not installed on a node, a KME, or the QKMS.

Bringup runs those same three images in Docker. The six-node network is ten containers: one `qkms`, three `kme`, and six `node`. Each node container holds the SAEs of that node. The layout and the bridge addresses are in [program.md](program.md). A field unit is still one process on its own machine. Bringup is the simulation of that split.

The product profile compiled into those images is P1:

| Cap | P1 |
| --- | --- |
| `QLN_MAX_NODE` | 32 nodes on one KME |
| `QLN_MAX_DEGREE` | 16 peer nodes for one node |
| `QLN_MAX_LINK` | 4 links between one pair, the maximum L_nm |
| `QLN_MAX_SAE` | 64, which is degree times link |
| `QLN_MAX_BLOCK` | 4 blocks stored per SAE |
| `QLN_MAX_HOP` | 8 nodes on a relay path |
| `QLN_MAX_KME` | 32 KMEs on one QKMS server |
| `QLN_MAX_OPERATOR` | 16 operator certificates on one QKMS server |
| `QLN_KEY_LIFE` | 30 seconds. An unread ready block is deleted. This is not an ETSI field |
| `switch_seconds` | Operator value, 5 to 7200 seconds, shipped at 60. The ODU encryptor's own switch interval, the same value on both ends. The SAE cannot cancel a tick. The key-update process fills standby with a key both SAEs share before the tick. Outside the range is HTTP 400 |
| `QLN_SEQ_LIMIT` | 2^20 records in one TLS direction, then `KeyUpdate`. RFC 8446 allows 2^24.5 |

The conformance network has N_A = 2 and L_nm at most 1, so it fits in P1. A declaration past a cap returns HTTP 409 and is not stored. A larger cap is a new profile and a new image, not a patch on a running unit.

## Factory

1. The fixture generates the device ML-DSA-65 key on the unit and writes the `device` record. The secret stays on the unit.
2. The fixture flashes the `node` image. The public device id and the public key are printed for the operator. The secret is not printed.
3. The operator sets the management address on the unit through the local console.
4. On the QKMS console the operator enrolls that device id, the public key, and the management address. This is the only enrollment step.
5. Every later id is assigned from the console: node, KME membership, and each ENC link. The C++ backend writes them with RESTCONF, as in [qkms.md](qkms.md).

A replacement unit repeats steps 1 to 3 and receives a new device id. The operator points the existing node id at the new device from the console. SAE files that are restored keep their SAE ids. A wiped SAE file receives a new SAE id, and the peer receives a new `peer-public-key` before the L2 session starts.

## Field roles

The QKMS is the server for the site. One process listens on TCP port 443, serves the console, and opens RESTCONF to each node and each KME. The pages are Devices, Nodes, KMEs, Links, SAEs, Topology, States, Status, Server, and Factory, as in [qkms.md](qkms.md). The browser talks only to that server and presents an enrolled operator certificate. The same listener accepts the command line in [cli.md](cli.md). The console shows node, link, and peer as `up` or `down`. It has no field for a 32-byte key, a key id, or a secret.

Each KME stores blocks in memory for the nodes assigned to it. A node deposits only to its own KME. Reserve and fetch return a block once. The key bytes are wiped with `pqc_cleanse`. A restart of a KME drops the volatile blocks. The modules run a new quantum stage. Durable rows (identity, members, SAE link records) are loaded again.

Node n holds S_n SAE files, one per link. L_nm links to node m are L_nm SAE pairs, each with its own L2 port and its own photon port. They do not share a key pool.

## Release gate

A release is one version string carried by all three images and by the console bundle. The factory gate is `qkd_example` on that version: T1 through T42 in [example.md](example.md), [qkms.md](qkms.md), [supply.md](supply.md), and [protocol.md](protocol.md) print `PASS`. The laboratory catalog of one thousand tests is [tests.md](tests.md). A failed test stops the release. The harness compares keys inside the process and does not print them.

Logs on a shipped unit may contain a SAE id, a KME id, a key id UUID, and a status code. They must not contain key octets or an ML-DSA secret. Fault transitions are the state machines in [states.md](states.md). One SAE returning to `armed` leaves the other SAEs of that node in place. The SAE HTTPS client and the L2 TLS stack are separate from the photon path.

## Boundaries

Every classical connection requires TLS 1.3 combined with PQC: group `X25519MLKEM768` (RFC 10024) and ML-DSA-65 certificates (RFC 9881) on both sides. A handshake that omits that group is closed. SAE-to-KME is the ETSI GS QKD 014 HTTPS API. QKMS-to-node and QKMS-to-KME are RESTCONF. SAE-to-SAE is that TLS handshake on the L2 pipe. KME-to-KME is HTTPS under the same rule, as ETSI GS QKD 020 clause 4.3 requires TLS 1.3. The details are in [standards.md](standards.md).

The photon path in the P1 image is the model in [sim.md](sim.md). A later optical module replaces that model behind the same HTTPS deposit into the KME. This image does not claim a certified FIPS module, and the host tests do not run Shor's algorithm or Grover's algorithm.
