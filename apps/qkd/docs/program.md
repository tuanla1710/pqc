# Program

Design of the programs in the production images of [production.md](production.md), and of the harness that runs the six-node example in [example.md](example.md). This file specifies the pieces and the order they run. It adds no source files.

The node and each SAE are C and link `liblightpqc.a`. The KME backend and the QKMS backend are C++ and link the same C library. A link is one SAE pair from the commission file. The bytes between those two SAEs travel on the L2 pipe of that same link. The pipe carries TLS 1.3 records under the PQC rule in [standards.md](standards.md). The photon device is a second pipe and carries only the photon frame.

## Languages

| Program | Language | Runs on |
| --- | --- | --- |
| `qkms` | C++ backend. The operator console is TypeScript with React | The management server |
| `kme` | C++ | One process per KME |
| `node` | C | One process per node. The SAEs of that node are C code in the same program |
| `qkd_example` | C++ harness linking the C node library and the C++ KME and QKMS libraries | The test host |

The web UI is the operator console on the QKMS. The browser talks only to the QKMS backend. The backend writes declarations to a node or a KME with RESTCONF, as in [qkms.md](qkms.md). A page does not open a session to a node, and it does not display a 32-byte key.

## Pieces

| Piece | Language | Owns | Calls |
| --- | --- | --- | --- |
| `qln_id`, `qln_pipe`, `qln_session`, `qln_photon`, `qln_commission` | C | Ids, L2 pipes, the TLS session on that pipe, the photon model, the node store | `liblightpqc.a` for ML-KEM-768 and ML-DSA-65 |
| SAE code inside `node` | C | One SAE file, the L2 session, the hold slot | the C pieces above |
| `kme` | C++ | Member list, neighbor KMEs, the volatile key table, the HTTPS server for its SAEs, relay | `liblightpqc.a` for ML-KEM-768 and ML-DSA-65, and for the KME-to-KME session |
| `qkms` | C++ | The site server. One process loads the inventory, listens on TCP 443 for the console and `/api/v1`, and is the RESTCONF client toward each node and each KME | `liblightpqc.a` for ML-KEM-768 and ML-DSA-65 on that TLS session |
| `apps/qkd/web` | TypeScript, React | Operator pages for devices, nodes, KMEs, links, and status | The C++ backend over the operator console only |
| `qkd_example` | C++ | The six-node run and T1 through T42 | the C node library and the C++ KME and QKMS libraries |

`qln_pipe` is the byte stream of one L2 link. In the factory harness every pipe is memory inside one process. In bringup the same bytes cross the bridge between the two node containers. A later board build swaps the pipe for a UART that delivers the same byte stream. The TLS records are the bytes on that stream. The pipe has a name in the commission file, such as `pipe:L13`. That name is how the process finds the device. It is not a field inside the TLS handshake or the confirm JSON.

The QKMS reachability of a node is its management IP. That address is the RESTCONF server. It is not written into a SAE ID. The requests are specified in [qkms.md](qkms.md). `qkd_example` runs those requests on loopback before T1, from the QKMS table to each node.

## Commission row

One row per SAE:

```
sae_id || node_id || kme_id || peer_sae_id || peer_node_id || peer_kme_id || peer_pub || pipe_name
```

`peer_pub` is the ML-DSA-65 public key of the peer SAE, 1952 bytes. `pipe_name` selects the L2 device. Each of the 15 links has one pipe, named `pipe:Lnm`. S(1,3) and S(3,1) share `pipe:L13`. The three KME pairs share `pipe:K12`, `pipe:K13`, and `pipe:K23`.

The photon device of a link is a different name, `photon:L13`. Only `qln_photon` reads and writes it.

## Session on an L2 pipe

The lower 16-byte id is the TLS client. The higher id is the TLS server. Both sides require TLS 1.3, group `X25519MLKEM768`, and an ML-DSA-65 certificate whose subject is the commissioned peer. A handshake that fails those checks closes before any quantum-stage byte, HINT, or application plaintext. Those bodies are TLS application data, as in [network.md](network.md).

Pairs that open a session in the example:

| Pipe | Ends | DATA bodies |
| --- | --- | --- |
| `pipe:Lnm` for each n < m | S(n,m) and S(m,n) | BASES, SAMPLE, PARITY, FINISH, ABORT, HINT, application `0x41` |
| `pipe:K12` | KME1 and KME2 | HTTPS confirm for links whose ends sit on those two KMEs |
| `pipe:K13` | KME1 and KME3 | HTTPS confirm for L15, L16, L25, and L26 |
| `pipe:K23` | KME2 and KME3 | HTTPS confirm for L35, L36, L45, and L46 |

A shipped site runs the `node` image and the `kme` image as separate processes. The SAE is an HTTPS client and the KME is the HTTPS server. The TLS profile is the one in [standards.md](standards.md). The KME still accepts a call only when the certificate SAE ID is one of its members.

## Bringup

Bringup is the six-node network running as separate containers. It is not the factory harness. `qkd_example` still runs T1 through T42 inside one process, with a virtual clock. Bringup starts the three images, one container per unit.

| Container | Image | What runs inside | Address |
| --- | --- | --- | --- |
| `qkms` | `qkms` | The QKMS process, the console, and the CLI | `10.0.0.1` |
| `kme1` | `kme` | KME1 | `10.0.1.10` |
| `kme2` | `kme` | KME2 | `10.0.2.10` |
| `kme3` | `kme` | KME3 | `10.0.3.10` |
| `n1` | `node` | N1 and its five SAEs | `10.0.1.1` |
| `n2` | `node` | N2 and its five SAEs | `10.0.1.2` |
| `n3` | `node` | N3 and its five SAEs | `10.0.2.1` |
| `n4` | `node` | N4 and its five SAEs | `10.0.2.2` |
| `n5` | `node` | N5 and its five SAEs | `10.0.3.1` |
| `n6` | `node` | N6 and its five SAEs | `10.0.3.2` |

Ten containers. The same `node` image is started six times. The same `kme` image is started three times. The container name and the management address select the unit. A SAE is not its own container.

Each node container has one link to every other node container. That is degree 5 and fifteen links. Each link has two ends, and each end is one SAE inside the `node` process of that container. N1, in container `n1`, holds these five SAEs:

| Link | Peer container | SAE inside `n1` | SAE inside the peer |
| --- | --- | --- | --- |
| L12 | `n2` | S(1,2) | S(2,1) |
| L13 | `n3` | S(1,3) | S(3,1) |
| L14 | `n4` | S(1,4) | S(4,1) |
| L15 | `n5` | S(1,5) | S(5,1) |
| L16 | `n6` | S(1,6) | S(6,1) |

N2 through N6 follow the same rule. The SAE that faces a peer lives only in its own node container. S(1,3) is in `n1`. S(3,1) is in `n3`. Those two SAEs share `pipe:L13` across the bridge. S(1,3) calls KME1 in `kme1`. S(3,1) calls KME2 in `kme2`. Neither SAE calls the other node's KME.

The ten containers share one bridge. Each address above is that container's address on the bridge. RESTCONF, SAE-to-KME HTTPS, and KME-to-KME HTTPS use those addresses. The TLS rule is unchanged. A container does not read another container's RAM. `active`, `standby`, and the KME block table stay in the RAM of the process in that container.

The L2 pipe and the photon pipe are connections between the two node containers of that link. They carry the same TLS records and the same photon frames as [network.md](network.md) and [sim.md](sim.md). They are not a memory buffer shared by two containers. The photon path is still the classical model. On this bridge it is TCP and it does not leave the bridge. A real optical channel between QKD modules, and the reason the photon bytes stay out of the OTU, are in [sim.md](sim.md).

Each container has its own durable file. No volume is mounted into two of these containers. The QKMS listener on the host is `127.0.0.1:443` only. Node and KME addresses are not published on `0.0.0.0`.

Bringup uses the host clock. It does not use the harness virtual clock. Stopping one container is that unit down. The other nine keep the RAM they already hold.

## Photon step

`qln_photon` follows [sim.md](sim.md) on `photon:Lnm` for each of the 15 links. Output of a passing link is one `key_id` and one 32-byte key, identical at both ends. `intercept-resend` is a flag on that photon pipe. A passing result is the deposit POST from the local SAE to its KME. CONFIRM then runs as JSON on the HTTPS session between the two KMEs. The TLS handshake on that session is the same PQC rule.

## Key table

Each KME has a static table of `QLN_MAX_NODE` nodes, `QLN_MAX_SAE` SAE rows on each node, and `QLN_MAX_BLOCK` blocks on each SAE. In this example those maxima are large enough for N_A = 2, degree 5, and L_nm = 1 on every pair. A row stores `sae_id`, `peer_sae_id`, `key_id`, the 32-byte key, the state, and the deadline. Reserve from S1 searches only S1's rows. Wipe uses `pqc_cleanse` when the row returns to empty. The virtual clock is an integer the test sets. The program does not sleep.

## Relay

`qln_relay` can still run the path N1, N3, N5 on the hop SAEs of L13 and L35, using `POST /kmapi/v1/ext_keys`. The direct SAE pair of L15 is a different pool and stays ready. N1 to N6 uses the direct pipe `pipe:L16` and sends no `ext_keys` request.

## Run order

`qkd_example` with no arguments runs T1 through T42 from [example.md](example.md), each from a fresh commission and a clock at 0.

1. Build IDs and rows. T1 checks the text form.
2. T2 tries to deposit the block of S(3,1) into KME1.
3. T3 offers a TLS certificate whose subject is not S(3,1) on `pipe:L13` and checks the stored peer id is unchanged.
4. T4 and T5 check pools on one KME.
5. T6 runs all fifteen photon pipes in `noise`, then deposit, CONFIRM, reserve, HINT, fetch.
6. T7 sets `intercept-resend` on `photon:L13` only.
7. T8 flips one key bit before CONFIRM.
8. T9 fetches twice. T10 moves the clock to 31 seconds.
9. T11 puts an L13 CONFIRM body on `pipe:K23`.
10. T12 and T13 relay. T14 asks N1 for N6.
11. T15 opens the TLS session on `pipe:L13`, checks the peer certificate subject and group `X25519MLKEM768`, and sends `temp=23.5C`. T16 repeats it with a certificate subject that is not the commissioned peer.
12. T17 through T20 run the QKMS RESTCONF requests in [qkms.md](qkms.md) before the L2 checks that depend on the peer id.
13. T21 through T23 run the refill cycle in [supply.md](supply.md).
14. T24 through T26 run the record-sequence rotation in [protocol.md](protocol.md).
15. T27 through T29 run the last-installed-key cases in [supply.md](supply.md).
16. T30 and T31 check the neighbor address on the KME and the KME address on the node, as in [qkms.md](qkms.md).
17. T32 through T42 run the key update in [supply.md](supply.md): the encryptor tick, a failed or late KME request, a missed uuid exchange, a node restart, a short key body, and a second Get key while one is outstanding.

A passing test prints `PASS` and the test id. A failing test prints `FAIL`, the test id, and the status code, then the process returns that status. The 32-byte key is compared inside the process and is not printed.

## Later files

The build order is [implementation.md](implementation.md). When this design is implemented, the sources are:

```
apps/qkd/Makefile
apps/qkd/scripts/build.sh
apps/qkd/include/qln.h
apps/qkd/include/qln_version.h
apps/qkd/src/node/qln_version.c
apps/qkd/src/node/qln_id.c
apps/qkd/src/node/qln_commission.c
apps/qkd/src/node/qln_pipe.c
apps/qkd/src/node/qln_session.c
apps/qkd/src/node/qln_photon.c
apps/qkd/src/node/qln_sae.c
apps/qkd/src/node/node.c
apps/qkd/src/kme/kme.cpp
apps/qkd/src/kme/relay.cpp
apps/qkd/src/qkms/qkms.cpp
apps/qkd/src/qkd_example.cpp
apps/qkd/web/console/     TypeScript and React, built to static files
apps/qkd/web/guide/       operator reading pages
```

`node` is C. `kme` and `qkms` are C++. `qkd_example.cpp` links the C node objects, the C++ KME and QKMS objects, and `liblightpqc.a`. The photon model uses caller-owned buffers. The TLS stacks allocate their own buffers. SHA-256 for CONFIRM uses `pqc_sha256` and `pqc_hkdf_sha256`, exported from `src/sym.c`. `apps/qkd/scripts/build.sh` builds the three images and the harness. A module that still belongs to a later phase returns `QLN_ERR_PHASE`.
