# QKD key delivery

The production design is [production.md](production.md). One `node` image, one `kme` image, and one `qkms` image are built and shipped. The six-node network is the conformance profile those images must pass.

KME A manages N_A nodes. Node n and node m may have L_nm ENC links. Each of those links is one SAE pair and does not share keys with the others. The six-node page is the complete graph on those nodes: every N_A is 2 and every L_nm for n ≠ m is 1. The network design is [network.md](network.md). The session on one SAE pair is [protocol.md](protocol.md). A six-node example, three KMEs with two nodes each, plus the simulation and the factory gate T1 through T31, is [example.md](example.md). The laboratory catalog of one thousand tests is [tests.md](tests.md). The program that runs that example is specified in [program.md](program.md). The build order, phase by phase, is [implementation.md](implementation.md). A QKMS server assigns node, KME, and SAE identifiers over RESTCONF on each management IP. TLS on that connection uses the PQC profile in [standards.md](standards.md). The operations are specified in [qkms.md](qkms.md). The Cisco-style command line for those operations is [cli.md](cli.md). The QKMS backend and the KME backend are C++. The QKMS operator console is TypeScript with React. Each node and its SAEs are C. Each node, each KME, and each SAE keeps the records in [database.md](database.md). The node machine and the per-SAE machine, including every fault transition, are in [states.md](states.md). The periodic refill of each SAE key pool is in [supply.md](supply.md). Parameter names and the IETF documents they follow are listed in [standards.md](standards.md).

The smallest deployment is still two stations. Node A in the session document is the SAE at the first station. Node B is the SAE at the second station. The two servers are different machines.

Server A sits with node A and answers only node A. Server B sits with node B and answers only node B. Neither server hands a key to the other site's node. After the QKD modules finish, each module deposits its key block into its own server. The servers compare a hash of that block. Node A then reads the key from server A, and node B reads the same key from server B.

The key bytes do not travel on the link between the servers, and they do not travel on the link from A to B. A tells B only the key identifier.

This tree does not emit or detect photons. Sifting, error correction, and privacy amplification belong to the QKD modules. The byte protocol in [protocol.md](protocol.md) starts when those modules already hold a finished key block. A classical model of that quantum stage, used to exercise both servers, is specified in [sim.md](sim.md).

Every classical connection is TLS 1.3 combined with PQC, as required in [standards.md](standards.md): group `X25519MLKEM768` and ML-DSA-65 certificates. The certificate subject is the peer commissioned by the QKMS. A handshake that omits that group is closed. This session does not replace the quantum exchange.

An SAE exchanges key-delivery messages with its own KME over HTTPS on that same TLS profile. Two SAEs of one link run the same TLS handshake on the L2 pipe. Two KMEs run it as HTTPS.
