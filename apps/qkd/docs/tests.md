# Test catalog

One thousand tests for the three images. The factory release gate remains T1 through T31 in [example.md](example.md). Those thirty-one rows are TC-0001 through TC-0031 here. A factory build runs that gate. A laboratory run uses the full catalog.

An accredited laboratory issues an international certificate against the scheme it was asked to evaluate. This catalog is the list that laboratory is given. Completing the list is the evidence. The certificate is the laboratory's document.

What the catalog covers:

| Concern | Where it is tested |
| --- | --- |
| Classical channels resist a cryptographically relevant quantum computer by requiring TLS 1.3, group X25519MLKEM768 (4588, RFC 10024), and ML-DSA-65 certificates (RFC 9881) | PQC TLS, and the same faults on every link and every management session |
| ETSI GS QKD 014 V1.1.1 clause 5 and clause 6 message bodies, status codes, and the Key IDs object used as HINT | ETSI 014 sections and the per-link rows |
| ETSI GS QKD 020 V1.1.1 ext_keys, ack, void, and versions. Field name key_id. CONFIRM stays the product hash and is not ext_keys | KME to KME |
| ETSI GS QKD 015 transport: RESTCONF over HTTPS. The JSON tree is this product's tree | QKMS commission |
| ITU-T Y.3803 life-cycle record without key octets. The KME deletes on read. The SAE keeps the last installed key | Supply and last key, Evidence |
| Mass production: caps, restart, isolation, logs, repeatability of the factory gate | Production rows |

Limits of this catalog, stated so a laboratory does not read them as claims:

- The photon rows exercise the classical model in [sim.md](sim.md). They do not measure a quantum channel.
- liblightpqc size and failure rows check this tree. They are not a CMVP certificate, and this build is not a certified FIPS module.
- ETSI GS QKD 014 allows TLS 1.2. Rows that close a TLS 1.2 handshake are this product's profile.
- The CertificateVerify scheme mldsa65 (0x0905) is draft-ietf-tls-mldsa-06. It was not a finished RFC on 14 December 2026.
- Carrying this product's JSON over RESTCONF is not a claim that the tree is the YANG module published with GS QKD 015.
- ETSI GS QKD 020 clause 4.4 describes ext_keys for two KMEs at one site. These KMEs are separate machines. The JSON is the clause 6 object.

Levels: Gate (the factory subset), Basic, Intermediate, Advanced, Production.

A passing row prints PASS and the id. A failing row prints FAIL, the id, and the status. Key octets are compared inside the process and are not printed.

## Factory gate

| ID | Level | Setup | Result |
| --- | --- | --- | --- |
| TC-0001 | Gate | T1. Pack every commissioned id and one key_ID | Kind, network, number, and tag match the text form. key_ID is a version-4 UUID: octet 6 high nibble is 4, octet 8 high bits are 10 |
| TC-0002 | Gate | T2. Deposit the block of S(3,1) to KME1 | KME1 returns HTTP 401 and stores nothing. KME2 accepts the same deposit from its own SAE |
| TC-0003 | Gate | T3. L2 certificate subject is not S(3,1) on the pipe of S(1,3) | The handshake closes. The stored peer remains S(3,1) |
| TC-0004 | Gate | T4. S(2,4) has a ready block. S(1,3) calls Get key | HTTP 503, message no key available for this slave SAE. The S(2,4) block stays ready |
| TC-0005 | Gate | T5. Ready blocks on S(3,1) and S(3,5). Reserve S(3,1), then S(3,5) | The first key is the L13 block. The second is the L35 block. The two keys differ |
| TC-0006 | Gate | T6. Photon model noise on all 15 links, then deposit, confirm, reserve, HINT, fetch | Each pair holds equal keys. Each KME copy is gone. CONFIRM carries no key octets. L12 is confirmed inside KME1 |
| TC-0007 | Gate | T7. Intercept-resend on L13 only | L13 aborts. KME1 and KME2 store no L13 block. L16 still completes |
| TC-0008 | Gate | T8. Flip one bit of the S(3,1) key after deposit and before CONFIRM | Both KMEs delete that key_ID. Get key returns HTTP 503 with message no key available for this slave SAE |
| TC-0009 | Gate | T9. After a completed L13 fetch, fetch the same key_ID again | HTTP 400, message one or more keys specified are not found on KME. No key is returned |
| TC-0010 | Gate | T10. Clock advances 31 seconds after ready, with no fetch | Both KMEs delete the block |
| TC-0011 | Gate | T11. CONFIRM for L13 arrives on the KME2-KME3 session | Dropped. The L13 rows stay unconfirmed |
| TC-0012 | Gate | T12. Relay N1 to N5 on L13 and L35 while L15 is ready | The keys match. KME2 has deleted the hop blocks. The L15 block is still ready. ext_keys value is the key, not a private blob name |
| TC-0013 | Gate | T13. Relay N2 to N6 on L24 and L46 while L26 is ready | The keys match. The direct L26 block is still ready |
| TC-0014 | Gate | T14. Reserve direct S(1,6) | N1 and N6 hold equal keys from L16. No ext_keys request is sent |
| TC-0015 | Gate | T15. TLS on L13, subject S(3,1), group X25519MLKEM768, payload temp=23.5C | N3 opens the plaintext. The record key is the TLS traffic key. The payload cipher is the installed key |
| TC-0016 | Gate | T16. Same L2 session with certificate subject S2 | The handshake closes. The plaintext is not delivered |
| TC-0017 | Gate | T17. QKMS PUTs the L13 link on N1 | N1 stores peer S(3,1). A later ClientHello does not replace it |
| TC-0018 | Gate | T18. A RESTCONF body carries a 32-byte key | HTTP 400. The KME table is unchanged |
| TC-0019 | Gate | T19. The client certificate is not the QKMS | HTTP 401. N1 keeps the previous link row |
| TC-0020 | Gate | T20. Both ends return public-key | Each node receives the peer public key in peer-public-key. The L2 handshake checks the certificate against that key |
| TC-0021 | Gate | T21. L13 ready, clock at 31 seconds, no Get key | Both KMEs delete the block. Get status returns stored_key_count 0 and the SAE starts a new photon run |
| TC-0022 | Gate | T22. Four ready blocks for S(1,3) | stored_key_count is 4. No fifth run. A fifth deposit is HTTP 409 |
| TC-0023 | Gate | T23. L25 peer down, L12 up | L25 does not start a run. L12 refills when its count drops |
| TC-0024 | Gate | T24. L13 write sequence is QLN_SEQ_LIMIT minus 1 | The next record is held, KeyUpdate runs, and the record is delivered under the new write key. Old traffic keys are wiped. stored_key_count is unchanged |
| TC-0025 | Gate | T25. The peer does not answer KeyUpdate within 30 seconds | The session closes. The queued plaintext is not sent. S(1,2) on the same node stays up |
| TC-0026 | Gate | T26. A write at QLN_SEQ_LIMIT without KeyUpdate | The record is not sent |
| TC-0027 | Gate | T27. Both ends of L13 have the installed key. KME1 and KME2 stop | A payload still encrypts under that key. No Get key is sent |
| TC-0028 | Gate | T28. That outage continues and the payload sequence reaches QLN_SEQ_LIMIT | The next payload is not encrypted. The installed key is kept. S(1,2) still encrypts |
| TC-0029 | Gate | T29. Only one SAE has read the block when its KME stops. Clock advances 31 seconds | The hold is wiped. No payload is sent |
| TC-0030 | Gate | T30. QKMS names KME2 as a neighbor of KME1 at 10.0.2.10 | The confirm session uses that address. Another certificate subject does not become a neighbor |
| TC-0031 | Gate | T31. N1 assignment names KME1 at 10.0.1.10 | Deposit from S(1,3) goes to that address. The QKMS RESTCONF body has no key octets |

## Identity

| ID | Level | Setup | Result |
| --- | --- | --- | --- |
| TC-0032 | Basic | Pack one KME id with kind 0xA0 | The text form starts with k: and the 16 octets round-trip. Nothing in the id is an IP, a MAC, a port, or a key |
| TC-0033 | Basic | Pack one node id with kind 0xA1 | The text form starts with n: and the 16 octets round-trip. Nothing in the id is an IP, a MAC, a port, or a key |
| TC-0034 | Basic | Pack one SAE id with kind 0xA2 | The text form starts with s: and the 16 octets round-trip. Nothing in the id is an IP, a MAC, a port, or a key |
| TC-0035 | Basic | Pack one app id with kind 0xA3 | The text form starts with a: and the 16 octets round-trip. Nothing in the id is an IP, a MAC, a port, or a key |
| TC-0036 | Basic | Pack one QKMS id with kind 0xA4 | The text form starts with q: and the 16 octets round-trip. Nothing in the id is an IP, a MAC, a port, or a key |
| TC-0037 | Basic | Pack one device id with kind 0xA5 | The text form starts with d: and the 16 octets round-trip. Nothing in the id is an IP, a MAC, a port, or a key |
| TC-0038 | Basic | Pack one operator id with kind 0xA6 | The text form starts with o: and the 16 octets round-trip. Nothing in the id is an IP, a MAC, a port, or a key |
| TC-0039 | Basic | Offer an identifier with kind octet 0x00 | rejected before it is stored |
| TC-0040 | Basic | Offer an identifier with kind octet 0xFF | rejected before it is stored |
| TC-0041 | Basic | Offer an identifier with 15 octets | rejected as the wrong length |
| TC-0042 | Basic | Offer an identifier with 17 octets | rejected as the wrong length |
| TC-0043 | Basic | Offer an identifier with network field not 0001 on a 0001 commission | rejected |
| TC-0044 | Basic | Offer an identifier with two SAE ids with the same 16 octets | the second write is HTTP 409 and the first row stays |
| TC-0045 | Basic | Offer an identifier with a key_ID placed in the SAE ID field of a link PUT | HTTP 400. The link row is unchanged |
| TC-0046 | Basic | Offer an identifier with a SAE ID placed in key_ID of an enc_keys response check | the harness rejects it. key_ID is a UUID string, the SAE ID is the text form |

## Key identifier

| ID | Level | Setup | Result |
| --- | --- | --- | --- |
| TC-0047 | Basic | key_ID case: high nibble of octet 6 is 4 and octet 8 high bits are 10 | leave the drawn id. Result: accepted as key_ID |
| TC-0048 | Basic | key_ID case: high nibble of octet 6 cleared to 0 | clear the version nibble. Result: rejected. It is not a version-4 UUID |
| TC-0049 | Basic | key_ID case: octet 8 high bits set to 00 | clear the variant bits. Result: rejected |
| TC-0050 | Basic | key_ID case: the 16 octets sent as raw bytes inside the JSON string | omit the 8-4-4-4-12 text. Result: HTTP 400 on enc_keys and on dec_keys |
| TC-0051 | Basic | key_ID case: uppercase hex in the UUID text | send uppercase. Result: accepted. The comparison is on the 16 octets, not on the letter case |
| TC-0052 | Basic | key_ID case: a UUID with the wrong hyphen positions | move a hyphen. Result: HTTP 400 |
| TC-0053 | Basic | key_ID case: the nil UUID | all zeros. Result: rejected |
| TC-0054 | Basic | key_ID case: the same key_ID deposited twice | repeat the POST. Result: the second deposit is HTTP 409. The first block stays |

## Primitive size

| ID | Level | Setup | Result |
| --- | --- | --- | --- |
| TC-0055 | Basic | Length of ML-KEM-768 encapsulation key | 1184 octets. a shorter buffer is rejected |
| TC-0056 | Basic | Length of ML-KEM-768 ciphertext | 1088 octets. a shorter buffer is rejected |
| TC-0057 | Basic | Length of ML-KEM-768 shared secret | 32 octets. the SAE key block is these 32 octets |
| TC-0058 | Basic | Length of ML-DSA-65 public key | 1952 octets. the RESTCONF public_key field is Base64 of this length |
| TC-0059 | Basic | Length of ML-DSA-65 secret key | 4032 octets. it stays on the machine that generated it |
| TC-0060 | Basic | Length of ML-DSA-65 signature | 3309 octets. a truncated signature fails verification |
| TC-0061 | Basic | Length of AES-256-GCM key | 32 octets. the installed QKD block and the TLS traffic key are both this length and are different keys |
| TC-0062 | Basic | Length of AES-256-GCM nonce | 12 octets. the TLS nonce is the sequence combined with the traffic IV |
| TC-0063 | Basic | Length of AES-256-GCM tag | 16 octets. a flipped tag bit is rejected and the plaintext is not released |

## Primitive behavior

| ID | Level | Setup | Result |
| --- | --- | --- | --- |
| TC-0064 | Intermediate | ML-KEM decapsulation of a ciphertext that was not produced for this key | implicit rejection yields a wrong shared secret. The next AEAD tag fails. No plaintext is released |
| TC-0065 | Intermediate | ML-DSA verification of a signature under a different public key | verification fails. The handshake closes |
| TC-0066 | Intermediate | HKDF-SHA-256 privacy amplification with info QLS1-PA-v1 | both modules of one link produce the same 32 octets. A different info string produces a different key |
| TC-0067 | Intermediate | SHA-256 of the 32-octet block | CONFIRM carries 64 hex digits of that digest and no key octets |

## PQC TLS

| ID | Level | Setup | Result |
| --- | --- | --- | --- |
| TC-0068 | Basic | SAE to its own KME: TLS 1.3, group 4588, ML-DSA-65 certificates on both sides | the handshake completes and the first application byte is accepted only after that |
| TC-0069 | Advanced | SAE to its own KME: the ClientHello offers only TLS 1.2 | the handshake closes before any HTTP body or application byte |
| TC-0070 | Advanced | SAE to its own KME: group X25519MLKEM768 (4588) is omitted | the handshake closes before any HTTP body or application byte |
| TC-0071 | Advanced | SAE to its own KME: the only group is X25519 | the handshake closes |
| TC-0072 | Advanced | SAE to its own KME: the certificate public key is Ed25519 | the handshake closes |
| TC-0073 | Advanced | SAE to its own KME: the certificate public key is RSA-2048 | the handshake closes |
| TC-0074 | Advanced | SAE to its own KME: the certificate public key is ML-DSA-44 | the handshake closes. This profile requires ML-DSA-65 |
| TC-0075 | Advanced | SAE to its own KME: the certificate public key is ML-DSA-87 | the handshake closes. This profile requires ML-DSA-65 |
| TC-0076 | Advanced | SAE to its own KME: CertificateVerify uses a scheme other than mldsa65 (0x0905) | the handshake closes. The scheme value is draft-ietf-tls-mldsa-06, recorded as a draft |
| TC-0077 | Advanced | SAE to its own KME: the client certificate is absent | the handshake closes |
| TC-0078 | Advanced | SAE to its own KME: the server certificate subject is not the commissioned peer | the handshake closes and the stored peer id is unchanged |
| TC-0079 | Advanced | SAE to its own KME: the client certificate subject is not the commissioned caller | the handshake closes and no row is written |
| TC-0080 | Advanced | SAE to its own KME: AES-256-GCM is not offered | the handshake closes |
| TC-0081 | Basic | SAE to its peer SAE on the L2 pipe: TLS 1.3, group 4588, ML-DSA-65 certificates on both sides | the handshake completes and the first application byte is accepted only after that |
| TC-0082 | Advanced | SAE to its peer SAE on the L2 pipe: the ClientHello offers only TLS 1.2 | the handshake closes before any HTTP body or application byte |
| TC-0083 | Advanced | SAE to its peer SAE on the L2 pipe: group X25519MLKEM768 (4588) is omitted | the handshake closes before any HTTP body or application byte |
| TC-0084 | Advanced | SAE to its peer SAE on the L2 pipe: the only group is X25519 | the handshake closes |
| TC-0085 | Advanced | SAE to its peer SAE on the L2 pipe: the certificate public key is Ed25519 | the handshake closes |
| TC-0086 | Advanced | SAE to its peer SAE on the L2 pipe: the certificate public key is RSA-2048 | the handshake closes |
| TC-0087 | Advanced | SAE to its peer SAE on the L2 pipe: the certificate public key is ML-DSA-44 | the handshake closes. This profile requires ML-DSA-65 |
| TC-0088 | Advanced | SAE to its peer SAE on the L2 pipe: the certificate public key is ML-DSA-87 | the handshake closes. This profile requires ML-DSA-65 |
| TC-0089 | Advanced | SAE to its peer SAE on the L2 pipe: CertificateVerify uses a scheme other than mldsa65 (0x0905) | the handshake closes. The scheme value is draft-ietf-tls-mldsa-06, recorded as a draft |
| TC-0090 | Advanced | SAE to its peer SAE on the L2 pipe: the client certificate is absent | the handshake closes |
| TC-0091 | Advanced | SAE to its peer SAE on the L2 pipe: the server certificate subject is not the commissioned peer | the handshake closes and the stored peer id is unchanged |
| TC-0092 | Advanced | SAE to its peer SAE on the L2 pipe: the client certificate subject is not the commissioned caller | the handshake closes and no row is written |
| TC-0093 | Advanced | SAE to its peer SAE on the L2 pipe: AES-256-GCM is not offered | the handshake closes |
| TC-0094 | Basic | KME to a neighbor KME: TLS 1.3, group 4588, ML-DSA-65 certificates on both sides | the handshake completes and the first application byte is accepted only after that |
| TC-0095 | Advanced | KME to a neighbor KME: the ClientHello offers only TLS 1.2 | the handshake closes before any HTTP body or application byte |
| TC-0096 | Advanced | KME to a neighbor KME: group X25519MLKEM768 (4588) is omitted | the handshake closes before any HTTP body or application byte |
| TC-0097 | Advanced | KME to a neighbor KME: the only group is X25519 | the handshake closes |
| TC-0098 | Advanced | KME to a neighbor KME: the certificate public key is Ed25519 | the handshake closes |
| TC-0099 | Advanced | KME to a neighbor KME: the certificate public key is RSA-2048 | the handshake closes |
| TC-0100 | Advanced | KME to a neighbor KME: the certificate public key is ML-DSA-44 | the handshake closes. This profile requires ML-DSA-65 |
| TC-0101 | Advanced | KME to a neighbor KME: the certificate public key is ML-DSA-87 | the handshake closes. This profile requires ML-DSA-65 |
| TC-0102 | Advanced | KME to a neighbor KME: CertificateVerify uses a scheme other than mldsa65 (0x0905) | the handshake closes. The scheme value is draft-ietf-tls-mldsa-06, recorded as a draft |
| TC-0103 | Advanced | KME to a neighbor KME: the client certificate is absent | the handshake closes |
| TC-0104 | Advanced | KME to a neighbor KME: the server certificate subject is not the commissioned peer | the handshake closes and the stored peer id is unchanged |
| TC-0105 | Advanced | KME to a neighbor KME: the client certificate subject is not the commissioned caller | the handshake closes and no row is written |
| TC-0106 | Advanced | KME to a neighbor KME: AES-256-GCM is not offered | the handshake closes |
| TC-0107 | Basic | QKMS to a node: TLS 1.3, group 4588, ML-DSA-65 certificates on both sides | the handshake completes and the first application byte is accepted only after that |
| TC-0108 | Advanced | QKMS to a node: the ClientHello offers only TLS 1.2 | the handshake closes before any HTTP body or application byte |
| TC-0109 | Advanced | QKMS to a node: group X25519MLKEM768 (4588) is omitted | the handshake closes before any HTTP body or application byte |
| TC-0110 | Advanced | QKMS to a node: the only group is X25519 | the handshake closes |
| TC-0111 | Advanced | QKMS to a node: the certificate public key is Ed25519 | the handshake closes |
| TC-0112 | Advanced | QKMS to a node: the certificate public key is RSA-2048 | the handshake closes |
| TC-0113 | Advanced | QKMS to a node: the certificate public key is ML-DSA-44 | the handshake closes. This profile requires ML-DSA-65 |
| TC-0114 | Advanced | QKMS to a node: the certificate public key is ML-DSA-87 | the handshake closes. This profile requires ML-DSA-65 |
| TC-0115 | Advanced | QKMS to a node: CertificateVerify uses a scheme other than mldsa65 (0x0905) | the handshake closes. The scheme value is draft-ietf-tls-mldsa-06, recorded as a draft |
| TC-0116 | Advanced | QKMS to a node: the client certificate is absent | the handshake closes |
| TC-0117 | Advanced | QKMS to a node: the server certificate subject is not the commissioned peer | the handshake closes and the stored peer id is unchanged |
| TC-0118 | Advanced | QKMS to a node: the client certificate subject is not the commissioned caller | the handshake closes and no row is written |
| TC-0119 | Advanced | QKMS to a node: AES-256-GCM is not offered | the handshake closes |
| TC-0120 | Basic | QKMS to a KME: TLS 1.3, group 4588, ML-DSA-65 certificates on both sides | the handshake completes and the first application byte is accepted only after that |
| TC-0121 | Advanced | QKMS to a KME: the ClientHello offers only TLS 1.2 | the handshake closes before any HTTP body or application byte |
| TC-0122 | Advanced | QKMS to a KME: group X25519MLKEM768 (4588) is omitted | the handshake closes before any HTTP body or application byte |
| TC-0123 | Advanced | QKMS to a KME: the only group is X25519 | the handshake closes |
| TC-0124 | Advanced | QKMS to a KME: the certificate public key is Ed25519 | the handshake closes |
| TC-0125 | Advanced | QKMS to a KME: the certificate public key is RSA-2048 | the handshake closes |
| TC-0126 | Advanced | QKMS to a KME: the certificate public key is ML-DSA-44 | the handshake closes. This profile requires ML-DSA-65 |
| TC-0127 | Advanced | QKMS to a KME: the certificate public key is ML-DSA-87 | the handshake closes. This profile requires ML-DSA-65 |
| TC-0128 | Advanced | QKMS to a KME: CertificateVerify uses a scheme other than mldsa65 (0x0905) | the handshake closes. The scheme value is draft-ietf-tls-mldsa-06, recorded as a draft |
| TC-0129 | Advanced | QKMS to a KME: the client certificate is absent | the handshake closes |
| TC-0130 | Advanced | QKMS to a KME: the server certificate subject is not the commissioned peer | the handshake closes and the stored peer id is unchanged |
| TC-0131 | Advanced | QKMS to a KME: the client certificate subject is not the commissioned caller | the handshake closes and no row is written |
| TC-0132 | Advanced | QKMS to a KME: AES-256-GCM is not offered | the handshake closes |
| TC-0133 | Basic | an operator client to the QKMS listener: TLS 1.3, group 4588, ML-DSA-65 certificates on both sides | the handshake completes and the first application byte is accepted only after that |
| TC-0134 | Advanced | an operator client to the QKMS listener: the ClientHello offers only TLS 1.2 | the handshake closes before any HTTP body or application byte |
| TC-0135 | Advanced | an operator client to the QKMS listener: group X25519MLKEM768 (4588) is omitted | the handshake closes before any HTTP body or application byte |
| TC-0136 | Advanced | an operator client to the QKMS listener: the only group is X25519 | the handshake closes |
| TC-0137 | Advanced | an operator client to the QKMS listener: the certificate public key is Ed25519 | the handshake closes |
| TC-0138 | Advanced | an operator client to the QKMS listener: the certificate public key is RSA-2048 | the handshake closes |
| TC-0139 | Advanced | an operator client to the QKMS listener: the certificate public key is ML-DSA-44 | the handshake closes. This profile requires ML-DSA-65 |
| TC-0140 | Advanced | an operator client to the QKMS listener: the certificate public key is ML-DSA-87 | the handshake closes. This profile requires ML-DSA-65 |
| TC-0141 | Advanced | an operator client to the QKMS listener: CertificateVerify uses a scheme other than mldsa65 (0x0905) | the handshake closes. The scheme value is draft-ietf-tls-mldsa-06, recorded as a draft |
| TC-0142 | Advanced | an operator client to the QKMS listener: the client certificate is absent | the handshake closes |
| TC-0143 | Advanced | an operator client to the QKMS listener: the server certificate subject is not the commissioned peer | the handshake closes and the stored peer id is unchanged |
| TC-0144 | Advanced | an operator client to the QKMS listener: the client certificate subject is not the commissioned caller | the handshake closes and no row is written |
| TC-0145 | Advanced | an operator client to the QKMS listener: AES-256-GCM is not offered | the handshake closes |

## ETSI 014 Get status

| ID | Level | Setup | Result |
| --- | --- | --- | --- |
| TC-0146 | Basic | GET status for a commissioned slave SAE and read source_KME_ID | the JSON contains source_KME_ID equal to the text form of this KME. The body contains no key and no key_ID |
| TC-0147 | Basic | GET status for a commissioned slave SAE and read target_KME_ID | the JSON contains target_KME_ID equal to the text form of the slave SAE's KME. The body contains no key and no key_ID |
| TC-0148 | Basic | GET status for a commissioned slave SAE and read master_SAE_ID | the JSON contains master_SAE_ID equal to the calling SAE. The body contains no key and no key_ID |
| TC-0149 | Basic | GET status for a commissioned slave SAE and read slave_SAE_ID | the JSON contains slave_SAE_ID equal to the SAE named in the URL. The body contains no key and no key_ID |
| TC-0150 | Basic | GET status for a commissioned slave SAE and read key_size | the JSON contains key_size equal to 256. The body contains no key and no key_ID |
| TC-0151 | Basic | GET status for a commissioned slave SAE and read stored_key_count | the JSON contains stored_key_count equal to the ready count, from 0 to 4. The body contains no key and no key_ID |
| TC-0152 | Basic | GET status for a commissioned slave SAE and read max_key_count | the JSON contains max_key_count equal to 4. The body contains no key and no key_ID |
| TC-0153 | Basic | GET status for a commissioned slave SAE and read max_key_per_request | the JSON contains max_key_per_request equal to 4. The body contains no key and no key_ID |
| TC-0154 | Basic | GET status for a commissioned slave SAE and read max_key_size | the JSON contains max_key_size equal to 256. The body contains no key and no key_ID |
| TC-0155 | Basic | GET status for a commissioned slave SAE and read min_key_size | the JSON contains min_key_size equal to 256. The body contains no key and no key_ID |
| TC-0156 | Basic | GET status for a commissioned slave SAE and read max_SAE_ID_count | the JSON contains max_SAE_ID_count equal to 0. The body contains no key and no key_ID |

## ETSI 014 messages

| ID | Level | Setup | Result |
| --- | --- | --- | --- |
| TC-0157 | Intermediate | POST enc_keys with {"number":1,"size":256} and one ready block | HTTP 200 Key container: keys has one object, key_ID is UUID text, key is Base64 of 32 octets. The KME then deletes its copy |
| TC-0158 | Intermediate | POST enc_keys with an empty JSON object and one ready block | HTTP 200 and one key. Clause 6.2 defaults number to 1 and size to key_size |
| TC-0159 | Intermediate | POST enc_keys with number 2 and two ready blocks | HTTP 200 and two keys. max_key_per_request is 4 |
| TC-0160 | Intermediate | POST enc_keys with number 4 and four ready blocks | HTTP 200 and four keys. stored_key_count becomes 0 |
| TC-0161 | Intermediate | POST enc_keys with number 5 | HTTP 400. Nothing is returned and the pool is unchanged |
| TC-0162 | Intermediate | POST enc_keys with number 0 | HTTP 400. The pool is unchanged |
| TC-0163 | Intermediate | POST enc_keys with size 255 | HTTP 400, message size shall be a multiple of 8 |
| TC-0164 | Intermediate | POST enc_keys with size 257 | HTTP 400, message size shall be a multiple of 8 |
| TC-0165 | Intermediate | POST enc_keys with size 128 | HTTP 400. min_key_size is 256 |
| TC-0166 | Intermediate | POST enc_keys with size 512 | HTTP 400. max_key_size is 256 |
| TC-0167 | Intermediate | POST enc_keys with additional_slave_SAE_IDs holding one id | HTTP 400. max_SAE_ID_count is 0 |
| TC-0168 | Intermediate | POST enc_keys with an unknown extension_mandatory parameter | HTTP 400, message not all extension_mandatory parameters are supported |
| TC-0169 | Intermediate | POST enc_keys when that slave SAE has no ready block | HTTP 503, message no key available for this slave SAE. No key field |
| TC-0170 | Intermediate | POST enc_keys for SAE A1 while only SAE A2 has ready blocks | HTTP 503 for A1. A2's blocks stay |
| TC-0171 | Intermediate | POST dec_keys with the HINT object {"key_IDs":[{"key_ID":"<uuid>"}]} | HTTP 200 and the same key octets the master SAE received. The KME deletes its copy |
| TC-0172 | Intermediate | POST dec_keys with a bare {"key_ID":"<uuid>"} object | HTTP 400. The body must be the clause 6.4 Key IDs object |
| TC-0173 | Intermediate | POST dec_keys with an empty key_IDs array | HTTP 400 |
| TC-0174 | Intermediate | POST dec_keys for a key_ID already returned once | HTTP 400, message one or more keys specified are not found on KME |
| TC-0175 | Intermediate | POST dec_keys naming two ids when one is absent | HTTP 400, message one or more keys specified are not found on KME. No key is returned |
| TC-0176 | Intermediate | GET dec_keys is not used by this product; the SAE posts the HINT body | the peer SAE submits the HINT bytes unchanged |
| TC-0177 | Intermediate | HTTP 401 on Get status, Get key, or Get key with key IDs | no JSON body |
| TC-0178 | Intermediate | Content-Type is text/plain on enc_keys | HTTP 400. Clause 5.1 requires application/json |
| TC-0179 | Intermediate | the SAE ID in the URL contains a colon and is not percent-encoded | the KME accepts the URL-encoded form. The test records the encoded path |
| TC-0180 | Intermediate | the calling certificate SAE is not a member of this KME | the TLS handshake closes, or the call is HTTP 401 with no body, and no key is stored |
| TC-0181 | Intermediate | deposit POST of key_ID and Base64 key from the local SAE | HTTP 200 stores the block on that KME only. This POST is a product method |
| TC-0182 | Intermediate | deposit of a 31-octet key | HTTP 400. Nothing is stored |
| TC-0183 | Intermediate | deposit of a 33-octet key | HTTP 400. Nothing is stored |
| TC-0184 | Intermediate | HINT on the L2 session is the clause 6.4 object and also contains a key field | the peer discards the HINT and does not call dec_keys |
| TC-0185 | Intermediate | the master SAE notifies the slave by a channel other than the L2 TLS session | out of scope for this product. The slave does not fetch |

## Supply and last key

| ID | Level | Setup | Result |
| --- | --- | --- | --- |
| TC-0186 | Advanced | stored_key_count is 0, link up, peer up, on entering armed | the SAE starts one photon run |
| TC-0187 | Advanced | stored_key_count is 3 | the SAE starts one photon run |
| TC-0188 | Advanced | stored_key_count is 4 | the SAE stays armed and does not start a run |
| TC-0189 | Advanced | Get status is called again after QLN_KEY_LIFE while the count is below 4 | a new run starts if the previous one finished |
| TC-0190 | Advanced | a photon abort | return to armed. The next attempt waits one QLN_KEY_LIFE |
| TC-0191 | Advanced | deposit returns HTTP 409 | return to armed. The next attempt waits one QLN_KEY_LIFE |
| TC-0192 | Advanced | an unread ready block ages 30 seconds | both KMEs delete it. The next Get status shows the lower count and starts a replacement |
| TC-0193 | Advanced | an unread ready block ages 29 seconds and is then fetched | Get key succeeds. The block is not deleted by the timer |
| TC-0194 | Advanced | both SAEs have read the same key_ID | each SAE moves the 32 octets to the installed slot. The 30 second timer no longer applies to them. The KME copies are already deleted |
| TC-0195 | Advanced | only the master SAE has read the block | the hold is not installed. At 30 seconds the hold is wiped |
| TC-0196 | Advanced | KME process is down, both SAEs hold the same installed key_ID, payload sequence is below the limit | payloads still encrypt and decrypt. No Get key is attempted |
| TC-0197 | Advanced | KME is down and the payload sequence would reach QLN_SEQ_LIMIT | the next payload is not encrypted. The octets stay. TLS may stay up |
| TC-0198 | Advanced | KME is down and no key was ever installed on both SAEs | no payload is encrypted |
| TC-0199 | Advanced | KME returns and both SAEs read a new block | the previous installed key is wiped only after in-flight payloads under it finish |
| TC-0200 | Advanced | this node restarts | the installed key is gone. It was not on disk. Data waits for a new supply |
| TC-0201 | Advanced | the peer restarts and reports a different installed key_ID | the local installed key is wiped. No payload is sent until a new supply |
| TC-0202 | Advanced | the peer restarts and reports no installed key | the local installed key is wiped |
| TC-0203 | Advanced | another SAE on the same node | its installed slot is unchanged |
| TC-0204 | Advanced | show sae and the status page while a key is installed | they say present. They do not show octets or the key id |
| TC-0205 | Advanced | a log line for installed, retained, replaced, or wiped | it may contain the key id UUID and the event. It must not contain the 32 octets |
| TC-0206 | Advanced | link down while a hold is in memory and an installed key is also present | the hold is wiped. The installed key remains until a replacement is read or this node restarts |
| TC-0207 | Advanced | peer down while armed | no photon run starts |
| TC-0208 | Advanced | KME restart with an installed key already on both SAEs | Get status returns stored_key_count 0. The installed key still encrypts. A new run may start when the KME is back |

## Per-link pool

| ID | Level | Setup | Result |
| --- | --- | --- | --- |
| TC-0209 | Intermediate | L12 pool is filled to 4 while every other link has count 1 | S(1,2) does not start a fifth run. Every other SAE still refills when its own count drops |
| TC-0210 | Intermediate | L13 pool is filled to 4 while every other link has count 1 | S(1,3) does not start a fifth run. Every other SAE still refills when its own count drops |
| TC-0211 | Intermediate | L14 pool is filled to 4 while every other link has count 1 | S(1,4) does not start a fifth run. Every other SAE still refills when its own count drops |
| TC-0212 | Intermediate | L15 pool is filled to 4 while every other link has count 1 | S(1,5) does not start a fifth run. Every other SAE still refills when its own count drops |
| TC-0213 | Intermediate | L16 pool is filled to 4 while every other link has count 1 | S(1,6) does not start a fifth run. Every other SAE still refills when its own count drops |
| TC-0214 | Intermediate | L23 pool is filled to 4 while every other link has count 1 | S(2,3) does not start a fifth run. Every other SAE still refills when its own count drops |
| TC-0215 | Intermediate | L24 pool is filled to 4 while every other link has count 1 | S(2,4) does not start a fifth run. Every other SAE still refills when its own count drops |
| TC-0216 | Intermediate | L25 pool is filled to 4 while every other link has count 1 | S(2,5) does not start a fifth run. Every other SAE still refills when its own count drops |
| TC-0217 | Intermediate | L26 pool is filled to 4 while every other link has count 1 | S(2,6) does not start a fifth run. Every other SAE still refills when its own count drops |
| TC-0218 | Intermediate | L34 pool is filled to 4 while every other link has count 1 | S(3,4) does not start a fifth run. Every other SAE still refills when its own count drops |
| TC-0219 | Intermediate | L35 pool is filled to 4 while every other link has count 1 | S(3,5) does not start a fifth run. Every other SAE still refills when its own count drops |
| TC-0220 | Intermediate | L36 pool is filled to 4 while every other link has count 1 | S(3,6) does not start a fifth run. Every other SAE still refills when its own count drops |
| TC-0221 | Intermediate | L45 pool is filled to 4 while every other link has count 1 | S(4,5) does not start a fifth run. Every other SAE still refills when its own count drops |
| TC-0222 | Intermediate | L46 pool is filled to 4 while every other link has count 1 | S(4,6) does not start a fifth run. Every other SAE still refills when its own count drops |
| TC-0223 | Intermediate | L56 pool is filled to 4 while every other link has count 1 | S(5,6) does not start a fifth run. Every other SAE still refills when its own count drops |

## KME to KME

| ID | Level | Setup | Result |
| --- | --- | --- | --- |
| TC-0224 | Advanced | GET /kmapi/versions on a new neighbor session | HTTP 200 version_container whose versions array contains v1. Content-Type is application/json; charset=UTF-8 |
| TC-0225 | Advanced | ext_keys is sent before versions | not sent. The versions call is first |
| TC-0226 | Advanced | CONFIRM body | JSON key_ID (UUID text) and key_hash (64 hex digits). No key octets. This is not POST /kmapi/v1/ext_keys |
| TC-0227 | Advanced | CONFIRM hashes match | both blocks become ready. CONFIRM-ACK status is 0 |
| TC-0228 | Advanced | CONFIRM hashes differ | both blocks are deleted. CONFIRM-ACK status is 2 |
| TC-0229 | Advanced | CONFIRM arrives before the local deposit and the later deposit matches | the block becomes ready only after the local hash matches |
| TC-0230 | Advanced | CONFIRM arrives before the local deposit and the later deposit mismatches | both sides delete the block |
| TC-0231 | Advanced | CONFIRM for a key_ID this KME does not hold for a SAE that names this neighbor | dropped |
| TC-0232 | Advanced | a repeated CONFIRM for a block already ready | status 0 and no state change |
| TC-0233 | Advanced | intra-KME link L12 | no CONFIRM leaves KME1. The two local hashes are compared inside KME1 |
| TC-0234 | Advanced | POST /kmapi/v1/ext_keys for a path with no direct SAE | HTTP 202. keys[0].key_id is the UUID. value is Base64 of the 32 key octets. initiator_sae_id and one target_sae_ids entry are present. ack_callback_url is https |
| TC-0235 | Advanced | the field name key_ID is used inside ext_keys | HTTP 400 problem_details. This API spells the field key_id |
| TC-0236 | Advanced | the field name key is used instead of value | HTTP 400 problem_details |
| TC-0237 | Advanced | ack_status relayed | the origin may deliver K to the local application. Hop blocks on the path are deleted |
| TC-0238 | Advanced | ack_status failed | the origin does not deliver K. POST /kmapi/v1/ext_keys/void follows. Hop blocks are deleted |
| TC-0239 | Advanced | ack_status voided | K is not delivered |
| TC-0240 | Advanced | ack_status failed to void | the keys are not treated as relayed |
| TC-0241 | Advanced | ack_status key not present | K is not delivered |
| TC-0242 | Advanced | ack_status set to a string outside those five values | HTTP 400 problem_details |
| TC-0243 | Advanced | void key_ids is an array of UUID strings | accepted. An array of objects is HTTP 400 |
| TC-0244 | Advanced | initiator_sae_id longer than 64 characters | HTTP 400 |
| TC-0245 | Advanced | target_sae_ids holds two ids | HTTP 503. This product puts one target in the array |
| TC-0246 | Advanced | direct pair S(1,6) path | no ext_keys request |
| TC-0247 | Advanced | a neighbor ClientHello whose subject is not the commissioned peer_kme_id | the handshake closes. The neighbor table is unchanged |
| TC-0248 | Advanced | KME1 confirm session to KME2 is down and the session to KME3 is up | L13 CONFIRM is not sent. A KME2-KME3 CONFIRM still proceeds for pairs those two KMEs share |

## QKMS commission

| ID | Level | Setup | Result |
| --- | --- | --- | --- |
| TC-0249 | Production | PUT qln:node on N1 | the node stores node_id, kme_id, and the KME management address and port. SAEs later open ETSI 014 to that address |
| TC-0250 | Production | PUT qln:member for N1 on KME1, then N2 | two member rows. A deposit from a SAE whose node is not a member is refused |
| TC-0251 | Production | PUT qln:sae for S(1,3) on KME1 | the row stores sae_id, node_id, peer_sae_id, peer_kme_id. No port and no key |
| TC-0252 | Production | PUT qln:neighbor for KME2 on KME1 | address 10.0.2.10, port, and the ML-DSA-65 public key are stored. The confirm session uses that address |
| TC-0253 | Production | PUT qln:link on each end of L13 | each node stores its SAE id and the peer SAE id. peer_pub_set is 0 until peer-public-key arrives |
| TC-0254 | Production | GET public-key then PUT peer-public-key | each node stores the peer public key. The SAE secret never appears in the response |
| TC-0255 | Production | PUT the SAE certificate on the node and on its KME, and the KME certificate on the node | the SAE moves to armed. L2 TLS may start. The subject equals the commissioned SAE id |
| TC-0256 | Production | GET link status | node, link, peer, and kme are each up or down. stored_key_count is 0 to 4. installed is present or absent. No key id |
| TC-0257 | Production | GET qln:status on a KME | kme up or down, each neighbor link and peer, each SAE stored_key_count. No key id and no hash |
| TC-0258 | Production | DELETE qln:link and DELETE qln:sae for one end | HTTP 204. The SAE file and the KME SAE row are gone. The other SAE of the pair is removed as well |
| TC-0259 | Production | DELETE the neighbor after the last cross pair that named it is gone | HTTP 204. The confirm session closes. Other neighbors stay |
| TC-0260 | Production | a RESTCONF body on the node contains a 32-byte key | HTTP 400. No store changes |
| TC-0261 | Production | a RESTCONF body on the KME contains a key_ID | HTTP 400. No store changes |
| TC-0262 | Production | a RESTCONF body on the KME contains a key hash | HTTP 400 |
| TC-0263 | Production | the client certificate subject is not the enrolled qkms_id | HTTP 401. Previous rows stay |
| TC-0264 | Production | a 17th distinct peer of one node | HTTP 409. QLN_MAX_DEGREE is 16. Nothing is stored |
| TC-0265 | Production | a 5th link between the same node pair | HTTP 409. QLN_MAX_LINK is 4 |
| TC-0266 | Production | a 33rd node on one KME | HTTP 409. QLN_MAX_NODE is 32 |
| TC-0267 | Production | a 65th SAE on one node | HTTP 409. QLN_MAX_SAE is 64 |
| TC-0268 | Production | a 33rd KME on one QKMS | HTTP 409. QLN_MAX_KME is 32 |
| TC-0269 | Production | a 17th operator | HTTP 409. QLN_MAX_OPERATOR is 16 |
| TC-0270 | Production | a relay path of 9 KMEs | refused. QLN_MAX_HOP is 8 |
| TC-0271 | Production | the operator enrolls with a password and no certificate | the listener closes. There is no password |
| TC-0272 | Production | the browser opens RESTCONF directly to a node | this product does not do that. The browser talks only to the QKMS, and the QKMS performs the RESTCONF call |
| TC-0273 | Production | QKMS process restarts | inventory rows reload. Every peer is down until its handshake succeeds. No QKD key is restored |
| TC-0274 | Production | node process restarts | durable SAE rows remain. Holds and installed keys are empty |
| TC-0275 | Production | KME process restarts | member, sae, and neighbor rows remain. Every block row is gone |
| TC-0276 | Production | one management session is down | a console write that needs that peer returns HTTP 503 and does not change the inventory. Other peers stay up |

## Fault isolation

| ID | Level | Setup | Result |
| --- | --- | --- | --- |
| TC-0277 | Advanced | S(1,3) aborts photons | S(1,2), S(1,4), S(1,5), and S(1,6) and their holds stay |
| TC-0278 | Advanced | L2 of one link closes | other L2 sessions, the node up state, and the RESTCONF assignment stay |
| TC-0279 | Advanced | the node process stops | durable rows stay. The QKMS marks every opposite SAE peer down |
| TC-0280 | Advanced | HTTP 409 on a new link | every SAE already armed stays |
| TC-0281 | Advanced | HTTP 401 on the management session | assignment and every SAE file stay |
| TC-0282 | Advanced | one SAE is removed | the pair is deleted on both nodes and on the KMEs. Other SAE files stay |
| TC-0283 | Advanced | KME1 is link down toward KME3 and link up toward KME2 | only the KME3 confirm session is down |
| TC-0284 | Advanced | a member node is down | the KME stays up. Confirm sessions to other KMEs stay |
| TC-0285 | Advanced | QKMS is down | nodes and KMEs keep the last durable rows and the L2 and confirm sessions that are already up. No new PUT is sent |
| TC-0286 | Advanced | photon loss on one link | that SAE returns to armed. link up remains if the L2 session is still up |

## Record sequence

| ID | Level | Setup | Result |
| --- | --- | --- | --- |
| TC-0287 | Advanced | write sequence starts at 0 after the handshake | the first record uses sequence 0. The nonce is that sequence combined with the traffic IV |
| TC-0288 | Advanced | the same sequence appears again under the current traffic key | the record is dropped as a replay |
| TC-0289 | Advanced | a record arrives after its traffic key was wiped | it is dropped. The new key is not tried on an old record |
| TC-0290 | Advanced | both directions reach the limit together | one KeyUpdate exchange rotates both. The second side does not start another update until this exchange finishes |
| TC-0291 | Advanced | KeyUpdate request_update is update_requested (1), handshake type 24 | the peer answers with its own KeyUpdate. Both new write sequences start at 0 |
| TC-0292 | Advanced | in-flight records under the old key arrive during KeyUpdate | they are still accepted. Then both old traffic keys are wiped |
| TC-0293 | Advanced | KeyUpdate succeeds | stored_key_count does not change. No deposit and no CONFIRM |
| TC-0294 | Advanced | application payload sequence and TLS record sequence are counted separately | a KeyUpdate does not reset the installed-key payload count. Reaching QLN_SEQ_LIMIT on the payload count pauses payloads when no replacement key is installed |
| TC-0295 | Advanced | QLN_SEQ_LIMIT is 2^20, below the RFC 8446 AES-GCM limit of 2^24.5 records | a write that would reach 2^20 is not encrypted with the current key |
| TC-0296 | Advanced | the peer is silent for QLN_KEY_LIFE after KeyUpdate | the session closes, traffic keys are wiped, the link is down, and the queued plaintext is not sent |

## Photon model

| ID | Level | Setup | Result |
| --- | --- | --- | --- |
| TC-0297 | Intermediate | 2048 photon bytes, sample the first 128 sifted, noise 200/10000 | the run finishes with one key_ID and 32 key octets on both modules |
| TC-0298 | Intermediate | errors * 100 > 11 * 128 | ABORT reason 1. No deposit |
| TC-0299 | Intermediate | errors * 100 == 11 * 128 | the abort test does not fire on that comparison. The leftover check still applies |
| TC-0300 | Intermediate | intercept-resend on every photon | about 25 percent sifted errors. ABORT. No key is stored |
| TC-0301 | Intermediate | leftover sifted bits below the margin | ABORT reason 2. No deposit |
| TC-0302 | Intermediate | FINISH checksum mismatch | ABORT reason 3. No deposit |
| TC-0303 | Intermediate | reconciliation does not finish | ABORT reason 4. No deposit |
| TC-0304 | Intermediate | the photon forwarder header is used on the quantum-link socket | CONFIRM, HINT, and the ETSI methods do not use that header |
| TC-0305 | Intermediate | classical BASES, SAMPLE, PARITY, FINISH, and ABORT | they are TLS application data. The first byte names the type. They are not ETSI 014 bodies |
| TC-0306 | Intermediate | the photon path allocates with malloc | it does not. Buffers are caller-owned. The TLS stacks may allocate |
| TC-0307 | Intermediate | a deposit on loopback | the bytes are still HTTPS with the PQC profile |
| TC-0308 | Intermediate | module A draws key_ID and module B uses the value inside FINISH | both deposits carry that same UUID |

## Evidence and secrets

| ID | Level | Setup | Result |
| --- | --- | --- | --- |
| TC-0309 | Production | a log line at ready, supplied, expired, installed, or wiped | it may contain the SAE id, the key id UUID, stored_key_count, and the event. It must not contain key octets or an ML-DSA secret |
| TC-0310 | Production | show running-config | public keys print as enrolled. Octets are not printed |
| TC-0311 | Production | the QKMS inventory file after a full K6 run | it contains public keys and certificates the QKMS signed. It contains no 32-byte QKD key |
| TC-0312 | Production | the three images are the same binaries at every site | the site differs by the inventory file and the listen address |
| TC-0313 | Production | the factory first-operator step | the operator public key is entered on the local console before the listener accepts the network. The secret stays on the workstation |
| TC-0314 | Production | replacement of a node whose SAE file was restored | the SAE id is kept. A wiped SAE file receives a new id and a new peer-public-key before L2 TLS starts |
| TC-0315 | Production | two operators enrolled | each presents its own client certificate. A certificate that was not enrolled closes |
| TC-0316 | Production | console GET /api/v1/status during a KME outage that still has an installed key | installed is present. stored_key_count may be 0. No key octets are in the JSON |
| TC-0317 | Production | ITU-T Y.3803 life-cycle record | the log has reception, storage, supply, and deletion events without key octets. The KME deletes on read. The SAE preserves the last installed key |
| TC-0318 | Production | the harness prints a passing row | PASS and the test id. A failure prints FAIL, the test id, and the status. The 32-byte key is compared inside the process and is not printed |

## Link delivery

| ID | Level | Setup | Result |
| --- | --- | --- | --- |
| TC-0319 | Basic | Full delivery on L12: deposit, confirm, enc_keys, HINT, dec_keys | Both SAEs hold the same 32 octets. The KME copies are deleted. The match is checked inside that KME. CONFIRM, when sent, has no key octets |
| TC-0320 | Basic | Full delivery on L13: deposit, confirm, enc_keys, HINT, dec_keys | Both SAEs hold the same 32 octets. The KME copies are deleted. The match is checked by CONFIRM on the KME session for that pair. CONFIRM, when sent, has no key octets |
| TC-0321 | Basic | Full delivery on L14: deposit, confirm, enc_keys, HINT, dec_keys | Both SAEs hold the same 32 octets. The KME copies are deleted. The match is checked by CONFIRM on the KME session for that pair. CONFIRM, when sent, has no key octets |
| TC-0322 | Basic | Full delivery on L15: deposit, confirm, enc_keys, HINT, dec_keys | Both SAEs hold the same 32 octets. The KME copies are deleted. The match is checked by CONFIRM on the KME session for that pair. CONFIRM, when sent, has no key octets |
| TC-0323 | Basic | Full delivery on L16: deposit, confirm, enc_keys, HINT, dec_keys | Both SAEs hold the same 32 octets. The KME copies are deleted. The match is checked by CONFIRM on the KME session for that pair. CONFIRM, when sent, has no key octets |
| TC-0324 | Basic | Full delivery on L23: deposit, confirm, enc_keys, HINT, dec_keys | Both SAEs hold the same 32 octets. The KME copies are deleted. The match is checked by CONFIRM on the KME session for that pair. CONFIRM, when sent, has no key octets |
| TC-0325 | Basic | Full delivery on L24: deposit, confirm, enc_keys, HINT, dec_keys | Both SAEs hold the same 32 octets. The KME copies are deleted. The match is checked by CONFIRM on the KME session for that pair. CONFIRM, when sent, has no key octets |
| TC-0326 | Basic | Full delivery on L25: deposit, confirm, enc_keys, HINT, dec_keys | Both SAEs hold the same 32 octets. The KME copies are deleted. The match is checked by CONFIRM on the KME session for that pair. CONFIRM, when sent, has no key octets |
| TC-0327 | Basic | Full delivery on L26: deposit, confirm, enc_keys, HINT, dec_keys | Both SAEs hold the same 32 octets. The KME copies are deleted. The match is checked by CONFIRM on the KME session for that pair. CONFIRM, when sent, has no key octets |
| TC-0328 | Basic | Full delivery on L34: deposit, confirm, enc_keys, HINT, dec_keys | Both SAEs hold the same 32 octets. The KME copies are deleted. The match is checked inside that KME. CONFIRM, when sent, has no key octets |
| TC-0329 | Basic | Full delivery on L35: deposit, confirm, enc_keys, HINT, dec_keys | Both SAEs hold the same 32 octets. The KME copies are deleted. The match is checked by CONFIRM on the KME session for that pair. CONFIRM, when sent, has no key octets |
| TC-0330 | Basic | Full delivery on L36: deposit, confirm, enc_keys, HINT, dec_keys | Both SAEs hold the same 32 octets. The KME copies are deleted. The match is checked by CONFIRM on the KME session for that pair. CONFIRM, when sent, has no key octets |
| TC-0331 | Basic | Full delivery on L45: deposit, confirm, enc_keys, HINT, dec_keys | Both SAEs hold the same 32 octets. The KME copies are deleted. The match is checked by CONFIRM on the KME session for that pair. CONFIRM, when sent, has no key octets |
| TC-0332 | Basic | Full delivery on L46: deposit, confirm, enc_keys, HINT, dec_keys | Both SAEs hold the same 32 octets. The KME copies are deleted. The match is checked by CONFIRM on the KME session for that pair. CONFIRM, when sent, has no key octets |
| TC-0333 | Basic | Full delivery on L56: deposit, confirm, enc_keys, HINT, dec_keys | Both SAEs hold the same 32 octets. The KME copies are deleted. The match is checked inside that KME. CONFIRM, when sent, has no key octets |

## Wrong KME

| ID | Level | Setup | Result |
| --- | --- | --- | --- |
| TC-0334 | Intermediate | S(1,3) deposits to the KME that does not manage node 1 | HTTP 401 or the handshake closes. That KME stores nothing. The home KME is unchanged |
| TC-0335 | Intermediate | S(1,4) deposits to the KME that does not manage node 1 | HTTP 401 or the handshake closes. That KME stores nothing. The home KME is unchanged |
| TC-0336 | Intermediate | S(1,5) deposits to the KME that does not manage node 1 | HTTP 401 or the handshake closes. That KME stores nothing. The home KME is unchanged |
| TC-0337 | Intermediate | S(1,6) deposits to the KME that does not manage node 1 | HTTP 401 or the handshake closes. That KME stores nothing. The home KME is unchanged |
| TC-0338 | Intermediate | S(2,3) deposits to the KME that does not manage node 2 | HTTP 401 or the handshake closes. That KME stores nothing. The home KME is unchanged |
| TC-0339 | Intermediate | S(2,4) deposits to the KME that does not manage node 2 | HTTP 401 or the handshake closes. That KME stores nothing. The home KME is unchanged |
| TC-0340 | Intermediate | S(2,5) deposits to the KME that does not manage node 2 | HTTP 401 or the handshake closes. That KME stores nothing. The home KME is unchanged |
| TC-0341 | Intermediate | S(2,6) deposits to the KME that does not manage node 2 | HTTP 401 or the handshake closes. That KME stores nothing. The home KME is unchanged |
| TC-0342 | Intermediate | S(3,5) deposits to the KME that does not manage node 3 | HTTP 401 or the handshake closes. That KME stores nothing. The home KME is unchanged |
| TC-0343 | Intermediate | S(3,6) deposits to the KME that does not manage node 3 | HTTP 401 or the handshake closes. That KME stores nothing. The home KME is unchanged |
| TC-0344 | Intermediate | S(4,5) deposits to the KME that does not manage node 4 | HTTP 401 or the handshake closes. That KME stores nothing. The home KME is unchanged |
| TC-0345 | Intermediate | S(4,6) deposits to the KME that does not manage node 4 | HTTP 401 or the handshake closes. That KME stores nothing. The home KME is unchanged |

## ETSI 014 status codes

| ID | Level | Setup | Result |
| --- | --- | --- | --- |
| TC-0346 | Basic | Get status with a well-formed request and a ready pool where a key is required | HTTP 200 and the clause 6 object for that method |
| TC-0347 | Intermediate | Get status with a JSON body that is not an object | HTTP 400 and an Error object whose message is a string |
| TC-0348 | Intermediate | Get status from a certificate that is not the SAE named by the KME | HTTP 401 and no JSON body |
| TC-0349 | Basic | Get key with a well-formed request and a ready pool where a key is required | HTTP 200 and the clause 6 object for that method |
| TC-0350 | Intermediate | Get key with a JSON body that is not an object | HTTP 400 and an Error object whose message is a string |
| TC-0351 | Intermediate | Get key from a certificate that is not the SAE named by the KME | HTTP 401 and no JSON body |
| TC-0352 | Basic | Get key with key IDs with a well-formed request and a ready pool where a key is required | HTTP 200 and the clause 6 object for that method |
| TC-0353 | Intermediate | Get key with key IDs with a JSON body that is not an object | HTTP 400 and an Error object whose message is a string |
| TC-0354 | Intermediate | Get key with key IDs from a certificate that is not the SAE named by the KME | HTTP 401 and no JSON body |

## Link PUT

| ID | Level | Setup | Result |
| --- | --- | --- | --- |
| TC-0355 | Intermediate | PUT qln:link omits sae_id | HTTP 400. No SAE file is created |
| TC-0356 | Intermediate | PUT qln:link omits peer_sae_id | HTTP 400. No SAE file is created |
| TC-0357 | Intermediate | PUT qln:link omits peer_node_id | HTTP 400. No SAE file is created |
| TC-0358 | Intermediate | PUT qln:link omits peer_kme_id | HTTP 400. No SAE file is created |
| TC-0359 | Intermediate | PUT qln:link omits l2_port | HTTP 400. No SAE file is created |
| TC-0360 | Intermediate | PUT qln:link omits photon_port | HTTP 400. No SAE file is created |

## Neighbor PUT

| ID | Level | Setup | Result |
| --- | --- | --- | --- |
| TC-0361 | Intermediate | PUT qln:neighbor omits peer_kme_id | HTTP 400. No confirm session is opened |
| TC-0362 | Intermediate | PUT qln:neighbor omits address | HTTP 400. No confirm session is opened |
| TC-0363 | Intermediate | PUT qln:neighbor omits port | HTTP 400. No confirm session is opened |
| TC-0364 | Intermediate | PUT qln:neighbor omits public_key | HTTP 400. No confirm session is opened |

## KME SAE PUT

| ID | Level | Setup | Result |
| --- | --- | --- | --- |
| TC-0365 | Intermediate | PUT qln:sae omits sae_id | HTTP 400. Deposit for that id is not accepted |
| TC-0366 | Intermediate | PUT qln:sae omits node_id | HTTP 400. Deposit for that id is not accepted |
| TC-0367 | Intermediate | PUT qln:sae omits peer_sae_id | HTTP 400. Deposit for that id is not accepted |
| TC-0368 | Intermediate | PUT qln:sae omits peer_kme_id | HTTP 400. Deposit for that id is not accepted |

## Node PUT

| ID | Level | Setup | Result |
| --- | --- | --- | --- |
| TC-0369 | Intermediate | PUT qln:node omits qkms_id | HTTP 400. The previous assignment stays |
| TC-0370 | Intermediate | PUT qln:node omits node_id | HTTP 400. The previous assignment stays |
| TC-0371 | Intermediate | PUT qln:node omits kme_id | HTTP 400. The previous assignment stays |
| TC-0372 | Intermediate | PUT qln:node omits kme_address | HTTP 400. The previous assignment stays |
| TC-0373 | Intermediate | PUT qln:node omits kme_port | HTTP 400. The previous assignment stays |

## Key life

| ID | Level | Setup | Result |
| --- | --- | --- | --- |
| TC-0374 | Intermediate | An unread ready block is 0 seconds old | the unread block is still ready |
| TC-0375 | Intermediate | An unread ready block is 1 seconds old | the unread block is still ready |
| TC-0376 | Intermediate | An unread ready block is 29 seconds old | the unread block is still ready |
| TC-0377 | Intermediate | An unread ready block is 30 seconds old | the unread block is deleted |
| TC-0378 | Intermediate | An unread ready block is 31 seconds old | the unread block is already gone. Get status shows the lower count |

## Sequence boundary

| ID | Level | Setup | Result |
| --- | --- | --- | --- |
| TC-0379 | Advanced | The next TLS write sequence is 0 | the record is sent under the current traffic key |
| TC-0380 | Advanced | The next TLS write sequence is 1 | the record is sent |
| TC-0381 | Advanced | The next TLS write sequence is 2^20 minus 2 | the record is sent |
| TC-0382 | Advanced | The next TLS write sequence is 2^20 minus 1 | the record is held and KeyUpdate is sent before it |
| TC-0383 | Advanced | The next TLS write sequence is 2^20 | the record is not sent on the old key |

## Installed-key sequence

| ID | Level | Setup | Result |
| --- | --- | --- | --- |
| TC-0384 | Advanced | KME is up and the payload count is below 2^20 | the payload is encrypted under the installed key and a replacement may be fetched |
| TC-0385 | Advanced | KME is up and the payload count is 2^20 | the payload waits for a new installed key. The old key is wiped only after both SAEs have read the replacement |
| TC-0386 | Advanced | KME is down and the payload count is below 2^20 | the payload is encrypted under the installed key |
| TC-0387 | Advanced | KME is down and the payload count is 2^20 | the payload is not encrypted. The installed octets stay |

## No key on the wire

| ID | Level | Setup | Result |
| --- | --- | --- | --- |
| TC-0388 | Production | Capture one successful exchange on QKMS to node RESTCONF | the capture contains no 32-byte QKD key. HINT and CONFIRM contain no key octets. ext_keys is the only KME-to-KME method that carries value |
| TC-0389 | Production | Capture one successful exchange on QKMS to KME RESTCONF | the capture contains no 32-byte QKD key. HINT and CONFIRM contain no key octets. ext_keys is the only KME-to-KME method that carries value |
| TC-0390 | Production | Capture one successful exchange on KME to KME CONFIRM | the capture contains no 32-byte QKD key. HINT and CONFIRM contain no key octets. ext_keys is the only KME-to-KME method that carries value |
| TC-0391 | Production | Capture one successful exchange on SAE to SAE HINT | the capture contains no 32-byte QKD key. HINT and CONFIRM contain no key octets. ext_keys is the only KME-to-KME method that carries value |
| TC-0392 | Production | Capture one successful exchange on operator console JSON | the capture contains no 32-byte QKD key. HINT and CONFIRM contain no key octets. ext_keys is the only KME-to-KME method that carries value |
| TC-0393 | Production | Capture one successful exchange on CLI show running-config | the capture contains no 32-byte QKD key. HINT and CONFIRM contain no key octets. ext_keys is the only KME-to-KME method that carries value |

## Commission order

| ID | Level | Setup | Result |
| --- | --- | --- | --- |
| TC-0394 | Intermediate | L2 ClientHello before peer-public-key | the handshake does not start. peer_pub_set is 0 |
| TC-0395 | Intermediate | L2 ClientHello before the SAE certificate is stored | the handshake does not complete |
| TC-0396 | Intermediate | deposit before the SAE certificate is on the KME | the KME rejects the caller |
| TC-0397 | Intermediate | CONFIRM before the neighbor row exists | no session is opened |
| TC-0398 | Intermediate | ext_keys before GET /kmapi/versions on that session | not sent |
| TC-0399 | Intermediate | Get key before CONFIRM has marked the block ready | HTTP 503, message no key available for this slave SAE |
| TC-0400 | Intermediate | dec_keys before HINT | the slave SAE does not call |
| TC-0401 | Intermediate | peer-public-key PUT with a public key whose length is not 1952 octets | HTTP 400. peer_pub_set stays 0 |

## CLI

| ID | Level | Setup | Result |
| --- | --- | --- | --- |
| TC-0402 | Basic | qkms# show version after the K6 inventory is loaded | the same facts the matching console page shows. No key octets, no SAE secret, no operator secret |
| TC-0403 | Basic | qkms# show server after the K6 inventory is loaded | the same facts the matching console page shows. No key octets, no SAE secret, no operator secret |
| TC-0404 | Basic | qkms# show caps after the K6 inventory is loaded | the same facts the matching console page shows. No key octets, no SAE secret, no operator secret |
| TC-0405 | Basic | qkms# show running-config after the K6 inventory is loaded | the same facts the matching console page shows. No key octets, no SAE secret, no operator secret |
| TC-0406 | Basic | qkms# show devices after the K6 inventory is loaded | the same facts the matching console page shows. No key octets, no SAE secret, no operator secret |
| TC-0407 | Basic | qkms# show nodes after the K6 inventory is loaded | the same facts the matching console page shows. No key octets, no SAE secret, no operator secret |
| TC-0408 | Basic | qkms# show kmes after the K6 inventory is loaded | the same facts the matching console page shows. No key octets, no SAE secret, no operator secret |
| TC-0409 | Basic | qkms# show links after the K6 inventory is loaded | the same facts the matching console page shows. No key octets, no SAE secret, no operator secret |
| TC-0410 | Basic | qkms# show saes after the K6 inventory is loaded | the same facts the matching console page shows. No key octets, no SAE secret, no operator secret |
| TC-0411 | Basic | qkms# show topology after the K6 inventory is loaded | the same facts the matching console page shows. No key octets, no SAE secret, no operator secret |
| TC-0412 | Basic | qkms# show neighbors after the K6 inventory is loaded | the same facts the matching console page shows. No key octets, no SAE secret, no operator secret |
| TC-0413 | Basic | qkms# show status after the K6 inventory is loaded | the same facts the matching console page shows. No key octets, no SAE secret, no operator secret |
| TC-0414 | Basic | qkms# show operators after the K6 inventory is loaded | the same facts the matching console page shows. No key octets, no SAE secret, no operator secret |

## Repeatability

| ID | Level | Setup | Result |
| --- | --- | --- | --- |
| TC-0415 | Production | Run the factory gate T1 through T31, repetition 1, from a fresh commission and a clock at 0 | every row prints PASS. Keys are compared inside the process and are not printed |
| TC-0416 | Production | Run the factory gate T1 through T31, repetition 2, from a fresh commission and a clock at 0 | every row prints PASS. Keys are compared inside the process and are not printed |
| TC-0417 | Production | Run the factory gate T1 through T31, repetition 3, from a fresh commission and a clock at 0 | every row prints PASS. Keys are compared inside the process and are not printed |
| TC-0418 | Production | Run the factory gate T1 through T31, repetition 4, from a fresh commission and a clock at 0 | every row prints PASS. Keys are compared inside the process and are not printed |
| TC-0419 | Production | Run the factory gate T1 through T31, repetition 5, from a fresh commission and a clock at 0 | every row prints PASS. Keys are compared inside the process and are not printed |
| TC-0420 | Production | Run the factory gate T1 through T31, repetition 6, from a fresh commission and a clock at 0 | every row prints PASS. Keys are compared inside the process and are not printed |
| TC-0421 | Production | Run the factory gate T1 through T31, repetition 7, from a fresh commission and a clock at 0 | every row prints PASS. Keys are compared inside the process and are not printed |
| TC-0422 | Production | Run the factory gate T1 through T31, repetition 8, from a fresh commission and a clock at 0 | every row prints PASS. Keys are compared inside the process and are not printed |
| TC-0423 | Production | Run the factory gate T1 through T31, repetition 9, from a fresh commission and a clock at 0 | every row prints PASS. Keys are compared inside the process and are not printed |
| TC-0424 | Production | Run the factory gate T1 through T31, repetition 10, from a fresh commission and a clock at 0 | every row prints PASS. Keys are compared inside the process and are not printed |

## Link L12

| ID | Level | Setup | Result |
| --- | --- | --- | --- |
| TC-0425 | Advanced | L12: deposit from the local SAE to its home KME | HTTP 200 on the home KME. The other KME does not store this deposit |
| TC-0426 | Advanced | L12: Get status after one block is ready | stored_key_count is 1. The Status object includes every clause 6.1 field. No key_ID |
| TC-0427 | Advanced | L12: POST enc_keys {"number":1,"size":256} | HTTP 200 Key container. key_ID is UUID text. key is Base64 of 32 octets. The KME deletes its copy |
| TC-0428 | Advanced | L12: HINT on the L2 pipe | the body is the clause 6.4 object and nothing else. The peer posts those bytes to dec_keys |
| TC-0429 | Advanced | L12: POST dec_keys with that HINT body | HTTP 200 and the same 32 octets. The KME deletes its copy |
| TC-0430 | Advanced | L12: a second dec_keys for that key_ID | HTTP 400, message one or more keys specified are not found on KME |
| TC-0431 | Advanced | L12: one key bit flipped before the hash compare | both copies are deleted. A later Get key is HTTP 503, message no key available for this slave SAE |
| TC-0432 | Advanced | L12: the block stays unread for 31 seconds | both KME copies are deleted. The next Get status shows the lower count and a new run may start |
| TC-0433 | Advanced | L12: four ready blocks | stored_key_count is 4. No fifth photon run. A fifth deposit is HTTP 409 |
| TC-0434 | Advanced | L12: peer SAE is down | no photon run starts on this link. Other links on the same node still refill |
| TC-0435 | Advanced | L12: both SAEs have installed the key and both KMEs then stop | a payload still encrypts. No Get key is sent. Status says installed present and does not show the key id |
| TC-0436 | Advanced | L12: only one SAE has read the block when its KME stops, then 31 seconds pass | the hold is wiped. Nothing is installed. No payload is sent |
| TC-0437 | Advanced | L12: L2 ClientHello offers only TLS 1.2 | the handshake closes before HINT or application data |
| TC-0438 | Advanced | L12: L2 ClientHello omits group 4588 | the handshake closes |
| TC-0439 | Advanced | L12: L2 certificate subject is not the commissioned peer | the handshake closes. The stored peer id is unchanged |
| TC-0440 | Advanced | L12: the write sequence reaches 2^20 minus 1 | KeyUpdate runs before the next record. stored_key_count is unchanged |
| TC-0441 | Advanced | L12: the same TLS record sequence is presented again | the record is dropped |
| TC-0442 | Advanced | L12: a RESTCONF body for this SAE contains 32 key octets | HTTP 400. This link's KME table is unchanged |
| TC-0443 | Advanced | L12: the SAE id is placed in the URL percent-encoded | the KME accepts it. The text form still matches the certificate subject |
| TC-0444 | Advanced | L12: POST enc_keys with size 255 | HTTP 400, message size shall be a multiple of 8. This link's pool is unchanged |
| TC-0445 | Advanced | L12: a photon abort on this link | this SAE returns to armed and waits one QLN_KEY_LIFE. Other SAEs on the node stay in their states |
| TC-0446 | Advanced | L12: intercept-resend on this link only | this link aborts and stores no block. The other fourteen links are not aborted by this run |
| TC-0447 | Advanced | L12: this node restarts after the key was installed | this SAE's installed key is gone. It was not on disk |
| TC-0448 | Advanced | L12: a fault is injected on this SAE | every other SAE file on the same node keeps its state, its hold, and its installed key |
| TC-0449 | Advanced | L12: a log line is emitted for this link at supply time | it may contain the SAE id and the key id UUID. It must not contain the 32 key octets |
| TC-0450 | Advanced | L12: the hash compare for this link | CONFIRM is sent only when the two KMEs differ, and that JSON has no key octets. An intra-KME link compares the hash inside the one KME |
| TC-0451 | Advanced | L12: application data uses this link as the direct path | no ext_keys request is sent for this pair |
| TC-0452 | Advanced | L12: Get key while the pool for this SAE is empty and another SAE on the node has keys | HTTP 503 for this SAE. The other SAE's blocks stay |
| TC-0453 | Advanced | L12: the master SAE sends the key octets inside HINT | the peer discards the HINT and does not call dec_keys |
| TC-0454 | Advanced | L12: Content-Type on enc_keys is not application/json | HTTP 400 |
| TC-0455 | Advanced | L12: HTTP 401 on dec_keys | no JSON body and no key |
| TC-0456 | Advanced | L12: status after both SAEs have read the block and the KME is still up | installed is present. stored_key_count dropped by one. The page and the GET body omit the key id |

## Link L13

| ID | Level | Setup | Result |
| --- | --- | --- | --- |
| TC-0457 | Advanced | L13: deposit from the local SAE to its home KME | HTTP 200 on the home KME. The other KME does not store this deposit |
| TC-0458 | Advanced | L13: Get status after one block is ready | stored_key_count is 1. The Status object includes every clause 6.1 field. No key_ID |
| TC-0459 | Advanced | L13: POST enc_keys {"number":1,"size":256} | HTTP 200 Key container. key_ID is UUID text. key is Base64 of 32 octets. The KME deletes its copy |
| TC-0460 | Advanced | L13: HINT on the L2 pipe | the body is the clause 6.4 object and nothing else. The peer posts those bytes to dec_keys |
| TC-0461 | Advanced | L13: POST dec_keys with that HINT body | HTTP 200 and the same 32 octets. The KME deletes its copy |
| TC-0462 | Advanced | L13: a second dec_keys for that key_ID | HTTP 400, message one or more keys specified are not found on KME |
| TC-0463 | Advanced | L13: one key bit flipped before the hash compare | both copies are deleted. A later Get key is HTTP 503, message no key available for this slave SAE |
| TC-0464 | Advanced | L13: the block stays unread for 31 seconds | both KME copies are deleted. The next Get status shows the lower count and a new run may start |
| TC-0465 | Advanced | L13: four ready blocks | stored_key_count is 4. No fifth photon run. A fifth deposit is HTTP 409 |
| TC-0466 | Advanced | L13: peer SAE is down | no photon run starts on this link. Other links on the same node still refill |
| TC-0467 | Advanced | L13: both SAEs have installed the key and both KMEs then stop | a payload still encrypts. No Get key is sent. Status says installed present and does not show the key id |
| TC-0468 | Advanced | L13: only one SAE has read the block when its KME stops, then 31 seconds pass | the hold is wiped. Nothing is installed. No payload is sent |
| TC-0469 | Advanced | L13: L2 ClientHello offers only TLS 1.2 | the handshake closes before HINT or application data |
| TC-0470 | Advanced | L13: L2 ClientHello omits group 4588 | the handshake closes |
| TC-0471 | Advanced | L13: L2 certificate subject is not the commissioned peer | the handshake closes. The stored peer id is unchanged |
| TC-0472 | Advanced | L13: the write sequence reaches 2^20 minus 1 | KeyUpdate runs before the next record. stored_key_count is unchanged |
| TC-0473 | Advanced | L13: the same TLS record sequence is presented again | the record is dropped |
| TC-0474 | Advanced | L13: a RESTCONF body for this SAE contains 32 key octets | HTTP 400. This link's KME table is unchanged |
| TC-0475 | Advanced | L13: the SAE id is placed in the URL percent-encoded | the KME accepts it. The text form still matches the certificate subject |
| TC-0476 | Advanced | L13: POST enc_keys with size 255 | HTTP 400, message size shall be a multiple of 8. This link's pool is unchanged |
| TC-0477 | Advanced | L13: a photon abort on this link | this SAE returns to armed and waits one QLN_KEY_LIFE. Other SAEs on the node stay in their states |
| TC-0478 | Advanced | L13: intercept-resend on this link only | this link aborts and stores no block. The other fourteen links are not aborted by this run |
| TC-0479 | Advanced | L13: this node restarts after the key was installed | this SAE's installed key is gone. It was not on disk |
| TC-0480 | Advanced | L13: a fault is injected on this SAE | every other SAE file on the same node keeps its state, its hold, and its installed key |
| TC-0481 | Advanced | L13: a log line is emitted for this link at supply time | it may contain the SAE id and the key id UUID. It must not contain the 32 key octets |
| TC-0482 | Advanced | L13: the hash compare for this link | CONFIRM is sent only when the two KMEs differ, and that JSON has no key octets. An intra-KME link compares the hash inside the one KME |
| TC-0483 | Advanced | L13: application data uses this link as the direct path | no ext_keys request is sent for this pair |
| TC-0484 | Advanced | L13: Get key while the pool for this SAE is empty and another SAE on the node has keys | HTTP 503 for this SAE. The other SAE's blocks stay |
| TC-0485 | Advanced | L13: the master SAE sends the key octets inside HINT | the peer discards the HINT and does not call dec_keys |
| TC-0486 | Advanced | L13: Content-Type on enc_keys is not application/json | HTTP 400 |
| TC-0487 | Advanced | L13: HTTP 401 on dec_keys | no JSON body and no key |
| TC-0488 | Advanced | L13: status after both SAEs have read the block and the KME is still up | installed is present. stored_key_count dropped by one. The page and the GET body omit the key id |

## Link L14

| ID | Level | Setup | Result |
| --- | --- | --- | --- |
| TC-0489 | Advanced | L14: deposit from the local SAE to its home KME | HTTP 200 on the home KME. The other KME does not store this deposit |
| TC-0490 | Advanced | L14: Get status after one block is ready | stored_key_count is 1. The Status object includes every clause 6.1 field. No key_ID |
| TC-0491 | Advanced | L14: POST enc_keys {"number":1,"size":256} | HTTP 200 Key container. key_ID is UUID text. key is Base64 of 32 octets. The KME deletes its copy |
| TC-0492 | Advanced | L14: HINT on the L2 pipe | the body is the clause 6.4 object and nothing else. The peer posts those bytes to dec_keys |
| TC-0493 | Advanced | L14: POST dec_keys with that HINT body | HTTP 200 and the same 32 octets. The KME deletes its copy |
| TC-0494 | Advanced | L14: a second dec_keys for that key_ID | HTTP 400, message one or more keys specified are not found on KME |
| TC-0495 | Advanced | L14: one key bit flipped before the hash compare | both copies are deleted. A later Get key is HTTP 503, message no key available for this slave SAE |
| TC-0496 | Advanced | L14: the block stays unread for 31 seconds | both KME copies are deleted. The next Get status shows the lower count and a new run may start |
| TC-0497 | Advanced | L14: four ready blocks | stored_key_count is 4. No fifth photon run. A fifth deposit is HTTP 409 |
| TC-0498 | Advanced | L14: peer SAE is down | no photon run starts on this link. Other links on the same node still refill |
| TC-0499 | Advanced | L14: both SAEs have installed the key and both KMEs then stop | a payload still encrypts. No Get key is sent. Status says installed present and does not show the key id |
| TC-0500 | Advanced | L14: only one SAE has read the block when its KME stops, then 31 seconds pass | the hold is wiped. Nothing is installed. No payload is sent |
| TC-0501 | Advanced | L14: L2 ClientHello offers only TLS 1.2 | the handshake closes before HINT or application data |
| TC-0502 | Advanced | L14: L2 ClientHello omits group 4588 | the handshake closes |
| TC-0503 | Advanced | L14: L2 certificate subject is not the commissioned peer | the handshake closes. The stored peer id is unchanged |
| TC-0504 | Advanced | L14: the write sequence reaches 2^20 minus 1 | KeyUpdate runs before the next record. stored_key_count is unchanged |
| TC-0505 | Advanced | L14: the same TLS record sequence is presented again | the record is dropped |
| TC-0506 | Advanced | L14: a RESTCONF body for this SAE contains 32 key octets | HTTP 400. This link's KME table is unchanged |
| TC-0507 | Advanced | L14: the SAE id is placed in the URL percent-encoded | the KME accepts it. The text form still matches the certificate subject |
| TC-0508 | Advanced | L14: POST enc_keys with size 255 | HTTP 400, message size shall be a multiple of 8. This link's pool is unchanged |
| TC-0509 | Advanced | L14: a photon abort on this link | this SAE returns to armed and waits one QLN_KEY_LIFE. Other SAEs on the node stay in their states |
| TC-0510 | Advanced | L14: intercept-resend on this link only | this link aborts and stores no block. The other fourteen links are not aborted by this run |
| TC-0511 | Advanced | L14: this node restarts after the key was installed | this SAE's installed key is gone. It was not on disk |
| TC-0512 | Advanced | L14: a fault is injected on this SAE | every other SAE file on the same node keeps its state, its hold, and its installed key |
| TC-0513 | Advanced | L14: a log line is emitted for this link at supply time | it may contain the SAE id and the key id UUID. It must not contain the 32 key octets |
| TC-0514 | Advanced | L14: the hash compare for this link | CONFIRM is sent only when the two KMEs differ, and that JSON has no key octets. An intra-KME link compares the hash inside the one KME |
| TC-0515 | Advanced | L14: application data uses this link as the direct path | no ext_keys request is sent for this pair |
| TC-0516 | Advanced | L14: Get key while the pool for this SAE is empty and another SAE on the node has keys | HTTP 503 for this SAE. The other SAE's blocks stay |
| TC-0517 | Advanced | L14: the master SAE sends the key octets inside HINT | the peer discards the HINT and does not call dec_keys |
| TC-0518 | Advanced | L14: Content-Type on enc_keys is not application/json | HTTP 400 |
| TC-0519 | Advanced | L14: HTTP 401 on dec_keys | no JSON body and no key |
| TC-0520 | Advanced | L14: status after both SAEs have read the block and the KME is still up | installed is present. stored_key_count dropped by one. The page and the GET body omit the key id |

## Link L15

| ID | Level | Setup | Result |
| --- | --- | --- | --- |
| TC-0521 | Advanced | L15: deposit from the local SAE to its home KME | HTTP 200 on the home KME. The other KME does not store this deposit |
| TC-0522 | Advanced | L15: Get status after one block is ready | stored_key_count is 1. The Status object includes every clause 6.1 field. No key_ID |
| TC-0523 | Advanced | L15: POST enc_keys {"number":1,"size":256} | HTTP 200 Key container. key_ID is UUID text. key is Base64 of 32 octets. The KME deletes its copy |
| TC-0524 | Advanced | L15: HINT on the L2 pipe | the body is the clause 6.4 object and nothing else. The peer posts those bytes to dec_keys |
| TC-0525 | Advanced | L15: POST dec_keys with that HINT body | HTTP 200 and the same 32 octets. The KME deletes its copy |
| TC-0526 | Advanced | L15: a second dec_keys for that key_ID | HTTP 400, message one or more keys specified are not found on KME |
| TC-0527 | Advanced | L15: one key bit flipped before the hash compare | both copies are deleted. A later Get key is HTTP 503, message no key available for this slave SAE |
| TC-0528 | Advanced | L15: the block stays unread for 31 seconds | both KME copies are deleted. The next Get status shows the lower count and a new run may start |
| TC-0529 | Advanced | L15: four ready blocks | stored_key_count is 4. No fifth photon run. A fifth deposit is HTTP 409 |
| TC-0530 | Advanced | L15: peer SAE is down | no photon run starts on this link. Other links on the same node still refill |
| TC-0531 | Advanced | L15: both SAEs have installed the key and both KMEs then stop | a payload still encrypts. No Get key is sent. Status says installed present and does not show the key id |
| TC-0532 | Advanced | L15: only one SAE has read the block when its KME stops, then 31 seconds pass | the hold is wiped. Nothing is installed. No payload is sent |
| TC-0533 | Advanced | L15: L2 ClientHello offers only TLS 1.2 | the handshake closes before HINT or application data |
| TC-0534 | Advanced | L15: L2 ClientHello omits group 4588 | the handshake closes |
| TC-0535 | Advanced | L15: L2 certificate subject is not the commissioned peer | the handshake closes. The stored peer id is unchanged |
| TC-0536 | Advanced | L15: the write sequence reaches 2^20 minus 1 | KeyUpdate runs before the next record. stored_key_count is unchanged |
| TC-0537 | Advanced | L15: the same TLS record sequence is presented again | the record is dropped |
| TC-0538 | Advanced | L15: a RESTCONF body for this SAE contains 32 key octets | HTTP 400. This link's KME table is unchanged |
| TC-0539 | Advanced | L15: the SAE id is placed in the URL percent-encoded | the KME accepts it. The text form still matches the certificate subject |
| TC-0540 | Advanced | L15: POST enc_keys with size 255 | HTTP 400, message size shall be a multiple of 8. This link's pool is unchanged |
| TC-0541 | Advanced | L15: a photon abort on this link | this SAE returns to armed and waits one QLN_KEY_LIFE. Other SAEs on the node stay in their states |
| TC-0542 | Advanced | L15: intercept-resend on this link only | this link aborts and stores no block. The other fourteen links are not aborted by this run |
| TC-0543 | Advanced | L15: this node restarts after the key was installed | this SAE's installed key is gone. It was not on disk |
| TC-0544 | Advanced | L15: a fault is injected on this SAE | every other SAE file on the same node keeps its state, its hold, and its installed key |
| TC-0545 | Advanced | L15: a log line is emitted for this link at supply time | it may contain the SAE id and the key id UUID. It must not contain the 32 key octets |
| TC-0546 | Advanced | L15: the hash compare for this link | CONFIRM is sent only when the two KMEs differ, and that JSON has no key octets. An intra-KME link compares the hash inside the one KME |
| TC-0547 | Advanced | L15: application data uses this link as the direct path | no ext_keys request is sent for this pair |
| TC-0548 | Advanced | L15: Get key while the pool for this SAE is empty and another SAE on the node has keys | HTTP 503 for this SAE. The other SAE's blocks stay |
| TC-0549 | Advanced | L15: the master SAE sends the key octets inside HINT | the peer discards the HINT and does not call dec_keys |
| TC-0550 | Advanced | L15: Content-Type on enc_keys is not application/json | HTTP 400 |
| TC-0551 | Advanced | L15: HTTP 401 on dec_keys | no JSON body and no key |
| TC-0552 | Advanced | L15: status after both SAEs have read the block and the KME is still up | installed is present. stored_key_count dropped by one. The page and the GET body omit the key id |

## Link L16

| ID | Level | Setup | Result |
| --- | --- | --- | --- |
| TC-0553 | Advanced | L16: deposit from the local SAE to its home KME | HTTP 200 on the home KME. The other KME does not store this deposit |
| TC-0554 | Advanced | L16: Get status after one block is ready | stored_key_count is 1. The Status object includes every clause 6.1 field. No key_ID |
| TC-0555 | Advanced | L16: POST enc_keys {"number":1,"size":256} | HTTP 200 Key container. key_ID is UUID text. key is Base64 of 32 octets. The KME deletes its copy |
| TC-0556 | Advanced | L16: HINT on the L2 pipe | the body is the clause 6.4 object and nothing else. The peer posts those bytes to dec_keys |
| TC-0557 | Advanced | L16: POST dec_keys with that HINT body | HTTP 200 and the same 32 octets. The KME deletes its copy |
| TC-0558 | Advanced | L16: a second dec_keys for that key_ID | HTTP 400, message one or more keys specified are not found on KME |
| TC-0559 | Advanced | L16: one key bit flipped before the hash compare | both copies are deleted. A later Get key is HTTP 503, message no key available for this slave SAE |
| TC-0560 | Advanced | L16: the block stays unread for 31 seconds | both KME copies are deleted. The next Get status shows the lower count and a new run may start |
| TC-0561 | Advanced | L16: four ready blocks | stored_key_count is 4. No fifth photon run. A fifth deposit is HTTP 409 |
| TC-0562 | Advanced | L16: peer SAE is down | no photon run starts on this link. Other links on the same node still refill |
| TC-0563 | Advanced | L16: both SAEs have installed the key and both KMEs then stop | a payload still encrypts. No Get key is sent. Status says installed present and does not show the key id |
| TC-0564 | Advanced | L16: only one SAE has read the block when its KME stops, then 31 seconds pass | the hold is wiped. Nothing is installed. No payload is sent |
| TC-0565 | Advanced | L16: L2 ClientHello offers only TLS 1.2 | the handshake closes before HINT or application data |
| TC-0566 | Advanced | L16: L2 ClientHello omits group 4588 | the handshake closes |
| TC-0567 | Advanced | L16: L2 certificate subject is not the commissioned peer | the handshake closes. The stored peer id is unchanged |
| TC-0568 | Advanced | L16: the write sequence reaches 2^20 minus 1 | KeyUpdate runs before the next record. stored_key_count is unchanged |
| TC-0569 | Advanced | L16: the same TLS record sequence is presented again | the record is dropped |
| TC-0570 | Advanced | L16: a RESTCONF body for this SAE contains 32 key octets | HTTP 400. This link's KME table is unchanged |
| TC-0571 | Advanced | L16: the SAE id is placed in the URL percent-encoded | the KME accepts it. The text form still matches the certificate subject |
| TC-0572 | Advanced | L16: POST enc_keys with size 255 | HTTP 400, message size shall be a multiple of 8. This link's pool is unchanged |
| TC-0573 | Advanced | L16: a photon abort on this link | this SAE returns to armed and waits one QLN_KEY_LIFE. Other SAEs on the node stay in their states |
| TC-0574 | Advanced | L16: intercept-resend on this link only | this link aborts and stores no block. The other fourteen links are not aborted by this run |
| TC-0575 | Advanced | L16: this node restarts after the key was installed | this SAE's installed key is gone. It was not on disk |
| TC-0576 | Advanced | L16: a fault is injected on this SAE | every other SAE file on the same node keeps its state, its hold, and its installed key |
| TC-0577 | Advanced | L16: a log line is emitted for this link at supply time | it may contain the SAE id and the key id UUID. It must not contain the 32 key octets |
| TC-0578 | Advanced | L16: the hash compare for this link | CONFIRM is sent only when the two KMEs differ, and that JSON has no key octets. An intra-KME link compares the hash inside the one KME |
| TC-0579 | Advanced | L16: application data uses this link as the direct path | no ext_keys request is sent for this pair |
| TC-0580 | Advanced | L16: Get key while the pool for this SAE is empty and another SAE on the node has keys | HTTP 503 for this SAE. The other SAE's blocks stay |
| TC-0581 | Advanced | L16: the master SAE sends the key octets inside HINT | the peer discards the HINT and does not call dec_keys |
| TC-0582 | Advanced | L16: Content-Type on enc_keys is not application/json | HTTP 400 |
| TC-0583 | Advanced | L16: HTTP 401 on dec_keys | no JSON body and no key |
| TC-0584 | Advanced | L16: status after both SAEs have read the block and the KME is still up | installed is present. stored_key_count dropped by one. The page and the GET body omit the key id |

## Link L23

| ID | Level | Setup | Result |
| --- | --- | --- | --- |
| TC-0585 | Advanced | L23: deposit from the local SAE to its home KME | HTTP 200 on the home KME. The other KME does not store this deposit |
| TC-0586 | Advanced | L23: Get status after one block is ready | stored_key_count is 1. The Status object includes every clause 6.1 field. No key_ID |
| TC-0587 | Advanced | L23: POST enc_keys {"number":1,"size":256} | HTTP 200 Key container. key_ID is UUID text. key is Base64 of 32 octets. The KME deletes its copy |
| TC-0588 | Advanced | L23: HINT on the L2 pipe | the body is the clause 6.4 object and nothing else. The peer posts those bytes to dec_keys |
| TC-0589 | Advanced | L23: POST dec_keys with that HINT body | HTTP 200 and the same 32 octets. The KME deletes its copy |
| TC-0590 | Advanced | L23: a second dec_keys for that key_ID | HTTP 400, message one or more keys specified are not found on KME |
| TC-0591 | Advanced | L23: one key bit flipped before the hash compare | both copies are deleted. A later Get key is HTTP 503, message no key available for this slave SAE |
| TC-0592 | Advanced | L23: the block stays unread for 31 seconds | both KME copies are deleted. The next Get status shows the lower count and a new run may start |
| TC-0593 | Advanced | L23: four ready blocks | stored_key_count is 4. No fifth photon run. A fifth deposit is HTTP 409 |
| TC-0594 | Advanced | L23: peer SAE is down | no photon run starts on this link. Other links on the same node still refill |
| TC-0595 | Advanced | L23: both SAEs have installed the key and both KMEs then stop | a payload still encrypts. No Get key is sent. Status says installed present and does not show the key id |
| TC-0596 | Advanced | L23: only one SAE has read the block when its KME stops, then 31 seconds pass | the hold is wiped. Nothing is installed. No payload is sent |
| TC-0597 | Advanced | L23: L2 ClientHello offers only TLS 1.2 | the handshake closes before HINT or application data |
| TC-0598 | Advanced | L23: L2 ClientHello omits group 4588 | the handshake closes |
| TC-0599 | Advanced | L23: L2 certificate subject is not the commissioned peer | the handshake closes. The stored peer id is unchanged |
| TC-0600 | Advanced | L23: the write sequence reaches 2^20 minus 1 | KeyUpdate runs before the next record. stored_key_count is unchanged |
| TC-0601 | Advanced | L23: the same TLS record sequence is presented again | the record is dropped |
| TC-0602 | Advanced | L23: a RESTCONF body for this SAE contains 32 key octets | HTTP 400. This link's KME table is unchanged |
| TC-0603 | Advanced | L23: the SAE id is placed in the URL percent-encoded | the KME accepts it. The text form still matches the certificate subject |
| TC-0604 | Advanced | L23: POST enc_keys with size 255 | HTTP 400, message size shall be a multiple of 8. This link's pool is unchanged |
| TC-0605 | Advanced | L23: a photon abort on this link | this SAE returns to armed and waits one QLN_KEY_LIFE. Other SAEs on the node stay in their states |
| TC-0606 | Advanced | L23: intercept-resend on this link only | this link aborts and stores no block. The other fourteen links are not aborted by this run |
| TC-0607 | Advanced | L23: this node restarts after the key was installed | this SAE's installed key is gone. It was not on disk |
| TC-0608 | Advanced | L23: a fault is injected on this SAE | every other SAE file on the same node keeps its state, its hold, and its installed key |
| TC-0609 | Advanced | L23: a log line is emitted for this link at supply time | it may contain the SAE id and the key id UUID. It must not contain the 32 key octets |
| TC-0610 | Advanced | L23: the hash compare for this link | CONFIRM is sent only when the two KMEs differ, and that JSON has no key octets. An intra-KME link compares the hash inside the one KME |
| TC-0611 | Advanced | L23: application data uses this link as the direct path | no ext_keys request is sent for this pair |
| TC-0612 | Advanced | L23: Get key while the pool for this SAE is empty and another SAE on the node has keys | HTTP 503 for this SAE. The other SAE's blocks stay |
| TC-0613 | Advanced | L23: the master SAE sends the key octets inside HINT | the peer discards the HINT and does not call dec_keys |
| TC-0614 | Advanced | L23: Content-Type on enc_keys is not application/json | HTTP 400 |
| TC-0615 | Advanced | L23: HTTP 401 on dec_keys | no JSON body and no key |
| TC-0616 | Advanced | L23: status after both SAEs have read the block and the KME is still up | installed is present. stored_key_count dropped by one. The page and the GET body omit the key id |

## Link L24

| ID | Level | Setup | Result |
| --- | --- | --- | --- |
| TC-0617 | Advanced | L24: deposit from the local SAE to its home KME | HTTP 200 on the home KME. The other KME does not store this deposit |
| TC-0618 | Advanced | L24: Get status after one block is ready | stored_key_count is 1. The Status object includes every clause 6.1 field. No key_ID |
| TC-0619 | Advanced | L24: POST enc_keys {"number":1,"size":256} | HTTP 200 Key container. key_ID is UUID text. key is Base64 of 32 octets. The KME deletes its copy |
| TC-0620 | Advanced | L24: HINT on the L2 pipe | the body is the clause 6.4 object and nothing else. The peer posts those bytes to dec_keys |
| TC-0621 | Advanced | L24: POST dec_keys with that HINT body | HTTP 200 and the same 32 octets. The KME deletes its copy |
| TC-0622 | Advanced | L24: a second dec_keys for that key_ID | HTTP 400, message one or more keys specified are not found on KME |
| TC-0623 | Advanced | L24: one key bit flipped before the hash compare | both copies are deleted. A later Get key is HTTP 503, message no key available for this slave SAE |
| TC-0624 | Advanced | L24: the block stays unread for 31 seconds | both KME copies are deleted. The next Get status shows the lower count and a new run may start |
| TC-0625 | Advanced | L24: four ready blocks | stored_key_count is 4. No fifth photon run. A fifth deposit is HTTP 409 |
| TC-0626 | Advanced | L24: peer SAE is down | no photon run starts on this link. Other links on the same node still refill |
| TC-0627 | Advanced | L24: both SAEs have installed the key and both KMEs then stop | a payload still encrypts. No Get key is sent. Status says installed present and does not show the key id |
| TC-0628 | Advanced | L24: only one SAE has read the block when its KME stops, then 31 seconds pass | the hold is wiped. Nothing is installed. No payload is sent |
| TC-0629 | Advanced | L24: L2 ClientHello offers only TLS 1.2 | the handshake closes before HINT or application data |
| TC-0630 | Advanced | L24: L2 ClientHello omits group 4588 | the handshake closes |
| TC-0631 | Advanced | L24: L2 certificate subject is not the commissioned peer | the handshake closes. The stored peer id is unchanged |
| TC-0632 | Advanced | L24: the write sequence reaches 2^20 minus 1 | KeyUpdate runs before the next record. stored_key_count is unchanged |
| TC-0633 | Advanced | L24: the same TLS record sequence is presented again | the record is dropped |
| TC-0634 | Advanced | L24: a RESTCONF body for this SAE contains 32 key octets | HTTP 400. This link's KME table is unchanged |
| TC-0635 | Advanced | L24: the SAE id is placed in the URL percent-encoded | the KME accepts it. The text form still matches the certificate subject |
| TC-0636 | Advanced | L24: POST enc_keys with size 255 | HTTP 400, message size shall be a multiple of 8. This link's pool is unchanged |
| TC-0637 | Advanced | L24: a photon abort on this link | this SAE returns to armed and waits one QLN_KEY_LIFE. Other SAEs on the node stay in their states |
| TC-0638 | Advanced | L24: intercept-resend on this link only | this link aborts and stores no block. The other fourteen links are not aborted by this run |
| TC-0639 | Advanced | L24: this node restarts after the key was installed | this SAE's installed key is gone. It was not on disk |
| TC-0640 | Advanced | L24: a fault is injected on this SAE | every other SAE file on the same node keeps its state, its hold, and its installed key |
| TC-0641 | Advanced | L24: a log line is emitted for this link at supply time | it may contain the SAE id and the key id UUID. It must not contain the 32 key octets |
| TC-0642 | Advanced | L24: the hash compare for this link | CONFIRM is sent only when the two KMEs differ, and that JSON has no key octets. An intra-KME link compares the hash inside the one KME |
| TC-0643 | Advanced | L24: application data uses this link as the direct path | no ext_keys request is sent for this pair |
| TC-0644 | Advanced | L24: Get key while the pool for this SAE is empty and another SAE on the node has keys | HTTP 503 for this SAE. The other SAE's blocks stay |
| TC-0645 | Advanced | L24: the master SAE sends the key octets inside HINT | the peer discards the HINT and does not call dec_keys |
| TC-0646 | Advanced | L24: Content-Type on enc_keys is not application/json | HTTP 400 |
| TC-0647 | Advanced | L24: HTTP 401 on dec_keys | no JSON body and no key |
| TC-0648 | Advanced | L24: status after both SAEs have read the block and the KME is still up | installed is present. stored_key_count dropped by one. The page and the GET body omit the key id |

## Link L25

| ID | Level | Setup | Result |
| --- | --- | --- | --- |
| TC-0649 | Advanced | L25: deposit from the local SAE to its home KME | HTTP 200 on the home KME. The other KME does not store this deposit |
| TC-0650 | Advanced | L25: Get status after one block is ready | stored_key_count is 1. The Status object includes every clause 6.1 field. No key_ID |
| TC-0651 | Advanced | L25: POST enc_keys {"number":1,"size":256} | HTTP 200 Key container. key_ID is UUID text. key is Base64 of 32 octets. The KME deletes its copy |
| TC-0652 | Advanced | L25: HINT on the L2 pipe | the body is the clause 6.4 object and nothing else. The peer posts those bytes to dec_keys |
| TC-0653 | Advanced | L25: POST dec_keys with that HINT body | HTTP 200 and the same 32 octets. The KME deletes its copy |
| TC-0654 | Advanced | L25: a second dec_keys for that key_ID | HTTP 400, message one or more keys specified are not found on KME |
| TC-0655 | Advanced | L25: one key bit flipped before the hash compare | both copies are deleted. A later Get key is HTTP 503, message no key available for this slave SAE |
| TC-0656 | Advanced | L25: the block stays unread for 31 seconds | both KME copies are deleted. The next Get status shows the lower count and a new run may start |
| TC-0657 | Advanced | L25: four ready blocks | stored_key_count is 4. No fifth photon run. A fifth deposit is HTTP 409 |
| TC-0658 | Advanced | L25: peer SAE is down | no photon run starts on this link. Other links on the same node still refill |
| TC-0659 | Advanced | L25: both SAEs have installed the key and both KMEs then stop | a payload still encrypts. No Get key is sent. Status says installed present and does not show the key id |
| TC-0660 | Advanced | L25: only one SAE has read the block when its KME stops, then 31 seconds pass | the hold is wiped. Nothing is installed. No payload is sent |
| TC-0661 | Advanced | L25: L2 ClientHello offers only TLS 1.2 | the handshake closes before HINT or application data |
| TC-0662 | Advanced | L25: L2 ClientHello omits group 4588 | the handshake closes |
| TC-0663 | Advanced | L25: L2 certificate subject is not the commissioned peer | the handshake closes. The stored peer id is unchanged |
| TC-0664 | Advanced | L25: the write sequence reaches 2^20 minus 1 | KeyUpdate runs before the next record. stored_key_count is unchanged |
| TC-0665 | Advanced | L25: the same TLS record sequence is presented again | the record is dropped |
| TC-0666 | Advanced | L25: a RESTCONF body for this SAE contains 32 key octets | HTTP 400. This link's KME table is unchanged |
| TC-0667 | Advanced | L25: the SAE id is placed in the URL percent-encoded | the KME accepts it. The text form still matches the certificate subject |
| TC-0668 | Advanced | L25: POST enc_keys with size 255 | HTTP 400, message size shall be a multiple of 8. This link's pool is unchanged |
| TC-0669 | Advanced | L25: a photon abort on this link | this SAE returns to armed and waits one QLN_KEY_LIFE. Other SAEs on the node stay in their states |
| TC-0670 | Advanced | L25: intercept-resend on this link only | this link aborts and stores no block. The other fourteen links are not aborted by this run |
| TC-0671 | Advanced | L25: this node restarts after the key was installed | this SAE's installed key is gone. It was not on disk |
| TC-0672 | Advanced | L25: a fault is injected on this SAE | every other SAE file on the same node keeps its state, its hold, and its installed key |
| TC-0673 | Advanced | L25: a log line is emitted for this link at supply time | it may contain the SAE id and the key id UUID. It must not contain the 32 key octets |
| TC-0674 | Advanced | L25: the hash compare for this link | CONFIRM is sent only when the two KMEs differ, and that JSON has no key octets. An intra-KME link compares the hash inside the one KME |
| TC-0675 | Advanced | L25: application data uses this link as the direct path | no ext_keys request is sent for this pair |
| TC-0676 | Advanced | L25: Get key while the pool for this SAE is empty and another SAE on the node has keys | HTTP 503 for this SAE. The other SAE's blocks stay |
| TC-0677 | Advanced | L25: the master SAE sends the key octets inside HINT | the peer discards the HINT and does not call dec_keys |
| TC-0678 | Advanced | L25: Content-Type on enc_keys is not application/json | HTTP 400 |
| TC-0679 | Advanced | L25: HTTP 401 on dec_keys | no JSON body and no key |
| TC-0680 | Advanced | L25: status after both SAEs have read the block and the KME is still up | installed is present. stored_key_count dropped by one. The page and the GET body omit the key id |

## Link L26

| ID | Level | Setup | Result |
| --- | --- | --- | --- |
| TC-0681 | Advanced | L26: deposit from the local SAE to its home KME | HTTP 200 on the home KME. The other KME does not store this deposit |
| TC-0682 | Advanced | L26: Get status after one block is ready | stored_key_count is 1. The Status object includes every clause 6.1 field. No key_ID |
| TC-0683 | Advanced | L26: POST enc_keys {"number":1,"size":256} | HTTP 200 Key container. key_ID is UUID text. key is Base64 of 32 octets. The KME deletes its copy |
| TC-0684 | Advanced | L26: HINT on the L2 pipe | the body is the clause 6.4 object and nothing else. The peer posts those bytes to dec_keys |
| TC-0685 | Advanced | L26: POST dec_keys with that HINT body | HTTP 200 and the same 32 octets. The KME deletes its copy |
| TC-0686 | Advanced | L26: a second dec_keys for that key_ID | HTTP 400, message one or more keys specified are not found on KME |
| TC-0687 | Advanced | L26: one key bit flipped before the hash compare | both copies are deleted. A later Get key is HTTP 503, message no key available for this slave SAE |
| TC-0688 | Advanced | L26: the block stays unread for 31 seconds | both KME copies are deleted. The next Get status shows the lower count and a new run may start |
| TC-0689 | Advanced | L26: four ready blocks | stored_key_count is 4. No fifth photon run. A fifth deposit is HTTP 409 |
| TC-0690 | Advanced | L26: peer SAE is down | no photon run starts on this link. Other links on the same node still refill |
| TC-0691 | Advanced | L26: both SAEs have installed the key and both KMEs then stop | a payload still encrypts. No Get key is sent. Status says installed present and does not show the key id |
| TC-0692 | Advanced | L26: only one SAE has read the block when its KME stops, then 31 seconds pass | the hold is wiped. Nothing is installed. No payload is sent |
| TC-0693 | Advanced | L26: L2 ClientHello offers only TLS 1.2 | the handshake closes before HINT or application data |
| TC-0694 | Advanced | L26: L2 ClientHello omits group 4588 | the handshake closes |
| TC-0695 | Advanced | L26: L2 certificate subject is not the commissioned peer | the handshake closes. The stored peer id is unchanged |
| TC-0696 | Advanced | L26: the write sequence reaches 2^20 minus 1 | KeyUpdate runs before the next record. stored_key_count is unchanged |
| TC-0697 | Advanced | L26: the same TLS record sequence is presented again | the record is dropped |
| TC-0698 | Advanced | L26: a RESTCONF body for this SAE contains 32 key octets | HTTP 400. This link's KME table is unchanged |
| TC-0699 | Advanced | L26: the SAE id is placed in the URL percent-encoded | the KME accepts it. The text form still matches the certificate subject |
| TC-0700 | Advanced | L26: POST enc_keys with size 255 | HTTP 400, message size shall be a multiple of 8. This link's pool is unchanged |
| TC-0701 | Advanced | L26: a photon abort on this link | this SAE returns to armed and waits one QLN_KEY_LIFE. Other SAEs on the node stay in their states |
| TC-0702 | Advanced | L26: intercept-resend on this link only | this link aborts and stores no block. The other fourteen links are not aborted by this run |
| TC-0703 | Advanced | L26: this node restarts after the key was installed | this SAE's installed key is gone. It was not on disk |
| TC-0704 | Advanced | L26: a fault is injected on this SAE | every other SAE file on the same node keeps its state, its hold, and its installed key |
| TC-0705 | Advanced | L26: a log line is emitted for this link at supply time | it may contain the SAE id and the key id UUID. It must not contain the 32 key octets |
| TC-0706 | Advanced | L26: the hash compare for this link | CONFIRM is sent only when the two KMEs differ, and that JSON has no key octets. An intra-KME link compares the hash inside the one KME |
| TC-0707 | Advanced | L26: application data uses this link as the direct path | no ext_keys request is sent for this pair |
| TC-0708 | Advanced | L26: Get key while the pool for this SAE is empty and another SAE on the node has keys | HTTP 503 for this SAE. The other SAE's blocks stay |
| TC-0709 | Advanced | L26: the master SAE sends the key octets inside HINT | the peer discards the HINT and does not call dec_keys |
| TC-0710 | Advanced | L26: Content-Type on enc_keys is not application/json | HTTP 400 |
| TC-0711 | Advanced | L26: HTTP 401 on dec_keys | no JSON body and no key |
| TC-0712 | Advanced | L26: status after both SAEs have read the block and the KME is still up | installed is present. stored_key_count dropped by one. The page and the GET body omit the key id |

## Link L34

| ID | Level | Setup | Result |
| --- | --- | --- | --- |
| TC-0713 | Advanced | L34: deposit from the local SAE to its home KME | HTTP 200 on the home KME. The other KME does not store this deposit |
| TC-0714 | Advanced | L34: Get status after one block is ready | stored_key_count is 1. The Status object includes every clause 6.1 field. No key_ID |
| TC-0715 | Advanced | L34: POST enc_keys {"number":1,"size":256} | HTTP 200 Key container. key_ID is UUID text. key is Base64 of 32 octets. The KME deletes its copy |
| TC-0716 | Advanced | L34: HINT on the L2 pipe | the body is the clause 6.4 object and nothing else. The peer posts those bytes to dec_keys |
| TC-0717 | Advanced | L34: POST dec_keys with that HINT body | HTTP 200 and the same 32 octets. The KME deletes its copy |
| TC-0718 | Advanced | L34: a second dec_keys for that key_ID | HTTP 400, message one or more keys specified are not found on KME |
| TC-0719 | Advanced | L34: one key bit flipped before the hash compare | both copies are deleted. A later Get key is HTTP 503, message no key available for this slave SAE |
| TC-0720 | Advanced | L34: the block stays unread for 31 seconds | both KME copies are deleted. The next Get status shows the lower count and a new run may start |
| TC-0721 | Advanced | L34: four ready blocks | stored_key_count is 4. No fifth photon run. A fifth deposit is HTTP 409 |
| TC-0722 | Advanced | L34: peer SAE is down | no photon run starts on this link. Other links on the same node still refill |
| TC-0723 | Advanced | L34: both SAEs have installed the key and both KMEs then stop | a payload still encrypts. No Get key is sent. Status says installed present and does not show the key id |
| TC-0724 | Advanced | L34: only one SAE has read the block when its KME stops, then 31 seconds pass | the hold is wiped. Nothing is installed. No payload is sent |
| TC-0725 | Advanced | L34: L2 ClientHello offers only TLS 1.2 | the handshake closes before HINT or application data |
| TC-0726 | Advanced | L34: L2 ClientHello omits group 4588 | the handshake closes |
| TC-0727 | Advanced | L34: L2 certificate subject is not the commissioned peer | the handshake closes. The stored peer id is unchanged |
| TC-0728 | Advanced | L34: the write sequence reaches 2^20 minus 1 | KeyUpdate runs before the next record. stored_key_count is unchanged |
| TC-0729 | Advanced | L34: the same TLS record sequence is presented again | the record is dropped |
| TC-0730 | Advanced | L34: a RESTCONF body for this SAE contains 32 key octets | HTTP 400. This link's KME table is unchanged |
| TC-0731 | Advanced | L34: the SAE id is placed in the URL percent-encoded | the KME accepts it. The text form still matches the certificate subject |
| TC-0732 | Advanced | L34: POST enc_keys with size 255 | HTTP 400, message size shall be a multiple of 8. This link's pool is unchanged |
| TC-0733 | Advanced | L34: a photon abort on this link | this SAE returns to armed and waits one QLN_KEY_LIFE. Other SAEs on the node stay in their states |
| TC-0734 | Advanced | L34: intercept-resend on this link only | this link aborts and stores no block. The other fourteen links are not aborted by this run |
| TC-0735 | Advanced | L34: this node restarts after the key was installed | this SAE's installed key is gone. It was not on disk |
| TC-0736 | Advanced | L34: a fault is injected on this SAE | every other SAE file on the same node keeps its state, its hold, and its installed key |
| TC-0737 | Advanced | L34: a log line is emitted for this link at supply time | it may contain the SAE id and the key id UUID. It must not contain the 32 key octets |
| TC-0738 | Advanced | L34: the hash compare for this link | CONFIRM is sent only when the two KMEs differ, and that JSON has no key octets. An intra-KME link compares the hash inside the one KME |
| TC-0739 | Advanced | L34: application data uses this link as the direct path | no ext_keys request is sent for this pair |
| TC-0740 | Advanced | L34: Get key while the pool for this SAE is empty and another SAE on the node has keys | HTTP 503 for this SAE. The other SAE's blocks stay |
| TC-0741 | Advanced | L34: the master SAE sends the key octets inside HINT | the peer discards the HINT and does not call dec_keys |
| TC-0742 | Advanced | L34: Content-Type on enc_keys is not application/json | HTTP 400 |
| TC-0743 | Advanced | L34: HTTP 401 on dec_keys | no JSON body and no key |
| TC-0744 | Advanced | L34: status after both SAEs have read the block and the KME is still up | installed is present. stored_key_count dropped by one. The page and the GET body omit the key id |

## Link L35

| ID | Level | Setup | Result |
| --- | --- | --- | --- |
| TC-0745 | Advanced | L35: deposit from the local SAE to its home KME | HTTP 200 on the home KME. The other KME does not store this deposit |
| TC-0746 | Advanced | L35: Get status after one block is ready | stored_key_count is 1. The Status object includes every clause 6.1 field. No key_ID |
| TC-0747 | Advanced | L35: POST enc_keys {"number":1,"size":256} | HTTP 200 Key container. key_ID is UUID text. key is Base64 of 32 octets. The KME deletes its copy |
| TC-0748 | Advanced | L35: HINT on the L2 pipe | the body is the clause 6.4 object and nothing else. The peer posts those bytes to dec_keys |
| TC-0749 | Advanced | L35: POST dec_keys with that HINT body | HTTP 200 and the same 32 octets. The KME deletes its copy |
| TC-0750 | Advanced | L35: a second dec_keys for that key_ID | HTTP 400, message one or more keys specified are not found on KME |
| TC-0751 | Advanced | L35: one key bit flipped before the hash compare | both copies are deleted. A later Get key is HTTP 503, message no key available for this slave SAE |
| TC-0752 | Advanced | L35: the block stays unread for 31 seconds | both KME copies are deleted. The next Get status shows the lower count and a new run may start |
| TC-0753 | Advanced | L35: four ready blocks | stored_key_count is 4. No fifth photon run. A fifth deposit is HTTP 409 |
| TC-0754 | Advanced | L35: peer SAE is down | no photon run starts on this link. Other links on the same node still refill |
| TC-0755 | Advanced | L35: both SAEs have installed the key and both KMEs then stop | a payload still encrypts. No Get key is sent. Status says installed present and does not show the key id |
| TC-0756 | Advanced | L35: only one SAE has read the block when its KME stops, then 31 seconds pass | the hold is wiped. Nothing is installed. No payload is sent |
| TC-0757 | Advanced | L35: L2 ClientHello offers only TLS 1.2 | the handshake closes before HINT or application data |
| TC-0758 | Advanced | L35: L2 ClientHello omits group 4588 | the handshake closes |
| TC-0759 | Advanced | L35: L2 certificate subject is not the commissioned peer | the handshake closes. The stored peer id is unchanged |
| TC-0760 | Advanced | L35: the write sequence reaches 2^20 minus 1 | KeyUpdate runs before the next record. stored_key_count is unchanged |
| TC-0761 | Advanced | L35: the same TLS record sequence is presented again | the record is dropped |
| TC-0762 | Advanced | L35: a RESTCONF body for this SAE contains 32 key octets | HTTP 400. This link's KME table is unchanged |
| TC-0763 | Advanced | L35: the SAE id is placed in the URL percent-encoded | the KME accepts it. The text form still matches the certificate subject |
| TC-0764 | Advanced | L35: POST enc_keys with size 255 | HTTP 400, message size shall be a multiple of 8. This link's pool is unchanged |
| TC-0765 | Advanced | L35: a photon abort on this link | this SAE returns to armed and waits one QLN_KEY_LIFE. Other SAEs on the node stay in their states |
| TC-0766 | Advanced | L35: intercept-resend on this link only | this link aborts and stores no block. The other fourteen links are not aborted by this run |
| TC-0767 | Advanced | L35: this node restarts after the key was installed | this SAE's installed key is gone. It was not on disk |
| TC-0768 | Advanced | L35: a fault is injected on this SAE | every other SAE file on the same node keeps its state, its hold, and its installed key |
| TC-0769 | Advanced | L35: a log line is emitted for this link at supply time | it may contain the SAE id and the key id UUID. It must not contain the 32 key octets |
| TC-0770 | Advanced | L35: the hash compare for this link | CONFIRM is sent only when the two KMEs differ, and that JSON has no key octets. An intra-KME link compares the hash inside the one KME |
| TC-0771 | Advanced | L35: application data uses this link as the direct path | no ext_keys request is sent for this pair |
| TC-0772 | Advanced | L35: Get key while the pool for this SAE is empty and another SAE on the node has keys | HTTP 503 for this SAE. The other SAE's blocks stay |
| TC-0773 | Advanced | L35: the master SAE sends the key octets inside HINT | the peer discards the HINT and does not call dec_keys |
| TC-0774 | Advanced | L35: Content-Type on enc_keys is not application/json | HTTP 400 |
| TC-0775 | Advanced | L35: HTTP 401 on dec_keys | no JSON body and no key |
| TC-0776 | Advanced | L35: status after both SAEs have read the block and the KME is still up | installed is present. stored_key_count dropped by one. The page and the GET body omit the key id |

## Link L36

| ID | Level | Setup | Result |
| --- | --- | --- | --- |
| TC-0777 | Advanced | L36: deposit from the local SAE to its home KME | HTTP 200 on the home KME. The other KME does not store this deposit |
| TC-0778 | Advanced | L36: Get status after one block is ready | stored_key_count is 1. The Status object includes every clause 6.1 field. No key_ID |
| TC-0779 | Advanced | L36: POST enc_keys {"number":1,"size":256} | HTTP 200 Key container. key_ID is UUID text. key is Base64 of 32 octets. The KME deletes its copy |
| TC-0780 | Advanced | L36: HINT on the L2 pipe | the body is the clause 6.4 object and nothing else. The peer posts those bytes to dec_keys |
| TC-0781 | Advanced | L36: POST dec_keys with that HINT body | HTTP 200 and the same 32 octets. The KME deletes its copy |
| TC-0782 | Advanced | L36: a second dec_keys for that key_ID | HTTP 400, message one or more keys specified are not found on KME |
| TC-0783 | Advanced | L36: one key bit flipped before the hash compare | both copies are deleted. A later Get key is HTTP 503, message no key available for this slave SAE |
| TC-0784 | Advanced | L36: the block stays unread for 31 seconds | both KME copies are deleted. The next Get status shows the lower count and a new run may start |
| TC-0785 | Advanced | L36: four ready blocks | stored_key_count is 4. No fifth photon run. A fifth deposit is HTTP 409 |
| TC-0786 | Advanced | L36: peer SAE is down | no photon run starts on this link. Other links on the same node still refill |
| TC-0787 | Advanced | L36: both SAEs have installed the key and both KMEs then stop | a payload still encrypts. No Get key is sent. Status says installed present and does not show the key id |
| TC-0788 | Advanced | L36: only one SAE has read the block when its KME stops, then 31 seconds pass | the hold is wiped. Nothing is installed. No payload is sent |
| TC-0789 | Advanced | L36: L2 ClientHello offers only TLS 1.2 | the handshake closes before HINT or application data |
| TC-0790 | Advanced | L36: L2 ClientHello omits group 4588 | the handshake closes |
| TC-0791 | Advanced | L36: L2 certificate subject is not the commissioned peer | the handshake closes. The stored peer id is unchanged |
| TC-0792 | Advanced | L36: the write sequence reaches 2^20 minus 1 | KeyUpdate runs before the next record. stored_key_count is unchanged |
| TC-0793 | Advanced | L36: the same TLS record sequence is presented again | the record is dropped |
| TC-0794 | Advanced | L36: a RESTCONF body for this SAE contains 32 key octets | HTTP 400. This link's KME table is unchanged |
| TC-0795 | Advanced | L36: the SAE id is placed in the URL percent-encoded | the KME accepts it. The text form still matches the certificate subject |
| TC-0796 | Advanced | L36: POST enc_keys with size 255 | HTTP 400, message size shall be a multiple of 8. This link's pool is unchanged |
| TC-0797 | Advanced | L36: a photon abort on this link | this SAE returns to armed and waits one QLN_KEY_LIFE. Other SAEs on the node stay in their states |
| TC-0798 | Advanced | L36: intercept-resend on this link only | this link aborts and stores no block. The other fourteen links are not aborted by this run |
| TC-0799 | Advanced | L36: this node restarts after the key was installed | this SAE's installed key is gone. It was not on disk |
| TC-0800 | Advanced | L36: a fault is injected on this SAE | every other SAE file on the same node keeps its state, its hold, and its installed key |
| TC-0801 | Advanced | L36: a log line is emitted for this link at supply time | it may contain the SAE id and the key id UUID. It must not contain the 32 key octets |
| TC-0802 | Advanced | L36: the hash compare for this link | CONFIRM is sent only when the two KMEs differ, and that JSON has no key octets. An intra-KME link compares the hash inside the one KME |
| TC-0803 | Advanced | L36: application data uses this link as the direct path | no ext_keys request is sent for this pair |
| TC-0804 | Advanced | L36: Get key while the pool for this SAE is empty and another SAE on the node has keys | HTTP 503 for this SAE. The other SAE's blocks stay |
| TC-0805 | Advanced | L36: the master SAE sends the key octets inside HINT | the peer discards the HINT and does not call dec_keys |
| TC-0806 | Advanced | L36: Content-Type on enc_keys is not application/json | HTTP 400 |
| TC-0807 | Advanced | L36: HTTP 401 on dec_keys | no JSON body and no key |
| TC-0808 | Advanced | L36: status after both SAEs have read the block and the KME is still up | installed is present. stored_key_count dropped by one. The page and the GET body omit the key id |

## Link L45

| ID | Level | Setup | Result |
| --- | --- | --- | --- |
| TC-0809 | Advanced | L45: deposit from the local SAE to its home KME | HTTP 200 on the home KME. The other KME does not store this deposit |
| TC-0810 | Advanced | L45: Get status after one block is ready | stored_key_count is 1. The Status object includes every clause 6.1 field. No key_ID |
| TC-0811 | Advanced | L45: POST enc_keys {"number":1,"size":256} | HTTP 200 Key container. key_ID is UUID text. key is Base64 of 32 octets. The KME deletes its copy |
| TC-0812 | Advanced | L45: HINT on the L2 pipe | the body is the clause 6.4 object and nothing else. The peer posts those bytes to dec_keys |
| TC-0813 | Advanced | L45: POST dec_keys with that HINT body | HTTP 200 and the same 32 octets. The KME deletes its copy |
| TC-0814 | Advanced | L45: a second dec_keys for that key_ID | HTTP 400, message one or more keys specified are not found on KME |
| TC-0815 | Advanced | L45: one key bit flipped before the hash compare | both copies are deleted. A later Get key is HTTP 503, message no key available for this slave SAE |
| TC-0816 | Advanced | L45: the block stays unread for 31 seconds | both KME copies are deleted. The next Get status shows the lower count and a new run may start |
| TC-0817 | Advanced | L45: four ready blocks | stored_key_count is 4. No fifth photon run. A fifth deposit is HTTP 409 |
| TC-0818 | Advanced | L45: peer SAE is down | no photon run starts on this link. Other links on the same node still refill |
| TC-0819 | Advanced | L45: both SAEs have installed the key and both KMEs then stop | a payload still encrypts. No Get key is sent. Status says installed present and does not show the key id |
| TC-0820 | Advanced | L45: only one SAE has read the block when its KME stops, then 31 seconds pass | the hold is wiped. Nothing is installed. No payload is sent |
| TC-0821 | Advanced | L45: L2 ClientHello offers only TLS 1.2 | the handshake closes before HINT or application data |
| TC-0822 | Advanced | L45: L2 ClientHello omits group 4588 | the handshake closes |
| TC-0823 | Advanced | L45: L2 certificate subject is not the commissioned peer | the handshake closes. The stored peer id is unchanged |
| TC-0824 | Advanced | L45: the write sequence reaches 2^20 minus 1 | KeyUpdate runs before the next record. stored_key_count is unchanged |
| TC-0825 | Advanced | L45: the same TLS record sequence is presented again | the record is dropped |
| TC-0826 | Advanced | L45: a RESTCONF body for this SAE contains 32 key octets | HTTP 400. This link's KME table is unchanged |
| TC-0827 | Advanced | L45: the SAE id is placed in the URL percent-encoded | the KME accepts it. The text form still matches the certificate subject |
| TC-0828 | Advanced | L45: POST enc_keys with size 255 | HTTP 400, message size shall be a multiple of 8. This link's pool is unchanged |
| TC-0829 | Advanced | L45: a photon abort on this link | this SAE returns to armed and waits one QLN_KEY_LIFE. Other SAEs on the node stay in their states |
| TC-0830 | Advanced | L45: intercept-resend on this link only | this link aborts and stores no block. The other fourteen links are not aborted by this run |
| TC-0831 | Advanced | L45: this node restarts after the key was installed | this SAE's installed key is gone. It was not on disk |
| TC-0832 | Advanced | L45: a fault is injected on this SAE | every other SAE file on the same node keeps its state, its hold, and its installed key |
| TC-0833 | Advanced | L45: a log line is emitted for this link at supply time | it may contain the SAE id and the key id UUID. It must not contain the 32 key octets |
| TC-0834 | Advanced | L45: the hash compare for this link | CONFIRM is sent only when the two KMEs differ, and that JSON has no key octets. An intra-KME link compares the hash inside the one KME |
| TC-0835 | Advanced | L45: application data uses this link as the direct path | no ext_keys request is sent for this pair |
| TC-0836 | Advanced | L45: Get key while the pool for this SAE is empty and another SAE on the node has keys | HTTP 503 for this SAE. The other SAE's blocks stay |
| TC-0837 | Advanced | L45: the master SAE sends the key octets inside HINT | the peer discards the HINT and does not call dec_keys |
| TC-0838 | Advanced | L45: Content-Type on enc_keys is not application/json | HTTP 400 |
| TC-0839 | Advanced | L45: HTTP 401 on dec_keys | no JSON body and no key |
| TC-0840 | Advanced | L45: status after both SAEs have read the block and the KME is still up | installed is present. stored_key_count dropped by one. The page and the GET body omit the key id |

## Link L46

| ID | Level | Setup | Result |
| --- | --- | --- | --- |
| TC-0841 | Advanced | L46: deposit from the local SAE to its home KME | HTTP 200 on the home KME. The other KME does not store this deposit |
| TC-0842 | Advanced | L46: Get status after one block is ready | stored_key_count is 1. The Status object includes every clause 6.1 field. No key_ID |
| TC-0843 | Advanced | L46: POST enc_keys {"number":1,"size":256} | HTTP 200 Key container. key_ID is UUID text. key is Base64 of 32 octets. The KME deletes its copy |
| TC-0844 | Advanced | L46: HINT on the L2 pipe | the body is the clause 6.4 object and nothing else. The peer posts those bytes to dec_keys |
| TC-0845 | Advanced | L46: POST dec_keys with that HINT body | HTTP 200 and the same 32 octets. The KME deletes its copy |
| TC-0846 | Advanced | L46: a second dec_keys for that key_ID | HTTP 400, message one or more keys specified are not found on KME |
| TC-0847 | Advanced | L46: one key bit flipped before the hash compare | both copies are deleted. A later Get key is HTTP 503, message no key available for this slave SAE |
| TC-0848 | Advanced | L46: the block stays unread for 31 seconds | both KME copies are deleted. The next Get status shows the lower count and a new run may start |
| TC-0849 | Advanced | L46: four ready blocks | stored_key_count is 4. No fifth photon run. A fifth deposit is HTTP 409 |
| TC-0850 | Advanced | L46: peer SAE is down | no photon run starts on this link. Other links on the same node still refill |
| TC-0851 | Advanced | L46: both SAEs have installed the key and both KMEs then stop | a payload still encrypts. No Get key is sent. Status says installed present and does not show the key id |
| TC-0852 | Advanced | L46: only one SAE has read the block when its KME stops, then 31 seconds pass | the hold is wiped. Nothing is installed. No payload is sent |
| TC-0853 | Advanced | L46: L2 ClientHello offers only TLS 1.2 | the handshake closes before HINT or application data |
| TC-0854 | Advanced | L46: L2 ClientHello omits group 4588 | the handshake closes |
| TC-0855 | Advanced | L46: L2 certificate subject is not the commissioned peer | the handshake closes. The stored peer id is unchanged |
| TC-0856 | Advanced | L46: the write sequence reaches 2^20 minus 1 | KeyUpdate runs before the next record. stored_key_count is unchanged |
| TC-0857 | Advanced | L46: the same TLS record sequence is presented again | the record is dropped |
| TC-0858 | Advanced | L46: a RESTCONF body for this SAE contains 32 key octets | HTTP 400. This link's KME table is unchanged |
| TC-0859 | Advanced | L46: the SAE id is placed in the URL percent-encoded | the KME accepts it. The text form still matches the certificate subject |
| TC-0860 | Advanced | L46: POST enc_keys with size 255 | HTTP 400, message size shall be a multiple of 8. This link's pool is unchanged |
| TC-0861 | Advanced | L46: a photon abort on this link | this SAE returns to armed and waits one QLN_KEY_LIFE. Other SAEs on the node stay in their states |
| TC-0862 | Advanced | L46: intercept-resend on this link only | this link aborts and stores no block. The other fourteen links are not aborted by this run |
| TC-0863 | Advanced | L46: this node restarts after the key was installed | this SAE's installed key is gone. It was not on disk |
| TC-0864 | Advanced | L46: a fault is injected on this SAE | every other SAE file on the same node keeps its state, its hold, and its installed key |
| TC-0865 | Advanced | L46: a log line is emitted for this link at supply time | it may contain the SAE id and the key id UUID. It must not contain the 32 key octets |
| TC-0866 | Advanced | L46: the hash compare for this link | CONFIRM is sent only when the two KMEs differ, and that JSON has no key octets. An intra-KME link compares the hash inside the one KME |
| TC-0867 | Advanced | L46: application data uses this link as the direct path | no ext_keys request is sent for this pair |
| TC-0868 | Advanced | L46: Get key while the pool for this SAE is empty and another SAE on the node has keys | HTTP 503 for this SAE. The other SAE's blocks stay |
| TC-0869 | Advanced | L46: the master SAE sends the key octets inside HINT | the peer discards the HINT and does not call dec_keys |
| TC-0870 | Advanced | L46: Content-Type on enc_keys is not application/json | HTTP 400 |
| TC-0871 | Advanced | L46: HTTP 401 on dec_keys | no JSON body and no key |
| TC-0872 | Advanced | L46: status after both SAEs have read the block and the KME is still up | installed is present. stored_key_count dropped by one. The page and the GET body omit the key id |

## Link L56

| ID | Level | Setup | Result |
| --- | --- | --- | --- |
| TC-0873 | Advanced | L56: deposit from the local SAE to its home KME | HTTP 200 on the home KME. The other KME does not store this deposit |
| TC-0874 | Advanced | L56: Get status after one block is ready | stored_key_count is 1. The Status object includes every clause 6.1 field. No key_ID |
| TC-0875 | Advanced | L56: POST enc_keys {"number":1,"size":256} | HTTP 200 Key container. key_ID is UUID text. key is Base64 of 32 octets. The KME deletes its copy |
| TC-0876 | Advanced | L56: HINT on the L2 pipe | the body is the clause 6.4 object and nothing else. The peer posts those bytes to dec_keys |
| TC-0877 | Advanced | L56: POST dec_keys with that HINT body | HTTP 200 and the same 32 octets. The KME deletes its copy |
| TC-0878 | Advanced | L56: a second dec_keys for that key_ID | HTTP 400, message one or more keys specified are not found on KME |
| TC-0879 | Advanced | L56: one key bit flipped before the hash compare | both copies are deleted. A later Get key is HTTP 503, message no key available for this slave SAE |
| TC-0880 | Advanced | L56: the block stays unread for 31 seconds | both KME copies are deleted. The next Get status shows the lower count and a new run may start |
| TC-0881 | Advanced | L56: four ready blocks | stored_key_count is 4. No fifth photon run. A fifth deposit is HTTP 409 |
| TC-0882 | Advanced | L56: peer SAE is down | no photon run starts on this link. Other links on the same node still refill |
| TC-0883 | Advanced | L56: both SAEs have installed the key and both KMEs then stop | a payload still encrypts. No Get key is sent. Status says installed present and does not show the key id |
| TC-0884 | Advanced | L56: only one SAE has read the block when its KME stops, then 31 seconds pass | the hold is wiped. Nothing is installed. No payload is sent |
| TC-0885 | Advanced | L56: L2 ClientHello offers only TLS 1.2 | the handshake closes before HINT or application data |
| TC-0886 | Advanced | L56: L2 ClientHello omits group 4588 | the handshake closes |
| TC-0887 | Advanced | L56: L2 certificate subject is not the commissioned peer | the handshake closes. The stored peer id is unchanged |
| TC-0888 | Advanced | L56: the write sequence reaches 2^20 minus 1 | KeyUpdate runs before the next record. stored_key_count is unchanged |
| TC-0889 | Advanced | L56: the same TLS record sequence is presented again | the record is dropped |
| TC-0890 | Advanced | L56: a RESTCONF body for this SAE contains 32 key octets | HTTP 400. This link's KME table is unchanged |
| TC-0891 | Advanced | L56: the SAE id is placed in the URL percent-encoded | the KME accepts it. The text form still matches the certificate subject |
| TC-0892 | Advanced | L56: POST enc_keys with size 255 | HTTP 400, message size shall be a multiple of 8. This link's pool is unchanged |
| TC-0893 | Advanced | L56: a photon abort on this link | this SAE returns to armed and waits one QLN_KEY_LIFE. Other SAEs on the node stay in their states |
| TC-0894 | Advanced | L56: intercept-resend on this link only | this link aborts and stores no block. The other fourteen links are not aborted by this run |
| TC-0895 | Advanced | L56: this node restarts after the key was installed | this SAE's installed key is gone. It was not on disk |
| TC-0896 | Advanced | L56: a fault is injected on this SAE | every other SAE file on the same node keeps its state, its hold, and its installed key |
| TC-0897 | Advanced | L56: a log line is emitted for this link at supply time | it may contain the SAE id and the key id UUID. It must not contain the 32 key octets |
| TC-0898 | Advanced | L56: the hash compare for this link | CONFIRM is sent only when the two KMEs differ, and that JSON has no key octets. An intra-KME link compares the hash inside the one KME |
| TC-0899 | Advanced | L56: application data uses this link as the direct path | no ext_keys request is sent for this pair |
| TC-0900 | Advanced | L56: Get key while the pool for this SAE is empty and another SAE on the node has keys | HTTP 503 for this SAE. The other SAE's blocks stay |
| TC-0901 | Advanced | L56: the master SAE sends the key octets inside HINT | the peer discards the HINT and does not call dec_keys |
| TC-0902 | Advanced | L56: Content-Type on enc_keys is not application/json | HTTP 400 |
| TC-0903 | Advanced | L56: HTTP 401 on dec_keys | no JSON body and no key |
| TC-0904 | Advanced | L56: status after both SAEs have read the block and the KME is still up | installed is present. stored_key_count dropped by one. The page and the GET body omit the key id |

## Node N1

| ID | Level | Setup | Result |
| --- | --- | --- | --- |
| TC-0905 | Production | N1 at 10.0.1.1, home KME1 at 10.0.1.10: PUT qln:node | stores node_id, kme_id, and the KME address. The address is reachability, not an identifier |
| TC-0906 | Production | N1 at 10.0.1.1, home KME1 at 10.0.1.10: a SAE on this node opens ETSI 014 | the TCP connection goes to the KME address from the assignment |
| TC-0907 | Production | N1 at 10.0.1.1, home KME1 at 10.0.1.10: management ClientHello offers only TLS 1.2 | the handshake closes before RESTCONF |
| TC-0908 | Production | N1 at 10.0.1.1, home KME1 at 10.0.1.10: management ClientHello omits group 4588 | the handshake closes |
| TC-0909 | Production | N1 at 10.0.1.1, home KME1 at 10.0.1.10: the client certificate is not the QKMS | HTTP 401. The previous assignment stays |
| TC-0910 | Production | N1 at 10.0.1.1, home KME1 at 10.0.1.10: GET link status while the KME session is up | kme is up, beside node, link, and peer |
| TC-0911 | Production | N1 at 10.0.1.1, home KME1 at 10.0.1.10: the process restarts | durable rows remain. Holds and installed keys are empty |
| TC-0912 | Production | N1 at 10.0.1.1, home KME1 at 10.0.1.10: one SAE on this node is down | the node stays up |
| TC-0913 | Production | N1 at 10.0.1.1, home KME1 at 10.0.1.10: GET public-key | the body is the SAE id and Base64 of 1952 octets. The secret is absent |
| TC-0914 | Production | N1 at 10.0.1.1, home KME1 at 10.0.1.10: a ClientHello on L2 names a peer | the stored peer stays the one from the link PUT |

## Node N2

| ID | Level | Setup | Result |
| --- | --- | --- | --- |
| TC-0915 | Production | N2 at 10.0.1.2, home KME1 at 10.0.1.10: PUT qln:node | stores node_id, kme_id, and the KME address. The address is reachability, not an identifier |
| TC-0916 | Production | N2 at 10.0.1.2, home KME1 at 10.0.1.10: a SAE on this node opens ETSI 014 | the TCP connection goes to the KME address from the assignment |
| TC-0917 | Production | N2 at 10.0.1.2, home KME1 at 10.0.1.10: management ClientHello offers only TLS 1.2 | the handshake closes before RESTCONF |
| TC-0918 | Production | N2 at 10.0.1.2, home KME1 at 10.0.1.10: management ClientHello omits group 4588 | the handshake closes |
| TC-0919 | Production | N2 at 10.0.1.2, home KME1 at 10.0.1.10: the client certificate is not the QKMS | HTTP 401. The previous assignment stays |
| TC-0920 | Production | N2 at 10.0.1.2, home KME1 at 10.0.1.10: GET link status while the KME session is up | kme is up, beside node, link, and peer |
| TC-0921 | Production | N2 at 10.0.1.2, home KME1 at 10.0.1.10: the process restarts | durable rows remain. Holds and installed keys are empty |
| TC-0922 | Production | N2 at 10.0.1.2, home KME1 at 10.0.1.10: one SAE on this node is down | the node stays up |
| TC-0923 | Production | N2 at 10.0.1.2, home KME1 at 10.0.1.10: GET public-key | the body is the SAE id and Base64 of 1952 octets. The secret is absent |
| TC-0924 | Production | N2 at 10.0.1.2, home KME1 at 10.0.1.10: a ClientHello on L2 names a peer | the stored peer stays the one from the link PUT |

## Node N3

| ID | Level | Setup | Result |
| --- | --- | --- | --- |
| TC-0925 | Production | N3 at 10.0.2.1, home KME2 at 10.0.2.10: PUT qln:node | stores node_id, kme_id, and the KME address. The address is reachability, not an identifier |
| TC-0926 | Production | N3 at 10.0.2.1, home KME2 at 10.0.2.10: a SAE on this node opens ETSI 014 | the TCP connection goes to the KME address from the assignment |
| TC-0927 | Production | N3 at 10.0.2.1, home KME2 at 10.0.2.10: management ClientHello offers only TLS 1.2 | the handshake closes before RESTCONF |
| TC-0928 | Production | N3 at 10.0.2.1, home KME2 at 10.0.2.10: management ClientHello omits group 4588 | the handshake closes |
| TC-0929 | Production | N3 at 10.0.2.1, home KME2 at 10.0.2.10: the client certificate is not the QKMS | HTTP 401. The previous assignment stays |
| TC-0930 | Production | N3 at 10.0.2.1, home KME2 at 10.0.2.10: GET link status while the KME session is up | kme is up, beside node, link, and peer |
| TC-0931 | Production | N3 at 10.0.2.1, home KME2 at 10.0.2.10: the process restarts | durable rows remain. Holds and installed keys are empty |
| TC-0932 | Production | N3 at 10.0.2.1, home KME2 at 10.0.2.10: one SAE on this node is down | the node stays up |
| TC-0933 | Production | N3 at 10.0.2.1, home KME2 at 10.0.2.10: GET public-key | the body is the SAE id and Base64 of 1952 octets. The secret is absent |
| TC-0934 | Production | N3 at 10.0.2.1, home KME2 at 10.0.2.10: a ClientHello on L2 names a peer | the stored peer stays the one from the link PUT |

## Node N4

| ID | Level | Setup | Result |
| --- | --- | --- | --- |
| TC-0935 | Production | N4 at 10.0.2.2, home KME2 at 10.0.2.10: PUT qln:node | stores node_id, kme_id, and the KME address. The address is reachability, not an identifier |
| TC-0936 | Production | N4 at 10.0.2.2, home KME2 at 10.0.2.10: a SAE on this node opens ETSI 014 | the TCP connection goes to the KME address from the assignment |
| TC-0937 | Production | N4 at 10.0.2.2, home KME2 at 10.0.2.10: management ClientHello offers only TLS 1.2 | the handshake closes before RESTCONF |
| TC-0938 | Production | N4 at 10.0.2.2, home KME2 at 10.0.2.10: management ClientHello omits group 4588 | the handshake closes |
| TC-0939 | Production | N4 at 10.0.2.2, home KME2 at 10.0.2.10: the client certificate is not the QKMS | HTTP 401. The previous assignment stays |
| TC-0940 | Production | N4 at 10.0.2.2, home KME2 at 10.0.2.10: GET link status while the KME session is up | kme is up, beside node, link, and peer |
| TC-0941 | Production | N4 at 10.0.2.2, home KME2 at 10.0.2.10: the process restarts | durable rows remain. Holds and installed keys are empty |
| TC-0942 | Production | N4 at 10.0.2.2, home KME2 at 10.0.2.10: one SAE on this node is down | the node stays up |
| TC-0943 | Production | N4 at 10.0.2.2, home KME2 at 10.0.2.10: GET public-key | the body is the SAE id and Base64 of 1952 octets. The secret is absent |
| TC-0944 | Production | N4 at 10.0.2.2, home KME2 at 10.0.2.10: a ClientHello on L2 names a peer | the stored peer stays the one from the link PUT |

## Node N5

| ID | Level | Setup | Result |
| --- | --- | --- | --- |
| TC-0945 | Production | N5 at 10.0.3.1, home KME3 at 10.0.3.10: PUT qln:node | stores node_id, kme_id, and the KME address. The address is reachability, not an identifier |
| TC-0946 | Production | N5 at 10.0.3.1, home KME3 at 10.0.3.10: a SAE on this node opens ETSI 014 | the TCP connection goes to the KME address from the assignment |
| TC-0947 | Production | N5 at 10.0.3.1, home KME3 at 10.0.3.10: management ClientHello offers only TLS 1.2 | the handshake closes before RESTCONF |
| TC-0948 | Production | N5 at 10.0.3.1, home KME3 at 10.0.3.10: management ClientHello omits group 4588 | the handshake closes |
| TC-0949 | Production | N5 at 10.0.3.1, home KME3 at 10.0.3.10: the client certificate is not the QKMS | HTTP 401. The previous assignment stays |
| TC-0950 | Production | N5 at 10.0.3.1, home KME3 at 10.0.3.10: GET link status while the KME session is up | kme is up, beside node, link, and peer |
| TC-0951 | Production | N5 at 10.0.3.1, home KME3 at 10.0.3.10: the process restarts | durable rows remain. Holds and installed keys are empty |
| TC-0952 | Production | N5 at 10.0.3.1, home KME3 at 10.0.3.10: one SAE on this node is down | the node stays up |
| TC-0953 | Production | N5 at 10.0.3.1, home KME3 at 10.0.3.10: GET public-key | the body is the SAE id and Base64 of 1952 octets. The secret is absent |
| TC-0954 | Production | N5 at 10.0.3.1, home KME3 at 10.0.3.10: a ClientHello on L2 names a peer | the stored peer stays the one from the link PUT |

## Node N6

| ID | Level | Setup | Result |
| --- | --- | --- | --- |
| TC-0955 | Production | N6 at 10.0.3.2, home KME3 at 10.0.3.10: PUT qln:node | stores node_id, kme_id, and the KME address. The address is reachability, not an identifier |
| TC-0956 | Production | N6 at 10.0.3.2, home KME3 at 10.0.3.10: a SAE on this node opens ETSI 014 | the TCP connection goes to the KME address from the assignment |
| TC-0957 | Production | N6 at 10.0.3.2, home KME3 at 10.0.3.10: management ClientHello offers only TLS 1.2 | the handshake closes before RESTCONF |
| TC-0958 | Production | N6 at 10.0.3.2, home KME3 at 10.0.3.10: management ClientHello omits group 4588 | the handshake closes |
| TC-0959 | Production | N6 at 10.0.3.2, home KME3 at 10.0.3.10: the client certificate is not the QKMS | HTTP 401. The previous assignment stays |
| TC-0960 | Production | N6 at 10.0.3.2, home KME3 at 10.0.3.10: GET link status while the KME session is up | kme is up, beside node, link, and peer |
| TC-0961 | Production | N6 at 10.0.3.2, home KME3 at 10.0.3.10: the process restarts | durable rows remain. Holds and installed keys are empty |
| TC-0962 | Production | N6 at 10.0.3.2, home KME3 at 10.0.3.10: one SAE on this node is down | the node stays up |
| TC-0963 | Production | N6 at 10.0.3.2, home KME3 at 10.0.3.10: GET public-key | the body is the SAE id and Base64 of 1952 octets. The secret is absent |
| TC-0964 | Production | N6 at 10.0.3.2, home KME3 at 10.0.3.10: a ClientHello on L2 names a peer | the stored peer stays the one from the link PUT |

## KME1 to KME2

| ID | Level | Setup | Result |
| --- | --- | --- | --- |
| TC-0965 | Advanced | KME1 at 10.0.1.10 toward KME2 at 10.0.2.10: PUT qln:neighbor | the confirm session opens to that address only |
| TC-0966 | Advanced | KME1 at 10.0.1.10 toward KME2 at 10.0.2.10: GET /kmapi/versions | HTTP 200 and versions contains v1 |
| TC-0967 | Advanced | KME1 at 10.0.1.10 toward KME2 at 10.0.2.10: CONFIRM | key_ID and 64 hex digits. No key octets |
| TC-0968 | Advanced | KME1 at 10.0.1.10 toward KME2 at 10.0.2.10: CONFIRM for a SAE pair this session does not serve | dropped |
| TC-0969 | Advanced | KME1 at 10.0.1.10 toward KME2 at 10.0.2.10: a certificate subject that is not the neighbor | the handshake closes. The neighbor row is unchanged |
| TC-0970 | Advanced | KME1 at 10.0.1.10 toward KME2 at 10.0.2.10: POST ext_keys with key_ID instead of key_id | HTTP 400 problem_details |
| TC-0971 | Advanced | KME1 at 10.0.1.10 toward KME2 at 10.0.2.10: POST ext_keys with a direct pair that these two KMEs already both hold | the product path for a direct SAE does not send ext_keys |
| TC-0972 | Advanced | KME1 at 10.0.1.10 toward KME2 at 10.0.2.10: ack_status relayed | the origin may deliver the key. Hop blocks used for that relay are deleted |
| TC-0973 | Advanced | KME1 at 10.0.1.10 toward KME2 at 10.0.2.10: ack_status failed | the origin does not deliver. ext_keys/void follows |
| TC-0974 | Advanced | KME1 at 10.0.1.10 toward KME2 at 10.0.2.10: the session is down | no CONFIRM and no ext_keys are sent. The other neighbor session of each KME stays up |
| TC-0975 | Advanced | KME1 at 10.0.1.10 toward KME2 at 10.0.2.10: ext_keys value | Base64 of the 32 key octets. The field name is value |
| TC-0976 | Advanced | KME1 at 10.0.1.10 toward KME2 at 10.0.2.10: void key_ids as an array of objects | HTTP 400. key_ids is an array of UUID strings |

## KME1 to KME3

| ID | Level | Setup | Result |
| --- | --- | --- | --- |
| TC-0977 | Advanced | KME1 at 10.0.1.10 toward KME3 at 10.0.3.10: PUT qln:neighbor | the confirm session opens to that address only |
| TC-0978 | Advanced | KME1 at 10.0.1.10 toward KME3 at 10.0.3.10: GET /kmapi/versions | HTTP 200 and versions contains v1 |
| TC-0979 | Advanced | KME1 at 10.0.1.10 toward KME3 at 10.0.3.10: CONFIRM | key_ID and 64 hex digits. No key octets |
| TC-0980 | Advanced | KME1 at 10.0.1.10 toward KME3 at 10.0.3.10: CONFIRM for a SAE pair this session does not serve | dropped |
| TC-0981 | Advanced | KME1 at 10.0.1.10 toward KME3 at 10.0.3.10: a certificate subject that is not the neighbor | the handshake closes. The neighbor row is unchanged |
| TC-0982 | Advanced | KME1 at 10.0.1.10 toward KME3 at 10.0.3.10: POST ext_keys with key_ID instead of key_id | HTTP 400 problem_details |
| TC-0983 | Advanced | KME1 at 10.0.1.10 toward KME3 at 10.0.3.10: POST ext_keys with a direct pair that these two KMEs already both hold | the product path for a direct SAE does not send ext_keys |
| TC-0984 | Advanced | KME1 at 10.0.1.10 toward KME3 at 10.0.3.10: ack_status relayed | the origin may deliver the key. Hop blocks used for that relay are deleted |
| TC-0985 | Advanced | KME1 at 10.0.1.10 toward KME3 at 10.0.3.10: ack_status failed | the origin does not deliver. ext_keys/void follows |
| TC-0986 | Advanced | KME1 at 10.0.1.10 toward KME3 at 10.0.3.10: the session is down | no CONFIRM and no ext_keys are sent. The other neighbor session of each KME stays up |
| TC-0987 | Advanced | KME1 at 10.0.1.10 toward KME3 at 10.0.3.10: ext_keys value | Base64 of the 32 key octets. The field name is value |
| TC-0988 | Advanced | KME1 at 10.0.1.10 toward KME3 at 10.0.3.10: void key_ids as an array of objects | HTTP 400. key_ids is an array of UUID strings |

## KME2 to KME3

| ID | Level | Setup | Result |
| --- | --- | --- | --- |
| TC-0989 | Advanced | KME2 at 10.0.2.10 toward KME3 at 10.0.3.10: PUT qln:neighbor | the confirm session opens to that address only |
| TC-0990 | Advanced | KME2 at 10.0.2.10 toward KME3 at 10.0.3.10: GET /kmapi/versions | HTTP 200 and versions contains v1 |
| TC-0991 | Advanced | KME2 at 10.0.2.10 toward KME3 at 10.0.3.10: CONFIRM | key_ID and 64 hex digits. No key octets |
| TC-0992 | Advanced | KME2 at 10.0.2.10 toward KME3 at 10.0.3.10: CONFIRM for a SAE pair this session does not serve | dropped |
| TC-0993 | Advanced | KME2 at 10.0.2.10 toward KME3 at 10.0.3.10: a certificate subject that is not the neighbor | the handshake closes. The neighbor row is unchanged |
| TC-0994 | Advanced | KME2 at 10.0.2.10 toward KME3 at 10.0.3.10: POST ext_keys with key_ID instead of key_id | HTTP 400 problem_details |
| TC-0995 | Advanced | KME2 at 10.0.2.10 toward KME3 at 10.0.3.10: POST ext_keys with a direct pair that these two KMEs already both hold | the product path for a direct SAE does not send ext_keys |
| TC-0996 | Advanced | KME2 at 10.0.2.10 toward KME3 at 10.0.3.10: ack_status relayed | the origin may deliver the key. Hop blocks used for that relay are deleted |
| TC-0997 | Advanced | KME2 at 10.0.2.10 toward KME3 at 10.0.3.10: ack_status failed | the origin does not deliver. ext_keys/void follows |
| TC-0998 | Advanced | KME2 at 10.0.2.10 toward KME3 at 10.0.3.10: the session is down | no CONFIRM and no ext_keys are sent. The other neighbor session of each KME stays up |
| TC-0999 | Advanced | KME2 at 10.0.2.10 toward KME3 at 10.0.3.10: ext_keys value | Base64 of the 32 key octets. The field name is value |
| TC-1000 | Advanced | KME2 at 10.0.2.10 toward KME3 at 10.0.3.10: void key_ids as an array of objects | HTTP 400. key_ids is an array of UUID strings |
