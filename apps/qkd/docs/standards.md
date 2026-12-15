# Parameter references

Each parameter below names the document that defines it. The QKD key-delivery specification is ETSI GS QKD 014 V1.1.1. That specification requires the IETF protocols cited in its normative references for the connection, the body encoding, and the key identifier. IETF has not published an RFC that sets SAE IDs, KME IDs, N_A, or L_nm. Those identifiers are required to be unique in one QKD network, and ETSI GS QKD 014 leaves their format out of scope.

RFC 9340 is an IRTF informational document on the quantum internet. It describes QKD. It is not an IETF standards-track parameter list, and it does not set key sizes.

## Connection and encoding

ETSI GS QKD 014, clause 5, requires HTTPS with TLS 1.2 or higher, mutual authentication, and JSON bodies. The IETF documents it names are:

| Topic | IETF reference | What it sets |
| --- | --- | --- |
| HTTP message syntax | RFC 7230, obsoleted by RFC 9112 | How an HTTPS request and response are framed |
| HTTP semantics | RFC 7231, obsoleted by RFC 9110 | Methods, status codes, and request meaning |
| HTTP authentication | RFC 7235, obsoleted by RFC 9110 | The authentication framework on that HTTP connection |
| TLS 1.2 | RFC 5246 | One allowed TLS version |
| TLS 1.3 | RFC 8446 | The later allowed TLS version. ETSI names this RFC; the published text labels it "ETSI RFC 8446", and the document is IETF RFC 8446. Section 5.5 limits AES-GCM to 2^24.5 records under one key. Section 4.6.3 is `KeyUpdate`. This image rotates earlier, at `QLN_SEQ_LIMIT` (2^20) records in one direction |
| JSON | RFC 8259 | The encoding of SAE requests and KME responses |
| Base64 | RFC 4648 | The encoding of the `key` string inside that JSON |
| UUID | RFC 4122 | The format of `key_ID` |

An SAE talks to its own KME with those IETF protocols. The bytes are HTTPS on the KME address. TLS is 1.3 (RFC 8446). The named group is `X25519MLKEM768` (value 4588), from RFC 10024. That group is ML-KEM-768 (FIPS 203, the same sizes as `liblightpqc`: encapsulation key 1184 octets, ciphertext 1088 octets) concatenated with an X25519 share. `liblightpqc` supplies the ML-KEM-768 half and the ML-DSA-65 signatures. It does not implement X25519 or the TLS record layer. The HTTPS stack on the SAE and on the KME owns that record layer.

Each side authenticates with an X.509 certificate whose public key and signature are ML-DSA-65, as specified for PKIX in RFC 9881 (`id-ml-dsa-65`). The TLS `CertificateVerify` signature scheme is `mldsa65` (value `0x0905`) from draft-ietf-tls-mldsa-06. That draft was not an RFC on 14 December 2026. This profile follows the draft. It is not a claim that the handshake signature scheme is a finished IETF standard.

PQC on that TLS handshake is mandatory. The server and the client accept a handshake only when all three of the following hold: the version is TLS 1.3, the negotiated group is `X25519MLKEM768` (4588), and both certificates are ML-DSA-65. A ClientHello that omits group 4588, a certificate that is not ML-DSA-65, or a version below TLS 1.3 closes the connection before any HTTP body is read or written. The same rule applies to every classical connection: SAE to peer SAE on the L2 pipe, KME to KME, application data, SAE to its KME, and QKMS to a node or a KME. ETSI GS QKD 014 allows TLS 1.2. This product does not. RFC 8040 cites TLS 1.2. This product still requires the three conditions above.

The three ETSI GS QKD 014 methods on that connection are Get status, Get key, and Get key with key IDs. Clause 5.1 sets the character code to UTF-8 and the HTTP `Content-Type` to `application/json`. The SAE ID in a URL is URL-encoded. `key_ID` on the wire is the UUID text of RFC 4122 (`8-4-4-4-12`), not the 16 raw octets. `key` is Base64 (RFC 4648) of the 32 key octets. A freshly generated block is registered with a product POST on the same HTTPS server before Get key can return it. That POST is not one of the three ETSI methods.

Clause 6 fixes the JSON. This network sends those objects and does not rename their fields.

Get status returns the Status object. `max_SAE_ID_count` is 0, so this KME does not accept `additional_slave_SAE_IDs`.

```json
{
  "source_KME_ID": "<this KME>",
  "target_KME_ID": "<KME of the slave SAE>",
  "master_SAE_ID": "<calling SAE>",
  "slave_SAE_ID": "<SAE in the URL>",
  "key_size": 256,
  "stored_key_count": 0,
  "max_key_count": 4,
  "max_key_per_request": 4,
  "max_key_size": 256,
  "min_key_size": 256,
  "max_SAE_ID_count": 0
}
```

Get key is `POST /api/v1/keys/{slave_SAE_ID}/enc_keys`. The body is the Key request object. Clause 6.2 allows GET with `number` and `size` as query parameters when those are the only fields. This product always uses POST, which clause 5.3 allows.

```json
{ "number": 1, "size": 256 }
```

The 200 response is the Key container. Optional `key_ID_extension`, `key_extension`, and `key_container_extension` are omitted.

```json
{
  "keys": [
    { "key_ID": "550e8400-e29b-41d4-a716-446655440000", "key": "<base64>" }
  ]
}
```

Get key with key IDs is `POST /api/v1/keys/{master_SAE_ID}/dec_keys`. The body is the Key IDs object of clause 6.4. The slave SAE posts the same object it received from the master SAE.

```json
{
  "key_IDs": [
    { "key_ID": "550e8400-e29b-41d4-a716-446655440000" }
  ]
}
```

Clause 4 says the master SAE notifies the slave SAE of the key IDs, and that this notification is outside the specification. The bytes this product carries on the L2 session are that clause 6.4 object, so the slave does not rebuild it. The response is the same Key container, and the KME then removes the key from its pool.

HTTP 400 and HTTP 503 on these three methods use the Error object of clause 6.5: a `message` string, and `details` only when the clause names it. HTTP 401 has no JSON body. A size that is not a multiple of 8 is HTTP 400 with message `size shall be a multiple of 8`. A `dec_keys` call for a key the KME cannot return is HTTP 400 with message `one or more keys specified are not found on KME`. An `enc_keys` call when that slave SAE has no ready block is HTTP 503 with message `no key available for this slave SAE`. Clause 6.5 does not fix the empty-pool sentence; 503 is the server-side error in clause 5.3, and 400 is reserved for a bad request.

## QKMS to a node, and QKMS to a KME

ETSI GS QKD 015 V2.1.1 is the control interface between an SD-QKD node and an SDN controller. In this network the QKMS is that controller, and each node and each KME is the server. The information model in QKD 015 is YANG (RFC 7950; the 015 text also cites RFC 6020). Clause 7 names two transports and does not pick one: RESTCONF (RFC 8040) and NETCONF (RFC 6241). Clause 6 leaves the security scheme of first installation out of scope.

This product uses RESTCONF. RFC 8040 requires TLS, forbids RESTCONF over HTTP without TLS, and requires the `https` URI scheme. The server presents an X.509 certificate. The client is authenticated with a TLS client certificate. The handshake is the mandatory PQC rule above: TLS 1.3, group `X25519MLKEM768`, and ML-DSA-65 certificates on both sides. The media type is `application/yang-data+json`. The JSON fields are the assignments in [qkms.md](qkms.md). Carrying those fields over RESTCONF is this product's use of the QKD 015 transport. It is not a claim that the JSON tree is the YANG module published with GS QKD 015.

ETSI GS QKD 018 V1.1.1 is the interface above a controller: an SDN orchestrator as client, the SDN controller as server, again YANG over NETCONF or RESTCONF. This product has no separate orchestrator. The operator console talks only to the QKMS.

ETSI GS QKD 020 V1.1.1 clause 4.3 requires HTTPS between two KMEs, HTTP/1.1 over TLS 1.3 or higher, mutual certificates, and `Content-Type: application/json; charset=UTF-8`. Clause 4.6 limits each SAE ID in this API to 64 characters and to characters a URI may contain (RFC 3986). The text form in [network.md](network.md) fits that limit. The field name on this API is `key_id`. The field name on ETSI GS QKD 014 is `key_ID`. Each API keeps the spelling of its own specification.

Clause 6 defines `GET /kmapi/versions`, `POST /kmapi/v1/ext_keys`, `POST /kmapi/v1/ext_keys/ack`, and `POST /kmapi/v1/ext_keys/void`. `ext_keys` carries an `ext_key_container`: `keys` (each item has `key_id` and `value`, and `value` is Base64 of the key octets), `initiator_sae_id`, `target_sae_ids`, and `ack_callback_url`. The required mode answers HTTP 202, then posts an `ack_container` array to that callback. `ack_status` is `relayed`, `voided`, `failed`, `failed to void`, or `key not present`. `void` names `key_ids` as an array of UUID strings. Errors use `problem_details` (`type`, `status`, `title`). A key that must cross from one KME to another uses these methods, as written in [network.md](network.md). Clause 4.4 describes that API for two KMEs at one site. The KMEs in this network are separate machines. The JSON is the clause 6 object. The session is the KME-to-KME HTTPS session.

The hash confirm between two KMEs that already hold the same QKD block is not one of these methods. ETSI GS QKD 014 assumes the two KMEs already share the key and does not define that message. Confirm stays `key_ID` plus the SHA-256 hex of the key. It does not call `ext_keys`, because `ext_keys` places the key octets in `value`.

The SAE-to-SAE session is the same TLS handshake on the L2 pipe. `liblightpqc.a` is the source of the ML-KEM-768 and ML-DSA-65 operations inside that handshake. The bytes on the pipe are TLS records.

## Key material

ETSI GS QKD 014, clause 6, defines the integers a KME advertises and the integers a SAE may request.

| ETSI field | IETF constraint | Value in this network |
| --- | --- | --- |
| `size` | An integer in a JSON body (RFC 8259). The size is in bits. A KME that only accepts a multiple of 8 rejects any other size with HTTP 400 | 256. One AES-256 key, 32 octets |
| `key_size` | Same integer, the KME default | 256 |
| `min_key_size` | Same integer | 256 |
| `max_key_size` | Same integer | 256 |
| `number` | JSON integer, default 1 | 1. One block per reserve or fetch |
| `max_key_per_request` | JSON integer | `QLN_MAX_BLOCK` (4) |
| `stored_key_count` | JSON integer on Get status | Ready blocks for that SAE pair, 0 to 4 |
| `max_key_count` | JSON integer on Get status | 4, the same cap as `QLN_MAX_BLOCK` |
| `key` | Base64 of the key octets (RFC 4648) when carried in the ETSI JSON body | 32 raw octets on the internal KME table. The table is memory only, as in [database.md](database.md) |
| `key_ID` | UUID (RFC 4122) | 16 octets drawn from `pqc_random`, then marked as a version-4 UUID: the high nibble of octet 6 is `4`, and the two high bits of octet 8 are `10` |

`key_ID` is a different field from a SAE ID. A receiver tells them apart by which field of the message they occupy.

ETSI GS QKD 014 does not set a refresh timer. ETSI GS QKD 004 V2.1.1 defines TTL, in seconds, for keys reserved to a key-stream session, and states that the lifetime of the QKD bit pool is not specified. This network does not implement `OPEN_CONNECT`. The 30 second deletion of an unread block is the product value `QLN_KEY_LIFE`, tested by T10. The cycle that calls Get status and refills the pool is in [supply.md](supply.md). ITU-T Y.3803 (12/2020) clause 8.2.6 is the life-cycle record: SAE id, key id UUID, and the event, never the key octets.

## Identifiers the QKD specification leaves open

ETSI GS QKD 014 requires each SAE ID and each KME ID to be unique in the QKD network. It does not set the length or the text form. No IETF RFC sets them either. This network uses the 16-octet layout in [network.md](network.md):

| Name | Kind octet | Uniqueness rule from ETSI GS QKD 014 |
| --- | --- | --- |
| KME ID | `0xA0` | Unique in the QKD network |
| Node ID | `0xA1` | Local to this design. ETSI places one or more SAEs with a KME inside one trusted node |
| SAE ID | `0xA2` | Unique in the QKD network |
| QKMS ID | `0xA4` | Local name for the system that assigns the IDs ETSI leaves to the operator |
| Device ID | `0xA5` | Factory name used before a SAE ID exists. Not an ETSI field |

N_A and L_nm are sizes of this network. ETSI GS QKD 014 allows one KME to serve multiple SAEs and allows many QKD links. It does not fix those counts. A build that exceeds `QLN_MAX_NODE`, `QLN_MAX_DEGREE`, or `QLN_MAX_LINK` returns HTTP 409.

## Quantum stage

RFC 9340, section 1, names QKD as an application that creates a shared secret from quantum correlations plus classical reconciliation. It does not specify photon counts, sample size, or an error threshold. The model in [sim.md](sim.md) is this tree's simulation of that stage: 2048 photons, a sample of 128, abort when `errors * 100 > 11 * 128`. Those three numbers are not IETF parameters. The `0x11` frame on the TCP photon pipe is part of that simulation. ETSI GS QKD 014 does not define it. A deployment that emits photons puts them on an optical channel between QKD modules, outside the OTU frame. The SAE-to-KME methods in this file start after that channel has produced a key block.
