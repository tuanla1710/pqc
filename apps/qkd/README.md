# QKD images

Three production images and one harness. The protocol is in [docs](docs/README.md). The build order is [docs/implementation.md](docs/implementation.md).

| Image | Language | Source | Installed on |
| --- | --- | --- | --- |
| `node` | C | `src/node` | One machine per node. The SAEs of that node are in this process |
| `kme` | C++ | `src/kme` | One machine per KME |
| `qkms` | C++ | `src/qkms` | The management server |
| `qkd_example` | C++ harness | `src/qkd_example.cpp` | The build host only |

`include/qln.h` is the public header. `liblightpqc.a` supplies ML-KEM-768, ML-DSA-65, SHA-256, and HKDF-SHA-256. This tree does not add a second lattice. The operator console sources are `web/console`. The reading guide is `web/guide`.

The license is the MIT license at the root of this repository. PQClean stays CC0, as named in the root `NOTICE`.

## Build

From the repository root:

```
apps/qkd/scripts/build.sh
```

The script builds `liblightpqc.a`, then `apps/qkd/build/bin/node`, `kme`, `qkms`, and `qkd_example`. Flags are `-Wall -Wextra -Werror`. Each image listens on the address given with `--address` and speaks TLS 1.3 with X25519MLKEM768 and ML-DSA-65 certificates. `qkd_example` with no arguments runs the factory gate. `qkd_example live` starts the three binaries, deposits one key through the KME, and compares the two copies inside the process. The printed status has no key octets.

`make -C apps/qkd console` typechecks the operator console after `npm` is available. The QKMS serves that bundle. The browser talks only to the QKMS.

Each image listens only when a management address is given. This layout does not publish node or KME ports on `0.0.0.0`.
