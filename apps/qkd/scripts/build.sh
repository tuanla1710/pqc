#!/bin/sh
# Build liblightpqc, then the three QKD images and the harness.
set -eu
cd "$(CDPATH= cd -- "$(dirname "$0")/../../.." && pwd)"
make lib
make -C apps/qkd all
apps/qkd/build/bin/qkd_example
apps/qkd/build/bin/node --version
apps/qkd/build/bin/kme --version
apps/qkd/build/bin/qkms --version
