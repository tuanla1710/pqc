FROM debian:bookworm-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends build-essential \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY Makefile /src/Makefile
COPY include /src/include
COPY src /src/src
COPY third_party /src/third_party
COPY apps/qkd/Makefile /src/apps/qkd/Makefile
COPY apps/qkd/include /src/apps/qkd/include
COPY apps/qkd/src /src/apps/qkd/src

RUN make -C /src lib && make -C /src/apps/qkd images \
    && cp /src/apps/qkd/build/bin/node /usr/local/bin/qkd-node \
    && cp /src/apps/qkd/build/bin/kme /usr/local/bin/qkd-kme \
    && cp /src/apps/qkd/build/bin/qkms /usr/local/bin/qkd-qkms

ENTRYPOINT ["/usr/local/bin/qkd-node"]
