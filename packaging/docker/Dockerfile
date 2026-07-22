# QuantaVirt Build Container
FROM ubuntu:24.04 AS builder

RUN apt-get update && apt-get install -y \
    build-essential \
    cmake \
    ninja-build \
    nasm \
    git \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /quantavirt
COPY . .
RUN mkdir build && cd build && cmake .. && make -j"$(nproc)"

# Runtime Container
FROM ubuntu:24.04
COPY --from=builder /quantavirt/build/bin /usr/local/bin/
ENTRYPOINT ["quantavirt"]
