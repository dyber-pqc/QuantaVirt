# QuantaVirt Hypervisor

## Dyber, Inc. | dyber.org | github.com/dyber-pqc/quantavirt

A Type 1 (bare-metal) hypervisor with integrated QUAC100 Post-Quantum Cryptographic acceleration.

## Features

- **Type 1 Hypervisor**: Direct hardware access, no host OS required
- **PQC Encryption**: ML-KEM, ML-DSA, SLH-DSA support
- **Hardware Acceleration**: QUAC100 PCIe accelerator integration
- **Quantum RNG**: True quantum random number generation
- **Secure Migration**: PQC-encrypted live VM migration
- **Attestation**: Remote attestation with PQC signatures

## Quick Start

\\\ash
# Clone repository
git clone https://github.com/dyber-pqc/quantavirt.git
cd quantavirt

# Build
mkdir build && cd build
cmake ..
make -j\12

# Install
sudo make install
\\\

## Documentation

See the \docs/\ directory for comprehensive documentation.

## License

Apache 2.0 / GPLv2 dual license. See LICENSE for details.
