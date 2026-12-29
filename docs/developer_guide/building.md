# Building QuantaVirt

## Prerequisites

| Dependency       | Minimum Version | Purpose                              |
|------------------|-----------------|--------------------------------------|
| GCC or Clang     | GCC 11 / Clang 14 | C11 compiler for hypervisor core  |
| CMake            | 3.20            | Build system for C components        |
| Rust toolchain   | 1.75+           | CLI and GUI (edition 2021)           |
| NASM             | 2.15            | Assembly modules (VMX/SVM entry)     |
| Python           | 3.8+            | Build scripts and test harness       |
| pkg-config       | any             | Library discovery                    |
| libssl-dev       | 3.0+            | OpenSSL headers (fallback crypto)    |
| protobuf-compiler| 3.15+           | gRPC protocol buffer compilation     |
| Node.js          | 18+             | GUI build (Tauri + Svelte)           |

### Platform-Specific Packages

**Debian / Ubuntu**:
```bash
sudo apt install build-essential cmake nasm python3 pkg-config \
  libssl-dev protobuf-compiler libprotobuf-dev
```

**Fedora / RHEL**:
```bash
sudo dnf install gcc gcc-c++ cmake nasm python3 pkg-config \
  openssl-devel protobuf-compiler protobuf-devel
```

**Arch Linux**:
```bash
sudo pacman -S base-devel cmake nasm python pkg-config \
  openssl protobuf
```

## Build Steps

### C Hypervisor Core

```bash
mkdir build && cd build
cmake .. -DCMAKE_BUILD_TYPE=Release
make -j$(nproc)
```

The hypervisor binary is output to `build/quantavirt-hv`.

### Rust CLI

```bash
cd cli
cargo build --release
```

The CLI binary is output to `cli/target/release/quantavirt`.

### Tauri + Svelte GUI

```bash
cd gui
npm install
cargo tauri build
```

### Boot Menu Theme

`scripts/build-live-iso.sh`, `scripts/build-usb-image.sh` and
`scripts/install-to-disk.sh` give GRUB the theme in `boot/grub/themes/dyber`:

| File | Purpose |
|------|---------|
| `theme.cfg` | Loads the fonts and turns the theme on; `grub.cfg` sources it |
| `theme.txt` | Layout and colors of the menu, the countdown and the key help |
| `background.png` | The duck, the product name and the tagline, scaled to the screen height |
| `select_*.png` | The bar behind the selected entry |
| `dejavu-*.pf2` | DejaVu Sans for GRUB (license in `DEJAVU-LICENSE`) |

`make-assets.py` regenerates the images and fonts from the duck logo. It needs
`python3-pil`, `fonts-dejavu-core` and `grub-mkfont`:

```bash
boot/grub/themes/dyber/make-assets.py dyber-duck.png
```

The theme needs a graphical console. If GRUB has none, or cannot load the
fonts, it shows its plain menu with the same entries.

## CMake Options

| Option                      | Default | Description                          |
|-----------------------------|---------|--------------------------------------|
| CMAKE_BUILD_TYPE            | Debug   | Build type (Debug, Release, RelDbg)  |
| QUANTAVIRT_ARCH             | x86_64  | Target architecture (x86_64, aarch64)|
| QUANTAVIRT_ENABLE_PQC       | ON      | Enable PQC crypto subsystem          |
| QUANTAVIRT_ENABLE_QUAC100   | ON      | Enable QUAC100 hardware driver       |
| QUANTAVIRT_ENABLE_SEV       | ON      | Enable AMD SEV-SNP support           |
| QUANTAVIRT_ENABLE_TDX       | ON      | Enable Intel TDX support             |
| QUANTAVIRT_ENABLE_TESTS     | ON      | Build test suite                     |
| QUANTAVIRT_ENABLE_FUZZING   | OFF     | Build fuzz targets                   |
| QUANTAVIRT_SANITIZER        | none    | Sanitizer (asan, ubsan, tsan, msan)  |
| QUANTAVIRT_PQC_SOFTWARE_ONLY| OFF     | Force software-only PQC (no QUAC100) |

Example with custom options:

```bash
cmake .. -DCMAKE_BUILD_TYPE=RelWithDebInfo \
         -DQUANTAVIRT_ENABLE_FUZZING=ON \
         -DQUANTAVIRT_SANITIZER=asan
```

## Cross-Compilation

### Building for ARM64 on x86_64

Install the cross-compilation toolchain:

```bash
sudo apt install gcc-aarch64-linux-gnu g++-aarch64-linux-gnu
```

Configure with the ARM64 toolchain file:

```bash
cmake .. -DCMAKE_TOOLCHAIN_FILE=cmake/toolchain-aarch64.cmake \
         -DQUANTAVIRT_ARCH=aarch64
make -j$(nproc)
```

For the Rust components:

```bash
rustup target add aarch64-unknown-linux-gnu
cd cli
cargo build --release --target aarch64-unknown-linux-gnu
```

## IDE Setup

### VS Code

A `.vscode/settings.json` is provided in the repository with recommended
settings. Install the following extensions:

- C/C++ (Microsoft)
- CMake Tools
- rust-analyzer
- Svelte for VS Code

CMake Tools will auto-detect the build directory. Use the status bar to
select the build variant (Debug/Release).

### CLion

Open the repository root as a CMake project. CLion will auto-detect the
CMakeLists.txt. Configure the Rust plugin for CLI development.

## Further Reading

- [Coding Style](coding_style.md)
- [Testing](testing.md)
- [Contributing](contributing.md)
