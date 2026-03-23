# ===========================================================================
# QuantaVirt RPM Spec File
# Copyright (c) 2024 Dyber, Inc.
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
# ===========================================================================

Name:           quantavirt
Version:        1.2.0
Release:        1%{?dist}
Summary:        Post-Quantum Secure Hypervisor Management Suite
License:        Apache-2.0 OR GPL-2.0-only
URL:            https://github.com/dyber-pqc/quantavirt
Source0:        %{name}-%{version}.tar.gz

BuildRequires:  cmake >= 3.20
BuildRequires:  ninja-build
BuildRequires:  nasm
BuildRequires:  gcc >= 11
BuildRequires:  cargo >= 1.70
BuildRequires:  openssl-devel >= 3.0
BuildRequires:  protobuf-compiler
BuildRequires:  nodejs >= 18
BuildRequires:  systemd-rpm-macros

Requires:       openssl >= 3.0
Requires:       systemd

%description
QuantaVirt is a Type 1 bare-metal hypervisor with integrated post-quantum
cryptography (ML-KEM, ML-DSA) and QUAC100 hardware accelerator support.
This metapackage installs all QuantaVirt components.

# ---------------------------------------------------------------------------
# Sub-packages
# ---------------------------------------------------------------------------

%package cli
Summary:        QuantaVirt command-line interface
Requires:       openssl >= 3.0

%description cli
Command-line tool for managing QuantaVirt hypervisor hosts, virtual machines,
storage, and networks. Communicates with QuantaCenter via REST API.

%package server
Summary:        QuantaCenter management server
Requires:       openssl >= 3.0
Requires:       systemd
Recommends:     postgresql-server >= 14

%description server
Centralized management daemon for QuantaVirt clusters. Provides REST API,
VM scheduling, live migration coordination, HA/DRS, and a web dashboard.

%package agent
Summary:        QuantaVirt host agent
Requires:       openssl >= 3.0
Requires:       systemd
Requires:       qemu-kvm

%description agent
Per-host agent that interfaces with the QuantaVirt hypervisor kernel module,
manages VM lifecycle, reports metrics, and executes QuantaCenter commands.

%package gui
Summary:        QuantaVirt management GUI
Requires:       %{name}-server = %{version}-%{release}
Requires:       webkit2gtk3

%description gui
Desktop management application for QuantaVirt built with Tauri and Svelte.
Provides visual VM management, monitoring dashboards, and cluster overview.

# ---------------------------------------------------------------------------
# Build
# ---------------------------------------------------------------------------

%prep
%autosetup

%build
# Kernel / hypervisor (C)
cmake -B build-kernel -G Ninja \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_INSTALL_PREFIX=%{_prefix}
ninja -C build-kernel -j%{?_smp_mflags}

# Tools (Rust workspace)
cd tools
cargo build --release --workspace
cd ..

# GUI (Tauri)
cd tools/quantavirt-gui
npm ci
npm run build
cd ../..

%install
rm -rf %{buildroot}

# Binaries
install -D -m 0755 tools/target/release/quantavirt       %{buildroot}%{_bindir}/quantavirt
install -D -m 0755 tools/target/release/quantacenterd     %{buildroot}%{_bindir}/quantacenterd
install -D -m 0755 tools/target/release/quantavirt-agent  %{buildroot}%{_bindir}/quantavirt-agent
install -D -m 0755 tools/target/release/quantavirt-keytool %{buildroot}%{_bindir}/quantavirt-keytool
install -D -m 0755 tools/target/release/quantavirt-img    %{buildroot}%{_bindir}/quantavirt-img

# GUI desktop app
install -D -m 0755 tools/quantavirt-gui/src-tauri/target/release/quantavirt-gui \
    %{buildroot}%{_bindir}/quantavirt-gui

# Configuration
install -D -m 0640 installer/linux/config/quantacenter.toml \
    %{buildroot}%{_sysconfdir}/quantavirt/quantacenter.toml
install -D -m 0640 installer/linux/config/agent.toml \
    %{buildroot}%{_sysconfdir}/quantavirt/agent.toml

# systemd units
install -D -m 0644 installer/linux/quantacenterd.service \
    %{buildroot}%{_unitdir}/quantacenterd.service
install -D -m 0644 installer/linux/quantavirt-agent.service \
    %{buildroot}%{_unitdir}/quantavirt-agent.service

# Data and log directories
install -d -m 0750 %{buildroot}%{_sharedstatedir}/quantavirt
install -d -m 0750 %{buildroot}%{_sharedstatedir}/quantavirt/disks
install -d -m 0750 %{buildroot}%{_sharedstatedir}/quantavirt/images
install -d -m 0750 %{buildroot}%{_localstatedir}/log/quantavirt

# TLS certificate directory
install -d -m 0700 %{buildroot}%{_sysconfdir}/quantavirt/tls

# ---------------------------------------------------------------------------
# Scriptlets
# ---------------------------------------------------------------------------

%pre server
getent group quantavirt >/dev/null || groupadd -r quantavirt
getent passwd quantavirt >/dev/null || \
    useradd -r -g quantavirt -d %{_sharedstatedir}/quantavirt \
            -s /sbin/nologin -c "QuantaVirt service account" quantavirt
exit 0

%post server
%systemd_post quantacenterd.service

%preun server
%systemd_preun quantacenterd.service

%postun server
%systemd_postun_with_restart quantacenterd.service

%post agent
%systemd_post quantavirt-agent.service

%preun agent
%systemd_preun quantavirt-agent.service

%postun agent
%systemd_postun_with_restart quantavirt-agent.service

# ---------------------------------------------------------------------------
# File lists
# ---------------------------------------------------------------------------

%files cli
%license LICENSE-APACHE LICENSE-GPL
%doc README.md CHANGELOG.md
%{_bindir}/quantavirt
%{_bindir}/quantavirt-keytool
%{_bindir}/quantavirt-img

%files server
%license LICENSE-APACHE LICENSE-GPL
%{_bindir}/quantacenterd
%{_unitdir}/quantacenterd.service
%dir %attr(0750,quantavirt,quantavirt) %{_sysconfdir}/quantavirt
%config(noreplace) %attr(0640,quantavirt,quantavirt) %{_sysconfdir}/quantavirt/quantacenter.toml
%dir %attr(0700,quantavirt,quantavirt) %{_sysconfdir}/quantavirt/tls
%dir %attr(0750,quantavirt,quantavirt) %{_sharedstatedir}/quantavirt
%dir %attr(0750,quantavirt,quantavirt) %{_sharedstatedir}/quantavirt/disks
%dir %attr(0750,quantavirt,quantavirt) %{_sharedstatedir}/quantavirt/images
%dir %attr(0750,quantavirt,quantavirt) %{_localstatedir}/log/quantavirt

%files agent
%license LICENSE-APACHE LICENSE-GPL
%{_bindir}/quantavirt-agent
%{_unitdir}/quantavirt-agent.service
%config(noreplace) %attr(0640,root,root) %{_sysconfdir}/quantavirt/agent.toml

%files gui
%license LICENSE-APACHE LICENSE-GPL
%{_bindir}/quantavirt-gui

%changelog
* Mon Mar 23 2026 Dyber Engineering <engineering@dyber.org> - 1.2.0-1
- Initial RPM packaging
- CLI, server, agent, and GUI sub-packages
- systemd service integration
- PQC-TLS support via ML-KEM and ML-DSA
