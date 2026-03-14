# ===========================================================================
# QuantaVirt Guest Agent — RPM Spec File
# File: packaging/guest-agent/rpm/quantavirt-guest-agent.spec
# Copyright (c) 2024 Dyber, Inc.
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
# ===========================================================================

%global _hardened_build 1
%global cargo_home %{_builddir}/.cargo

Name:           quantavirt-guest-agent
Version:        1.0.0
Release:        1%{?dist}
Summary:        QuantaVirt Guest Agent for host-guest communication

License:        Apache-2.0 OR GPL-2.0-only
URL:            https://github.com/dyber-pqc/quantavirt
Source0:        %{name}-%{version}.tar.gz

ExclusiveArch:  x86_64 aarch64

BuildRequires:  cargo
BuildRequires:  rust
BuildRequires:  openssl-devel
BuildRequires:  pkg-config
BuildRequires:  systemd-rpm-macros

Requires:       systemd

%description
QuantaVirt Guest Agent is a lightweight daemon installed inside guest virtual
machines running on the QuantaVirt hypervisor. It communicates with the host
agent via VirtIO Console to provide:

  - Heartbeat and guest OS information reporting
  - Graceful shutdown and reboot
  - Host-to-guest time synchronization
  - Memory and network statistics collection
  - Host-guest file transfer
  - In-guest command execution
  - Filesystem freeze/thaw for crash-consistent snapshots

Developed by Dyber, Inc. with post-quantum cryptographic security.

%prep
%autosetup -n %{name}-%{version}

%build
export CARGO_HOME=%{cargo_home}
cd tools/quantavirt-guest-agent && cargo build --release --locked

%install
# Guest agent binary
install -D -m 0755 tools/quantavirt-guest-agent/target/release/quantavirt-guest-agent \
    %{buildroot}%{_sbindir}/quantavirt-guest-agent

# systemd unit
install -D -m 0644 packaging/guest-agent/systemd/quantavirt-guest-agent.service \
    %{buildroot}%{_unitdir}/quantavirt-guest-agent.service

%check
export CARGO_HOME=%{cargo_home}
cd tools/quantavirt-guest-agent && cargo test --release --locked

%post
%systemd_post quantavirt-guest-agent.service
# Auto-start if VirtIO console device is present
if [ -e /dev/virtio-ports/guest-agent ]; then
    systemctl start quantavirt-guest-agent.service 2>/dev/null || :
fi

%preun
%systemd_preun quantavirt-guest-agent.service

%postun
%systemd_postun_with_restart quantavirt-guest-agent.service

%files
%license LICENSE
%doc README.md
%{_sbindir}/quantavirt-guest-agent
%{_unitdir}/quantavirt-guest-agent.service
