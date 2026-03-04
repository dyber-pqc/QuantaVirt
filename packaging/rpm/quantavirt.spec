%global _hardened_build 1
%global cargo_home %{_builddir}/.cargo

Name:           quantavirt
Version:        0.1.0
Release:        1%{?dist}
Summary:        Type 1 bare-metal hypervisor with post-quantum cryptography

License:        Apache-2.0 OR GPL-2.0-only
URL:            https://github.com/dyber-pqc/quantavirt
Source0:        %{name}-%{version}.tar.gz

ExclusiveArch:  x86_64

BuildRequires:  cmake >= 3.20
BuildRequires:  gcc
BuildRequires:  gcc-c++
BuildRequires:  nasm
BuildRequires:  cargo
BuildRequires:  rust
BuildRequires:  openssl-devel
BuildRequires:  pkg-config
BuildRequires:  systemd-rpm-macros
BuildRequires:  python3

Requires:       openssl-libs
Requires:       systemd
Requires(pre):  shadow-utils

%description
QuantaVirt is a high-performance Type 1 bare-metal hypervisor developed by
Dyber, Inc. that integrates post-quantum cryptographic algorithms for secure
virtual machine isolation, encrypted memory, and quantum-resistant attestation.

This package contains the core hypervisor daemon, kernel modules, and runtime
components required to host and manage virtual machines with post-quantum
security guarantees.

# ---------- CLI subpackage ----------
%package cli
Summary:        CLI management tools for QuantaVirt hypervisor
Requires:       %{name}%{?_isa} = %{version}-%{release}

%description cli
Command-line interface tools for managing QuantaVirt hypervisor instances,
virtual machines, networking, storage, and PQC key lifecycle operations.

# ---------- devel subpackage ----------
%package devel
Summary:        Development headers and libraries for QuantaVirt
Requires:       %{name}%{?_isa} = %{version}-%{release}

%description devel
C/C++ header files, static libraries, and pkg-config definitions needed to
develop applications and extensions that interface with the QuantaVirt
hypervisor API.

%prep
%autosetup -n %{name}-%{version}

%build
%cmake \
    -DCMAKE_BUILD_TYPE=Release \
    -DBUILD_SHARED_LIBS=ON \
    -DENABLE_PQC=ON \
    -DENABLE_TESTS=OFF \
    -DSYSTEMD_UNIT_DIR=%{_unitdir}

%cmake_build

export CARGO_HOME=%{cargo_home}
cd rust && cargo build --release --locked

%install
%cmake_install

# Hypervisor daemon
install -D -m 0755 %{_vpath_builddir}/bin/quantavirtd \
    %{buildroot}%{_sbindir}/quantavirtd

# systemd unit
install -D -m 0644 dist/systemd/quantavirtd.service \
    %{buildroot}%{_unitdir}/quantavirtd.service

# Default configuration
install -D -m 0644 config/quantavirt.conf.default \
    %{buildroot}%{_sysconfdir}/quantavirt/quantavirt.conf

# CLI tools
install -D -m 0755 rust/target/release/quantavirt-cli \
    %{buildroot}%{_bindir}/quantavirt-cli

# Development headers
install -d %{buildroot}%{_includedir}/quantavirt
cp -a include/quantavirt/*.h %{buildroot}%{_includedir}/quantavirt/

# pkg-config
install -D -m 0644 %{_vpath_builddir}/quantavirt.pc \
    %{buildroot}%{_libdir}/pkgconfig/quantavirt.pc

# Runtime directories
install -d -m 0750 %{buildroot}%{_sharedstatedir}/quantavirt
install -d -m 0750 %{buildroot}%{_sharedstatedir}/quantavirt/vms
install -d -m 0750 %{buildroot}%{_sharedstatedir}/quantavirt/images
install -d -m 0750 %{buildroot}%{_sharedstatedir}/quantavirt/keys
install -d -m 0750 %{buildroot}%{_localstatedir}/log/quantavirt

%pre
getent group quantavirt > /dev/null || groupadd -r quantavirt
getent passwd quantavirt > /dev/null || \
    useradd -r -g quantavirt -d %{_sharedstatedir}/quantavirt \
    -s /sbin/nologin -c "QuantaVirt Hypervisor" quantavirt
exit 0

%post
%systemd_post quantavirtd.service

%preun
%systemd_preun quantavirtd.service

%postun
%systemd_postun_with_restart quantavirtd.service

%files
%license LICENSE
%doc README.md
%config(noreplace) %{_sysconfdir}/quantavirt/quantavirt.conf
%{_sbindir}/quantavirtd
%{_unitdir}/quantavirtd.service
%attr(0750,quantavirt,quantavirt) %dir %{_sharedstatedir}/quantavirt
%attr(0750,quantavirt,quantavirt) %dir %{_sharedstatedir}/quantavirt/vms
%attr(0750,quantavirt,quantavirt) %dir %{_sharedstatedir}/quantavirt/images
%attr(0750,quantavirt,quantavirt) %dir %{_sharedstatedir}/quantavirt/keys
%attr(0750,quantavirt,quantavirt) %dir %{_localstatedir}/log/quantavirt

%files cli
%license LICENSE
%{_bindir}/quantavirt-cli

%files devel
%license LICENSE
%{_includedir}/quantavirt/
%{_libdir}/pkgconfig/quantavirt.pc
