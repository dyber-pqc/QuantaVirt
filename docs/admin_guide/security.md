# Security Hardening Guide

## Overview

This guide provides a checklist and procedures for hardening a QuantaVirt
deployment. Follow these steps before exposing the hypervisor to production
workloads.

## Security Hardening Checklist

| Item                                     | Priority | Status |
|------------------------------------------|----------|--------|
| Enable UEFI Secure Boot                  | Critical | [ ]    |
| Install QUAC100 with latest firmware     | High     | [ ]    |
| Configure TLS for REST/gRPC APIs         | Critical | [ ]    |
| Create per-user API tokens with least privilege | Critical | [ ] |
| Enable audit logging                     | Critical | [ ]    |
| Enable mandatory access control labels   | High     | [ ]    |
| Configure firewall rules for API ports   | Critical | [ ]    |
| Enable SEV-SNP / TDX for sensitive VMs   | High     | [ ]    |
| Set up remote attestation verification   | High     | [ ]    |
| Rotate default keys                      | Critical | [ ]    |
| Disable unused API interfaces            | Medium   | [ ]    |
| Enable log forwarding to SIEM            | High     | [ ]    |

## TLS Configuration for APIs

### Generate PQC TLS Certificates

QuantaVirt uses ML-KEM for key exchange and ML-DSA for certificate signing
in its TLS implementation.

```bash
# Generate a self-signed CA certificate
quantavirt crypto ca create \
  --algorithm ML-DSA-65 \
  --subject "CN=QuantaVirt CA" \
  --output /etc/quantavirt/tls/ca.pem

# Generate a server certificate
quantavirt crypto cert create \
  --ca /etc/quantavirt/tls/ca.pem \
  --algorithm ML-DSA-65 \
  --subject "CN=hypervisor-01.example.com" \
  --san "DNS:hypervisor-01.example.com,IP:192.168.1.10" \
  --output /etc/quantavirt/tls/server.pem \
  --key-output /etc/quantavirt/tls/server-key.pem
```

### Configure TLS in quantavirt.toml

```toml
[api.tls]
enabled = true
cert_file = "/etc/quantavirt/tls/server.pem"
key_file = "/etc/quantavirt/tls/server-key.pem"
ca_file = "/etc/quantavirt/tls/ca.pem"
client_auth = "required"   # "none", "optional", "required"
min_version = "1.3"
```

### TLS: protocol version and post-quantum key exchange

QuantaCenter, the host agent and the `quantavirt` CLI speak **TLS 1.3 only**
(TLS 1.2 is never offered or accepted). Key exchange uses the hybrid
post-quantum group **X25519MLKEM768** (ML-KEM-768 + X25519):

| Link                                         | Key exchange                         |
|----------------------------------------------|--------------------------------------|
| QuantaCenter -> agent (API, console, backup) | X25519MLKEM768 required, always      |
| Agent -> QuantaCenter (heartbeat)            | X25519MLKEM768 required, always      |
| Agent <-> agent (live migration)             | X25519MLKEM768 required, always      |
| CLI -> QuantaCenter / agent                  | X25519MLKEM768 required, always      |
| QuantaCenter HTTPS listener                  | `[tls] pqc` in quantacenter.toml     |
| Agent API listener                           | `[tls] pqc` in agent.toml            |

`[tls] pqc` takes:

- `"required"` (default): only X25519MLKEM768. A client without ML-KEM fails
  the handshake. Startup log: `TLS 1.3 only, key exchange X25519MLKEM768
  required`.
- `"preferred"`: X25519MLKEM768 first, classical X25519/secp256r1 also
  accepted, still TLS 1.3 only. Startup logs a warning. Use it only for
  clients you cannot upgrade, since those connections are not quantum-safe.

```toml
[tls]
pqc = "required"   # or "preferred"
```

Clients that need ML-KEM support to reach a `"required"` listener include
browsers (Chrome/Edge 131+, Firefox 132+, Safari 26+), `curl`/`openssl`
(OpenSSL 3.5+), Prometheus and other Go tools (Go 1.24+), and any health
checker or reverse proxy in front of QuantaCenter or the agent. To check a listener from a shell:

```bash
openssl s_client -connect quantacenter:8443 -tls1_3 -groups X25519MLKEM768 </dev/null
```

**Upgrading from 1.5.0 or earlier:** older QuantaCenter and agent builds
connect to each other with a classical key exchange except on
fingerprint-pinned links. An old QuantaCenter cannot reach a new agent, and an
old agent without `[center] tls_pin` cannot send heartbeats to a new
QuantaCenter. Upgrade QuantaCenter and all agents together, or set
`pqc = "preferred"` on both for the duration of a rolling upgrade, then
remove it.

## RBAC Configuration

### Default Roles

| Role     | VM Lifecycle | Crypto Ops | Security Config | Audit Read | Metrics |
|----------|-------------|------------|-----------------|------------|---------|
| admin    | Full        | Full       | Full            | Yes        | Yes     |
| operator | Full        | Read-only  | None            | No         | Yes     |
| viewer   | Read-only   | Read-only  | None            | No         | Yes     |
| auditor  | None        | None       | None            | Yes        | Yes     |

### Create Scoped API Tokens

```bash
# Create an operator token limited to specific VMs
quantavirt system token create \
  --role operator \
  --name "ci-deploy" \
  --scope "vm:web-*" \
  --expires 90d

# Create a viewer token for monitoring
quantavirt system token create \
  --role viewer \
  --name "grafana-reader" \
  --expires 365d
```

### Custom Roles

Define custom roles in the configuration:

```toml
[[rbac.roles]]
name = "migration-operator"
permissions = [
  "vm.list", "vm.get", "vm.migrate",
  "crypto.status",
  "metrics.read"
]
```

## Audit Log Setup

QuantaCenter records every mutating API call (POST, PUT, PATCH, DELETE) in
the `audit_log` table, with no setting needed. Each entry records who made
the call, from which address, the request path and the response status.
Where the handler supplies them, it also records the before and after
values. Admins read it with `GET /api/v1/audit` and `GET /api/v1/audit/export`.

### Tamper evidence

The entries form a SHA-256 hash chain. Each entry stores the hash of the
entry before it, plus its own hash over that value and all its fields. If an
entry is changed, removed or slipped in between others, the chain breaks
from that entry on:

```bash
curl -s -H "Authorization: Bearer $TOKEN" https://quantacenter:8443/api/v1/audit/verify
```

```json
{ "intact": true, "unchained_entries": 0, "verified_entries": 4182,
  "head_id": 4182, "head_hash": "9f2c...", "first_broken_id": null, "problem": null }
```

QuantaCenter also checks the chain at every start. An intact chain logs
`audit chain intact`; a broken one logs `AUDIT LOG TAMPERED` as an error.

The chain only shows tampering. It does not stop it, and it has two limits:

- **Rewriting the whole chain.** Someone with write access to the database
  can rewrite the entire chain, or drop entries from its end, and it will
  still check out.
- **Your defence: keep a copy of the service log elsewhere.** Every new
  entry also logs its id and hash to the service log, under target
  `quantacenter::audit_chain`. Ship the journal to a host the database
  administrators can't write to. Then compare `head_id` / `head_hash` from
  `/verify` against what that log recorded for the same id.

Entries written before the chain was added have no hash. They are counted
in `unchained_entries` and must all come before the chained ones.

## Secure Boot Enablement

The boot chain is: UEFI firmware (UEFI Secure Boot) -> `qvboot.efi` ->
ML-DSA-65 signed boot manifest -> hypervisor and boot modules. Firmware
checks `qvboot.efi`'s Authenticode signature. `qvboot` then checks the
manifest with the ML-DSA-65 public key built into it before it runs
anything, and the hypervisor checks the manifest again itself. See
[Architecture: Secure Boot](../ARCHITECTURE.md#secure-boot).

The live ISO, the USB image and the installed system boot through GRUB, which
is not signed for UEFI Secure Boot: turn it off for them, or set up `qvboot`
as described here. The hypervisor checks the manifest either way.

Two keys are involved:

| Key | Algorithm | Signs | Who trusts it |
|---|---|---|---|
| Boot manifest key (`tools/pqc-sign/pqc-keygen`) | ML-DSA-65 | the boot manifest | built into the hypervisor and `qvboot.efi` |
| UEFI db key | RSA (what firmware supports) | `qvboot.efi` | enrolled in the firmware's `db` |

Keep both secret keys offline (an HSM or an air-gapped machine). Anyone
with the manifest key can sign a hypervisor your hosts will boot.

1. Build the hypervisor and `qvboot.efi` to trust your manifest key:
   ```bash
   cmake -B build-kernel -DBUILD_KERNEL=ON -DQV_BOOT_PUBKEY=/path/boot_pk.bin -DQV_MIN_SVN=1
   cmake --build build-kernel --target quantavirt-mb.elf
   make -C boot/efi QV_BOOT_PUBKEY=/path/boot_pk.bin QV_MIN_SVN=1
   ```
2. Sign the manifest. List every hypervisor command line you will boot
   with (`--cmdline`, repeatable) and every module in load order:
   ```bash
   tools/pqc-sign/sign-kernel --key boot_sk.bin --elf quantavirt.elf \
     --output quantavirt.sig --svn 1 --cmdline "" \
     --module disk.img=disk
   ```
3. Sign `qvboot.efi` for UEFI Secure Boot with your db key:
   ```bash
   sbsign --key db.key --cert db.crt --output BOOTX64.EFI boot/efi/build/qvboot.efi
   ```
4. Lay out the EFI system partition:
   ```
   /EFI/BOOT/BOOTX64.EFI            (or register it with efibootmgr)
   /EFI/quantavirt/qvboot.cfg
   /boot/quantavirt.elf
   /boot/disk.img
   /boot/quantavirt.sig
   ```
   `qvboot.cfg` only names the files. Everything in it is checked against
   the signed manifest:
   ```
   kernel   /boot/quantavirt.elf
   cmdline  console=ttyS0,115200
   module   /boot/disk.img disk
   manifest /boot/quantavirt.sig
   ```
5. In the firmware setup, enroll your db certificate (and your PK/KEK, or
   use the vendor's), then enable UEFI Secure Boot. At boot `qvboot` prints
   `UEFI Secure Boot: enabled` and `VERIFIED` before it starts the
   hypervisor. Any mismatch prints `BOOT REFUSED` and halts.

To roll back to an older signed image deliberately, it must have a security
version at least the minimum built into the hypervisor and `qvboot`
(`QV_MIN_SVN`). Raise the minimum and re-sign with a higher `--svn` to
retire old images after a security fix.

CI runs this whole chain on every push (`uefi-secure-boot` in
`.github/workflows/security.yml`, `scripts/testing/uefi-boot-tests.sh`).
It has not yet been run on physical hardware.

## Attestation Verification

### Set Up a Verification Policy

```bash
# Record the current platform measurements as the reference baseline
quantavirt system attestation baseline create \
  --output /etc/quantavirt/attestation/baseline.json

# Verify a remote host against the baseline
quantavirt system attestation verify \
  --host hypervisor-02.example.com \
  --baseline /etc/quantavirt/attestation/baseline.json
```

### Automated Attestation

Configure periodic attestation checks:

```toml
[attestation]
enabled = true
interval_minutes = 60
baseline_file = "/etc/quantavirt/attestation/baseline.json"
on_failure = "alert"   # "alert", "quarantine", "shutdown"
```

## QuantaCenter and Host Agents: Per-Host Tokens and TLS Pins

Each agent accepts one bearer token (`[auth] token` in `agent.toml`) and sends
the same token on its heartbeats. By default every host uses the same token,
QuantaCenter's `[agent] token`. Anyone who takes over one host then holds
the token for every other host's agent, which runs as root.

Give each host its own token, and pin its agent's certificate:

1. Generate a token on the host (`openssl rand -hex 32`) and set it as
   `[auth] token` in that host's `agent.toml`. Restart the agent; it logs its
   certificate's SHA-256 fingerprint at startup.
2. Tell QuantaCenter both (admin):

   ```bash
   curl -X PUT -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
     https://quantacenter:8443/api/v1/hosts/$HOST_ID/agent-credentials \
     -d '{"agent_token": "<the host token>", "tls_pin": "AB:CD:...:EF"}'
   ```

From then on, for that host:

- QuantaCenter sends only that host's token to its address. If a pin is
  set, it accepts only the certificate with that fingerprint; `[agent]
  ca_cert` and `insecure_skip_verify` no longer apply to it.
- A heartbeat naming the host is accepted only with that host's own token.
  The shared token is refused.

Once every host has its own token, you can rotate the shared one, or
remove it if you set each new host's credentials before its agent starts
heartbeating.

### Adding Hosts

Only an admin adds a host (`POST /api/v1/hosts`, or `quantavirt host add`),
and only at an `https://` address. QuantaCenter sends that address the agent
token, VM operations and disk passphrases, so adding a host is as sensitive
as moving one.

A heartbeat from a host QuantaCenter doesn't know is refused with
`403 Forbidden`. Any holder of the shared token could otherwise add a host
of their own and have VMs, and the shared token itself, sent to it. To let
agents register themselves, for example while setting up a cluster, set in
`quantacenter.toml`:

```toml
[agent]
auto_register = true
```

Turn it off again once the hosts are in. Hosts registered this way must
still report an `https://` address.

QuantaCenter never sends a request to a host agent over plain `http`: a host
registered at an `http://` address before this release gets no requests.
Move it to its `https://` address (`PUT /api/v1/hosts/{id}/address`).

`GET .../agent-credentials` reports whether a host has its own token, never
the token itself, plus its pin. A `PUT` replaces both: leave one out to clear
it. Tokens are stored in QuantaCenter's database, as the shared token is in
its config file.

## Host Agent: Host Paths, VNC Console and QEMU Sandbox

The host agent (`quantavirt-agent`, `/etc/quantavirt/agent.toml`) runs as
root. Three settings limit what an API caller, or a compromised QEMU, can do
with that.

**Allowed host paths (`[storage]`).** Every host path an API request carries
is resolved (symlinks followed, `..` refused, relative paths refused) and must
lie inside a configured directory, or the request fails with 400:

| Request field | Allowed in |
|---|---|
| `disk_path`, `cdrom_path` (VM register; QuantaCenter sends a VM's ISO as `cdrom_path`) | `image_dirs`, or the VM's own directory `/var/lib/quantavirt/vms/<id>` |
| `path` of `POST /api/v1/vms/:id/backup` and `/restore` (and its `.meta.json`) | `backup_dirs` |

```toml
[storage]
image_dirs  = ["/var/lib/quantavirt/images", "/var/lib/quantavirt/disks"]   # defaults
backup_dirs = ["/var/lib/quantavirt/backups"]                               # default
```

On Windows the defaults are under `C:\ProgramData\QuantaVirt`. Paths are
checked again when a VM starts and before every backup or restore copy, and
QEMU is given the resolved path. Keep these directories writable by root only:
someone who can write into them can swap a file for a symlink.

**VNC console (`[qemu] vnc_listen`).** QEMU's VNC server has no password and
no TLS. It listens on `127.0.0.1` by default (`"unix"` puts it on a socket in
the VM's directory). Consoles are reached through the agent's
`GET /api/v1/vms/:id/console` WebSocket, which requires the agent token and is
served over the agent's TLS listener; QuantaCenter's console proxy uses it.
`vnc_listen = "0.0.0.0"` restores the old behaviour (anyone who can reach port
5900+N gets the console) and is logged as a warning.

**QEMU sandbox (`[qemu] sandbox`, default `true`).** On Linux QEMU starts with
`-sandbox on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny`:
a compromised QEMU cannot start programs, change user IDs or change
scheduling. Nothing the agent asks QEMU to do spawns a process. `-daemonize`
needs fork, which the sandbox refuses, so sandboxed QEMU runs in the
foreground as a child of the agent. Set `sandbox = false` only for a QEMU
built without seccomp support. QEMU still runs as root (no `-runas`).

**QuantaVirt QEMU build (`[qemu] binary`, `[qemu] require_quantavirt_build`).**
QuantaVirt ships its own QEMU ([dyber-pqc/qemu](https://github.com/dyber-pqc/qemu)):
QEMU 11.1 with post-quantum TLS enforced by QEMU itself, verified boot images,
and a hardened, reproducible build bundling GnuTLS with ML-KEM. The release
tarball is built for Ubuntu 24.04 and links against a few distribution
libraries, listed under `runtime-packages:` in its manifest. Check its SHA-256
against the release, unpack it and install those packages:

```sh
sha256sum -c quantavirt-qemu-*.tar.xz.sha256
sudo mkdir -p /opt/quantavirt/qemu
sudo tar -xJf quantavirt-qemu-*.tar.xz --strip-components=1 -C /opt/quantavirt/qemu
sudo apt-get install --no-install-recommends $(sed -n \
    '/^runtime-packages:/,/^[^ ]/s/^  //p' \
    /opt/quantavirt/qemu/share/quantavirt/BUILD-MANIFEST)
```

The agent then uses it instead of the distribution's QEMU (set `binary` to use
another path) and takes `qemu-img` from the same directory. CI boots VMs
through the agent with the current release, with SeaBIOS and with UEFI
(`.github/workflows/agent-qemu-e2e.yml`). At start-up the agent asks
the binary what it supports and logs it; `GET /api/v1/system/health` reports it
under `qemu`.

With that build, on Linux:

- VMs with `uefi` firmware get the UEFI firmware of the QEMU package
  (`share/qemu/edk2-i386-vars.fd` and `edk2-x86_64-code.fd`, joined into one
  4 MiB image), not the distribution's OVMF. The `ovmf` package is only needed
  with another QEMU;
- firmware other than QEMU's own SeaBIOS (the UEFI firmware, the Dyber BIOS for
  `dyber`) is read once by the agent, hashed, and copied into a memfd sealed
  against writing, growing and shrinking. QEMU gets a read-only descriptor to it
  (`-add-fd`, `-bios /dev/fdset/N`), so the bytes it boots cannot be swapped
  between the agent reading them and QEMU loading them;
- QEMU runs with `-machine q35,sealed-boot-images=on`: any boot image that is
  neither a sealed memfd nor in QEMU's own firmware directory is refused, which
  also stops a `bios-256k.bin` planted in QEMU's working directory from
  replacing the real firmware;
- once QEMU is up, the agent compares `query-boot-images` with what it sealed
  and stops the VM on any difference.

From release 11.1.4-5, VMs show the Dyber duck at power-on, with BIOS and with
UEFI firmware. This adds about two seconds to the start of a VM.

**Upgrading hosts with UEFI VMs.** A running VM keeps its firmware until it is
stopped and started again.

- *Live migration* works between upgraded hosts and hosts that still use an OVMF
  image of 4 MiB, such as Ubuntu 24.04's. QEMU refuses a VM whose firmware has
  another size; stop such a VM and start it on the new host.
- *VMs with a TPM:* the firmware is measured into PCR 0, so PCR 0 changes the
  first time the VM starts with the new firmware. What the guest sealed to the
  old value does not open: BitLocker asks for its recovery password once, and
  LUKS volumes bound to PCR 0 for a passphrase. Have those at hand before
  restarting such a VM on an upgraded host. The same applies to every later
  firmware update.

Set `require_quantavirt_build = true` to refuse to start VMs with any other
QEMU. With the distribution's QEMU the agent works as before and logs a
warning. The agent's own traffic (migration, API, consoles) is protected by its
X25519MLKEM768 TLS whichever QEMU runs: QEMU itself only listens on loopback or
Unix sockets.

## Encrypted VM Disks (ML-KEM-Wrapped Passphrases)

A VM's local disk can be a qcow2 image with LUKS encryption. Its passphrase
never reaches the host in clear. It is sealed to the host's post-quantum
key, and only QEMU opens it, while it starts the VM. This needs QuantaVirt
QEMU 11.1.4-2 or later (its `secret_mlkem` object; `GET
/api/v1/system/health` shows `qemu.secret_mlkem`) and Linux.

**The host key.** On first start the agent creates an ML-KEM-768 key for the
host: a 64-byte seed in `[storage] disk_key_file` (default
`/var/lib/quantavirt/keys/disk-mlkem768.seed`, mode 0600; the agent refuses
a key file that group or others can read). Its public key is at
`GET /api/v1/host/disk-key`:

```json
{"algorithm": "ML-KEM-768",
 "format": "QVSM v1 (HPKE base mode, ML-KEM-768, HKDF-SHA256, AES-256-GCM)",
 "public_key": "<base64, 1184 bytes>", "fingerprint": "<sha256 hex>"}
```

The seed is the only thing that opens this host's disks: back it up as you
would a root CA key. A host that loses it cannot start its encrypted VMs.

**With QuantaCenter.** Create the VM with `"encrypted_disk": true` and a
`disk_size_gb` (`POST /api/v1/vms`; the vault must be unsealed).
QuantaCenter then:

- generates a random passphrase (32 bytes) and keeps it in its vault as
  the secret `vm-disk-key/<vm-id>`, linked to the VM. Reading it needs
  operator rights on that VM. It cannot be rotated or deleted while the VM
  exists, because the disk only opens with it. It is deleted with the VM;
- each time it starts the VM on a host, or registers it on the destination
  of a live migration, fetches that host's key from
  `GET /api/v1/host/disk-key` over the agent's X25519MLKEM768 TLS, wraps
  the passphrase to it for the VM's id, and sends the result as
  `wrapped_disk_key`. The VM's events record each wrap with the host key's
  fingerprint (`disk_key_wrapped`);
- reports the start as failed (502), not the VM as running, when the
  host has no disk key, the vault is sealed, or the agent cannot open the
  disk.

Hosts never store the passphrase in clear, and the vault never sends it
to a host unwrapped. Cloning a VM with an encrypted disk is refused.

**Without QuantaCenter.** Seal the passphrase to the host's public key
with the VM's id as context, for example with the keytool, which also
generates the passphrase:

```sh
curl -sH "Authorization: Bearer $TOKEN" https://host:8089/api/v1/host/disk-key > host.json
quantavirt-keytool wrap-secret --public-key host.json --fingerprint <sha256> \
    --context <vm-id> --save-secret <vm-id>.passphrase
```

It prints the wrapped passphrase (base64). Register the VM with it as
`wrapped_disk_key`, and with `disk_size_gb` (the agent creates
`disk0.qcow2` with LUKS encryption) or a `disk_path` to an encrypted qcow2.
Keep the `.passphrase` file somewhere safe and off the host: it is what lets
the disk be opened elsewhere (re-wrapped to another host's key, or read
with `qemu-img` and the passphrase).

**What happens at start.** The agent stores the wrapped passphrase in the
VM's directory (`disk0.key.qvsm`), and gives QEMU:

- the host's seed through a pipe: the agent writes the 64 bytes and closes
  its end before QEMU starts, and QEMU reads them through
  `/proc/self/fd/N` (`-object secret,id=qv-hostkey,...`), so afterwards the
  pipe is empty and the key is never a file QEMU could open again;
- `-object secret_mlkem,id=qv-disk0-key,key-secret=qv-hostkey,context=<vm-id>,file=...disk0.key.qvsm`,
  which unwraps the passphrase;
- `-drive ...,encrypt.format=luks,encrypt.key-secret=qv-disk0-key`, so QEMU
  refuses to run the VM on an unencrypted image.

Once QEMU answers on QMP, the agent deletes `qv-hostkey` (`object-del`):
QEMU keeps only this VM's passphrase, not the key that opens every VM's
disk on the host. A passphrase wrapped for another VM id, another host or
a changed blob does not open: QEMU exits and the start fails with
`Unable to unwrap secret 'qv-disk0-key'`.

**Limits.** Local qcow2 disks only (no Ceph RBD yet). Live migration moves
memory and device state, so the disk must be on shared storage; the
destination gets the passphrase wrapped to its own key. HA recovery does
not move disks either. QuantaCenter trusts the key an agent reports, as it
trusts the agent: the agent's TLS certificate is what authenticates it.
CI boots an encrypted VM through the agent and checks that the guest's
data is not in the image in clear, survives a restart, and does not open
under another VM id (`scripts/testing/agent-qemu-e2e.sh`).

**Backups.** The agent reads a disk for backup through QEMU, so the backup
stream holds the guest's plaintext. QuantaCenter therefore always encrypts
the backups of a VM with an encrypted disk, even when the protection
policy has `encryption` off; with no backup key (`QUANTAPROTECT_BACKUP_KEY`)
such a backup fails instead of being written in clear.

While it reads a running VM, the agent keeps a temporary overlay in the
VM's directory, into which QEMU copies the old content of every block the
guest rewrites. For an encrypted disk that overlay is itself a qcow2 with
LUKS encryption, under a random key that exists only in that QEMU and in
the agent's memory for the length of the read: plaintext never reaches the
host's disk. CI checks this against a real QEMU
(`encrypted_disk_fleeces_into_an_encrypted_overlay`).

A stopped encrypted VM is read through a short-lived helper QEMU that the
agent starts with the same `secret` and `secret_mlkem` objects the VM
starts with (the host key through a one-shot pipe), so it can be backed up
too. Third-party backup tools reading through
`GET /api/v1/backup/vms/{id}/disks/{disk}/read` get the plaintext too;
that needs operator rights on the VM, which also allow reading its
passphrase.

**Restores.** `POST /api/v1/protect/restore` restores a backup onto its own
VM, which must be stopped. QuantaCenter rebuilds the disk from the backup
chain, refusing any layer whose manifest does not authenticate or whose
data does not match its SHA3-256, and sends the image with its SHA-256 to
the VM's agent (over the agent's TLS connection; the image is the guest's
plaintext, as a backup read is). The agent creates a new image beside the
disk, LUKS-encrypted with the VM's own passphrase when the disk is
encrypted, writes the data into it through a helper QEMU, and renames it
over the disk only after every byte arrived and the checksum matched.
Plaintext is not written to the host's disks. The VM cannot start during
the restore, and changed-block tracking restarts, so the next backup is a
full one. CI restores an encrypted disk this way with the QuantaVirt QEMU
release and checks the result is LUKS, holds no plaintext, reads back
through the stopped-VM path and does not open under another VM id
(`encrypted_disk_restores_encrypted_and_reads_back_while_stopped`).

Backups, restores and verification are scoped to the VM's project, and
backup targets (which hold storage credentials and paths on the
QuantaCenter host) are added and removed by admins only; S3 secret keys in
a target's config are never returned by the API.

## VM TPMs

A VM can have a TPM 2.0 (a `tpm-crb` device), for BitLocker, `systemd-cryptenroll`,
measured boot or anything else that needs one. This needs QuantaVirt QEMU
11.1.4-4 or later (`GET /api/v1/system/health` shows `qemu.tpm`) and a Linux
host.

- **`simulator`**: the agent runs a software TPM for the VM, a process of its
  own that QEMU talks to over a Unix socket. The agent uses the emulator named
  by the environment variable `QUANTAVIRT_TPM_SIMULATOR`, or else
  `quantatpm-sim` or `swtpm` from its `PATH`. On Debian and Ubuntu, `apt
  install swtpm`; its AppArmor profile must also allow the VMs' directories:

  ```sh
  echo 'owner /var/lib/quantavirt/vms/** rwk,' | sudo tee -a /etc/apparmor.d/local/usr.bin.swtpm
  sudo apparmor_parser -r /etc/apparmor.d/usr.bin.swtpm
  ```

- **`passthrough`**: the VM gets a TPM of the host (`/dev/tpm0`). Only one VM
  can use it, and the host then must not.

Create the VM with `"tpm_mode": "simulator"` (`POST /api/v1/vms`), `quantavirt
vm create --tpm simulator`, or the TPM 2.0 field of the GUI. Directly at an
agent it is `"tpm": {"mode": "simulator"}`. Use UEFI firmware if the guest
relies on measured boot: OVMF measures the boot into the TPM's PCRs.

**Where the state is.** A software TPM's state holds the guest's TPM keys.
When the VM stops, the agent seals it to the host's ML-KEM-768 key (the one
that opens encrypted disks, see above), with the VM's id as context, as
`tpm-state.qvsm` in the VM's directory, and deletes the plaintext. The sealed
file does not open on another host or for another VM. The VM does not start if
its sealed state cannot be opened, rather than starting with an empty TPM.
Back up the host key: without it the guest's TPM keys are lost, and with them
whatever the guest protected only with its TPM.

While the VM runs, its TPM state is on the host's disk in clear, in a
directory only the agent's user can read. If the agent or the host crashes, it
stays there until the VM has run and stopped again. The next start uses that
state, because it is newer than the sealed file. Without a host key (`[storage]
disk_key_file`) the state is never sealed; the agent logs a warning.

**Limits.**

- The VM stays on its host. It cannot be live-migrated, evacuation leaves it
  behind, DRS does not suggest moving it, and HA restarts it only on the same
  host, once that is back.
- Backups contain disks, not the TPM's state. A disk restored on its own VM
  finds the TPM as it is now; after deleting a VM, its TPM is gone. Keep the
  recovery keys of whatever the guest seals to it (for BitLocker, the recovery
  password).
- A software TPM protects the guest's keys from the guest's own software and
  from someone who has the host's disk without its key, not from the host's
  administrator.
- `swtpm` has no post-quantum algorithms: the keys inside the TPM are RSA and
  ECC. What is post-quantum is the sealing of its state.

## Firewall Rules

Restrict API access to management networks:

```bash
# Allow API access only from management subnet
iptables -A INPUT -p tcp --dport 8443 -s 10.0.0.0/24 -j ACCEPT
iptables -A INPUT -p tcp --dport 8443 -j DROP
iptables -A INPUT -p tcp --dport 8444 -s 10.0.0.0/24 -j ACCEPT
iptables -A INPUT -p tcp --dport 8444 -j DROP
```

## Further Reading

- [Security Architecture](../architecture/security.md)
- [PQC Architecture](../architecture/pqc.md)
- [Monitoring](monitoring.md)
