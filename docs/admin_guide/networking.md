# Networking Guide

## Overview

QuantaVirt provides virtual networking through software-defined virtual
switches. VMs connect to virtual switches via emulated or paravirtual NICs.
Multiple network topologies are supported including NAT, bridged, and
isolated configurations.

## Virtual Switch Types

### NAT (Default)

The NAT switch provides outbound connectivity for VMs through the host's
network stack. VMs receive private IP addresses from a built-in DHCP server.

```
  +--------+   +--------+
  |  VM 1  |   |  VM 2  |
  | .2     |   | .3     |
  +---+----+   +---+----+
      |            |
  +---+------------+---+
  | qvnat0 (10.0.0.1)  |   <-- virtual switch
  +---------+----------+
            | NAT
  +---------+----------+
  | Host NIC (eth0)    |
  +--------------------+
```

Configuration:
```toml
[network.switches.default]
type = "nat"
subnet = "10.0.0.0/24"
gateway = "10.0.0.1"
dhcp_start = "10.0.0.2"
dhcp_end = "10.0.0.254"
```

### Bridge

The bridge switch connects VMs directly to the host's physical network. VMs
appear as independent hosts on the LAN and receive IP addresses from the
network's existing DHCP server.

```
  +--------+   +--------+
  |  VM 1  |   |  VM 2  |
  +---+----+   +---+----+
      |            |
  +---+------------+---+
  | qvbr0               |   <-- virtual bridge
  +---------+----------+
            |
  +---------+----------+
  | Host NIC (eth0)    |
  +--------------------+
```

Configuration:
```toml
[network.switches.lan]
type = "bridge"
interface = "eth0"
```

### Isolated

An isolated switch provides connectivity only between VMs on the same switch.
No external access is available.

```toml
[network.switches.internal]
type = "isolated"
subnet = "192.168.100.0/24"
```

## VM NIC Configuration

Each VM can have one or more virtual NICs attached to different switches.

```bash
# Attach a NIC to a VM
quantavirt vm nic add <vm-id> --switch default --model virtio --mac auto

# List NICs on a VM
quantavirt vm nic list <vm-id>

# Remove a NIC
quantavirt vm nic remove <vm-id> --nic <nic-id>
```

### NIC Models

| Model       | Performance | Guest Driver Required | Use Case             |
|-------------|-------------|----------------------|----------------------|
| virtio-net  | High        | VirtIO driver        | Linux/Windows guests |
| e1000       | Medium      | Built-in (most OS)   | Compatibility        |
| rtl8139     | Low         | Built-in (legacy)    | Legacy guests        |

VirtIO is recommended for all guests that support it. It provides the
highest throughput and lowest latency through paravirtualized I/O.

## Port Forwarding

For VMs on NAT switches, port forwarding rules expose services to the
external network.

```bash
# Forward host port 8080 to VM port 80
quantavirt network forward add --switch default \
  --protocol tcp --host-port 8080 --vm-ip 10.0.0.2 --vm-port 80

# List forwarding rules
quantavirt network forward list --switch default

# Remove a forwarding rule
quantavirt network forward remove --switch default --rule-id <id>
```

## VLAN Support

Virtual switches support 802.1Q VLAN tagging. VMs on the same switch can be
isolated into different VLANs.

```bash
# Assign a VM NIC to VLAN 100
quantavirt vm nic update <vm-id> --nic <nic-id> --vlan 100
```

Bridge mode supports trunk and access port configurations:

```toml
[network.switches.vlan-trunk]
type = "bridge"
interface = "eth0"
vlans = [100, 200, 300]
trunk = true
```

## Network Troubleshooting

### Connectivity Checklist

| Check                            | Command                                |
|----------------------------------|----------------------------------------|
| VM NIC is attached               | `quantavirt vm nic list <vm-id>`       |
| Switch is running                | `quantavirt network switch list`       |
| DHCP lease assigned              | Check guest: `ip addr show`            |
| Port forwarding active           | `quantavirt network forward list`      |
| Host bridge exists               | `ip link show qvbr0`                   |
| Firewall not blocking            | `iptables -L -n` on the host          |

### Packet Capture

Capture traffic on a virtual switch for debugging:

```bash
quantavirt network capture --switch default --duration 30 --output /tmp/capture.pcap
```

Open the resulting file in Wireshark or tcpdump for analysis.

### Common Issues

| Symptom                     | Likely Cause                | Solution                |
|-----------------------------|-----------------------------|-------------------------|
| VM has no IP address        | DHCP not working            | Check switch config     |
| Cannot reach external hosts | NAT masquerade missing      | Restart switch service  |
| VM-to-VM traffic blocked    | Different switches/VLANs    | Verify switch assignment|
| Bridge mode no connectivity | Host NIC not in bridge      | Check bridge interface  |

## Further Reading

- [Configuration](../user_guide/configuration.md)
- [Troubleshooting](troubleshooting.md)
- [VM Specification](../specifications/vm_spec.md)
