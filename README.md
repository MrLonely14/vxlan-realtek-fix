# vxlan-realtek-fix

A TC (Traffic Control) eBPF program that fixes a Realtek RTL8168G NIC firmware
bug causing Docker Swarm (and any VXLAN-based overlay network) to silently drop
all cross-node data traffic.

## The Bug

Realtek RTL8168G NICs (driver `r8168` or `r8169`) have a firmware bug: for any
VXLAN packet that carries a payload, the NIC **inflates both the outer IP `tot_len`
and outer UDP `len` fields by exactly 50 bytes** on transmit. The 50-byte value is
the total size of the outer encapsulation headers:

```
Ethernet (14) + IP (20) + UDP (8) + VXLAN (8) = 50 bytes
```

The NIC also produces wrong IP and UDP checksums computed against the inflated values.

### Why this breaks Docker Swarm

Docker Swarm uses VXLAN over UDP port 4789 to route traffic between nodes.
When node A sends a VXLAN packet to node B, the corrupted headers cause node B's
kernel to drop the packet at two layers:

- **IP layer**: `IpExtInTruncatedPkts` — claimed `tot_len` (real + 50) > actual received bytes
- **UDP layer**: `UdpInErrors` — UDP `len` field (real + 50) > actual SKB data

Small control packets (TCP SYN, SYN-ACK, ACK) carry no payload and are **not
affected** by the bug. This means TCP connections establish successfully — the
three-way handshake completes — but data never flows. Symptoms:

- Services are accessible from the node that hosts the container
- All cross-node requests time out after the TCP connection is established
- `curl` connects but hangs until timeout; browser shows a loading spinner forever

### Affected hardware

Confirmed affected:
- **HP 290 G1 MT** — RTL8168G, firmware `rtl8168g-2_0.0.1 02/06/13`
- **Lenovo V520-15IKL** — RTL8168G, same firmware

The bug appears specific to the RTL8168G firmware revision. Other Realtek NIC
models may or may not be affected.

### Diagnosis

On the receiving node, check if `IpExtInTruncatedPkts` increases when a service
request is made across nodes:

```bash
# Before request
paste <(grep IpExt /proc/net/netstat | head -1 | tr ' ' '\n') \
      <(grep IpExt /proc/net/netstat | tail -1 | tr ' ' '\n') | grep Truncated

# Make a cross-node request, then check again
# If the counter increased, your NIC has this bug
```

Capture VXLAN packets and look for `total length X > length Y (invalid)`:

```bash
sudo tcpdump -i <iface> -n -v udp port 4789 | grep invalid
# Example: IP [total length 234 > length 184] (invalid)
# The difference (50 bytes) is the signature of this bug
```

---

## The Fix

This repo provides a TC eBPF program (`vxlan_fix.c`) that runs on ingress of the
physical NIC on each affected node. For incoming VXLAN packets where the claimed
IP length exceeds the actual received frame size, it:

1. Corrects `ip->tot_len` to the actual received length
2. Updates the IP header checksum (incremental update via `bpf_l3_csum_replace`)
3. Corrects `udp->len` to `actual_ip_len - ip_header_len`
4. Zeros the UDP checksum — disabling verification, which is valid for VXLAN
   per [RFC 7348 §4](https://www.rfc-editor.org/rfc/rfc7348#section-4)

The fix must be applied on **both** nodes, because both send and receive VXLAN
traffic and both NICs have the same firmware bug.

---

## Requirements

- Linux kernel ≥ 5.2 (TC BPF with `bpf_l3_csum_replace` and `bpf_skb_store_bytes`)
- `clang`, `llvm`, `libbpf-dev`, `linux-headers-$(uname -r)`
- `iproute2` with `tc` that supports BPF (`tc filter ... bpf`)

Tested on: **Debian 13 (trixie)**, kernel **6.12.73**, Docker **29.4.0**

---

## Installation

### Quick install (recommended)

Run on each affected node:

```bash
git clone https://github.com/mrlonely14/vxlan-realtek-fix
cd vxlan-realtek-fix
sudo ./install.sh
```

The script auto-detects the default interface, builds the BPF object, loads the
TC filter, and adds a `post-up` hook to `/etc/network/interfaces` for persistence
across reboots.

To specify the interface explicitly:

```bash
sudo ./install.sh enp2s0
```

### Manual install

```bash
# 1. Install build dependencies
sudo apt-get install -y clang llvm libbpf-dev linux-headers-$(uname -r) \
    linux-headers-$(uname -r | sed 's/-amd64//')-common

# 2. Compile
make

# 3. Load (replace enp1s0 with your interface)
sudo tc qdisc add dev enp1s0 clsact
sudo tc filter add dev enp1s0 ingress bpf da obj vxlan_fix.o sec tc

# 4. Persist — add to /etc/network/interfaces under the iface stanza:
#     post-up tc qdisc add dev enp1s0 clsact || true
#     post-up tc filter add dev enp1s0 ingress bpf da obj /path/to/vxlan_fix.o sec tc || true
```

### Verify

```bash
# Check the filter is loaded
tc filter show dev enp1s0 ingress

# Test cross-node routing (from the node that does NOT host the container)
curl http://<any-swarm-node-ip>:<service-port>

# Confirm truncated drops stopped
paste <(grep IpExt /proc/net/netstat | head -1 | tr ' ' '\n') \
      <(grep IpExt /proc/net/netstat | tail -1 | tr ' ' '\n') | grep Truncated
# Counter should not increase while making requests
```

---

## Uninstall

```bash
sudo tc qdisc del dev enp1s0 clsact
# Also remove the post-up lines from /etc/network/interfaces
```

Or with make:

```bash
sudo IFACE=enp1s0 make uninstall
```

---

## Why not just disable TX offloading?

`ethtool -K <iface> tx off gso off tso off` was tried. It does not prevent the
firmware from modifying the IP/UDP length fields — the corruption happens in NIC
firmware after the kernel hands off the packet, and the ethtool flags do not
control this specific firmware behavior.

Switching from the kernel `r8169` driver to Realtek's official `r8168-dkms` driver
also does not help — both drivers use the same NIC firmware.

---

## Files

| File | Description |
|------|-------------|
| `vxlan_fix.c` | TC BPF source — the fix |
| `Makefile` | Build and install targets |
| `install.sh` | One-shot install + persistence script |

---

## License

GPL-2.0 — same as the Linux kernel BPF helpers this program uses.
