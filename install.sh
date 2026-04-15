#!/bin/bash
# install.sh — Install the VXLAN Realtek fix on this node and make it persistent.
#
# Usage:
#   sudo ./install.sh [IFACE]
#
# If IFACE is omitted, the default route interface is used.
# The script:
#   1. Installs build dependencies (if vxlan_fix.o not already compiled)
#   2. Compiles vxlan_fix.c into vxlan_fix.o
#   3. Loads the TC BPF filter on ingress of IFACE
#   4. Adds a post-up hook to /etc/network/interfaces for persistence

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OBJ="$SCRIPT_DIR/vxlan_fix.o"
SRC="$SCRIPT_DIR/vxlan_fix.c"

# Determine interface
IFACE="${1:-$(ip route show default | awk '/default/ {print $5}' | head -1)}"
if [[ -z "$IFACE" ]]; then
    echo "ERROR: Could not determine interface. Pass it as an argument: $0 <iface>"
    exit 1
fi

echo "==> Interface: $IFACE"

# Check root
if [[ $EUID -ne 0 ]]; then
    echo "ERROR: This script must be run as root (sudo $0)"
    exit 1
fi

# Build if needed
if [[ ! -f "$OBJ" ]]; then
    echo "==> vxlan_fix.o not found, building..."

    # Install deps if clang is missing
    if ! command -v clang &>/dev/null; then
        echo "==> Installing build dependencies..."
        KERN=$(uname -r)
        apt-get install -y clang llvm libbpf-dev \
            linux-headers-"$KERN" \
            linux-headers-"$(echo "$KERN" | sed 's/-amd64//')-common" 2>/dev/null || \
        apt-get install -y clang llvm libbpf-dev linux-headers-"$KERN"
    fi

    ARCH=$(uname -m)
    clang -O2 -g -target bpf \
        -I/usr/include/"$ARCH"-linux-gnu \
        -I/usr/include \
        -c "$SRC" -o "$OBJ"
    echo "==> Compiled: $OBJ"
fi

# Load TC BPF
echo "==> Loading TC BPF filter on $IFACE ingress..."
tc qdisc add dev "$IFACE" clsact 2>/dev/null || true
tc filter del dev "$IFACE" ingress 2>/dev/null || true
tc filter add dev "$IFACE" ingress bpf da obj "$OBJ" sec tc
echo "==> Loaded."

# Persist via /etc/network/interfaces
IFACES_FILE="/etc/network/interfaces"
POST_UP_1="    post-up tc qdisc add dev $IFACE clsact || true"
POST_UP_2="    post-up tc filter add dev $IFACE ingress bpf da obj $OBJ sec tc || true"

if grep -q "vxlan_fix.o" "$IFACES_FILE" 2>/dev/null; then
    echo "==> /etc/network/interfaces already has post-up hooks, skipping."
else
    echo "==> Adding post-up hooks to $IFACES_FILE..."
    # Insert post-up lines after the iface <IFACE> line
    sed -i "/^iface $IFACE /a\\
$POST_UP_1\\
$POST_UP_2" "$IFACES_FILE"
    echo "==> Done. TC BPF will auto-load on next boot."
fi

echo ""
echo "==> Installation complete. Verify with:"
echo "    tc filter show dev $IFACE ingress"
echo "    curl http://<swarm-node-ip>:<service-port>"
