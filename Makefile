CLANG   ?= clang
ARCH    := $(shell uname -m)
KERN    := $(shell uname -r)

CFLAGS := -O2 -g -target bpf \
          -I/usr/include/$(ARCH)-linux-gnu \
          -I/usr/include

OBJ := vxlan_fix.o

.PHONY: all clean install uninstall

all: $(OBJ)

$(OBJ): vxlan_fix.c
	$(CLANG) $(CFLAGS) -c $< -o $@

install: $(OBJ)
	@IFACE=$${IFACE:-$(shell ip route show default | awk '/default/ {print $$5}' | head -1)}; \
	echo "Installing TC BPF fix on $$IFACE ingress..."; \
	tc qdisc add dev $$IFACE clsact 2>/dev/null || true; \
	tc filter del dev $$IFACE ingress 2>/dev/null || true; \
	tc filter add dev $$IFACE ingress bpf da obj $(OBJ) sec tc; \
	echo "Done. Verify with: tc filter show dev $$IFACE ingress"

uninstall:
	@IFACE=$${IFACE:-$(shell ip route show default | awk '/default/ {print $$5}' | head -1)}; \
	echo "Removing TC BPF fix from $$IFACE..."; \
	tc qdisc del dev $$IFACE clsact 2>/dev/null || true; \
	echo "Done."

deps:
	apt-get install -y clang llvm libbpf-dev \
	  linux-headers-$(KERN) \
	  linux-headers-$(shell echo $(KERN) | sed 's/-amd64//')-common 2>/dev/null || \
	apt-get install -y clang llvm libbpf-dev linux-headers-$(KERN)

clean:
	rm -f $(OBJ)
