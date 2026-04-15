// SPDX-License-Identifier: GPL-2.0
//
// vxlan_fix.c — TC ingress BPF program to work around a Realtek RTL8168G NIC
// firmware bug that corrupts outgoing VXLAN packets.
//
// Bug description
// ---------------
// On Realtek RTL8168G NICs (driver r8168/r8169), the NIC firmware inflates both
// the outer IP `tot_len` and outer UDP `len` fields by exactly 50 bytes for any
// VXLAN packet that carries a payload (PSH flag). The 50-byte inflation matches
// the total outer header overhead:
//
//   Ethernet (14) + IP (20) + UDP (8) + VXLAN (8) = 50 bytes
//
// The NIC also produces wrong IP and UDP checksums based on the inflated lengths.
// Small control packets (SYN, ACK, etc.) with no payload are not affected.
//
// Effect on Docker Swarm routing mesh
// ------------------------------------
// Docker Swarm uses VXLAN over UDP port 4789 to route traffic between nodes.
// The corrupted packets cause:
//   - IP layer to drop them as truncated  (IpExtInTruncatedPkts)
//   - UDP layer to drop them for bad length (UdpInErrors)
// TCP handshakes succeed (SYN/ACK have no payload), but data never flows.
// Result: any service request that requires cross-node routing times out.
//
// Fix
// ---
// This TC BPF program runs on ingress of the physical NIC on each swarm node.
// When a VXLAN packet arrives with claimed IP length > actual received bytes, it:
//   1. Corrects ip->tot_len to the actual received frame size
//   2. Updates the IP header checksum (incremental, via bpf_l3_csum_replace)
//   3. Corrects udp->len to actual_ip_len - ip_header_len
//   4. Zeros the UDP checksum (disabling it, which is valid per RFC 7348)
//
// Load with:
//   tc qdisc add dev <iface> clsact
//   tc filter add dev <iface> ingress bpf da obj vxlan_fix.o sec tc
//
// Tested on: Debian 13, kernel 6.12.73, Docker 29.4.0, Docker Swarm overlay
// Affected hardware: Realtek RTL8168G (HP 290 G1 MT, Lenovo V520-15IKL)

#include <linux/bpf.h>
#include <linux/pkt_cls.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/udp.h>
#include <linux/in.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#define VXLAN_PORT 4789

SEC("tc")
int vxlan_fix(struct __sk_buff *skb)
{
	void *data     = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;

	/* Parse Ethernet header */
	struct ethhdr *eth = data;
	if ((void *)(eth + 1) > data_end)
		return TC_ACT_OK;

	if (eth->h_proto != bpf_htons(ETH_P_IP))
		return TC_ACT_OK;

	/* Parse outer IP header */
	struct iphdr *ip = (void *)(eth + 1);
	if ((void *)(ip + 1) > data_end)
		return TC_ACT_OK;

	if (ip->protocol != IPPROTO_UDP)
		return TC_ACT_OK;

	/* Validate and compute IP header length */
	__u32 ip_hdr_len = (__u32)(ip->ihl) * 4;
	if (ip_hdr_len < 20 || ip_hdr_len > 60)
		return TC_ACT_OK;

	/* Parse outer UDP header */
	struct udphdr *udp = (void *)ip + ip_hdr_len;
	if ((void *)(udp + 1) > data_end)
		return TC_ACT_OK;

	if (udp->dest != bpf_htons(VXLAN_PORT))
		return TC_ACT_OK;

	/*
	 * Actual IP length from raw packet boundaries.
	 * Using data_end - data rather than skb->len avoids ambiguity about
	 * whether skb->len includes the Ethernet header in TC context.
	 */
	__u16 actual_ip_len  = (__u16)((long)data_end - (long)data - ETH_HLEN);
	__u16 claimed_ip_len = bpf_ntohs(ip->tot_len);

	/* Only act when the NIC has inflated the lengths (+50 corruption) */
	if (claimed_ip_len <= actual_ip_len)
		return TC_ACT_OK;

	/*
	 * Pre-compute all values and offsets before calling helpers.
	 * bpf_skb_store_bytes() invalidates packet data pointers, so we must
	 * not access packet memory after the first helper call.
	 */
	__be16 old_tot_len = ip->tot_len;
	__be16 new_tot_len = bpf_htons(actual_ip_len);
	__be16 new_udp_len = bpf_htons((__u16)(actual_ip_len - ip_hdr_len));
	__u16  zero        = 0;

	__u32 ip_csum_off  = ETH_HLEN + offsetof(struct iphdr,  check);
	__u32 ip_len_off   = ETH_HLEN + offsetof(struct iphdr,  tot_len);
	__u32 udp_len_off  = ETH_HLEN + ip_hdr_len + offsetof(struct udphdr, len);
	__u32 udp_csum_off = ETH_HLEN + ip_hdr_len + offsetof(struct udphdr, check);

	/* 1. Fix IP checksum for the corrected tot_len (incremental update) */
	bpf_l3_csum_replace(skb, ip_csum_off, old_tot_len, new_tot_len, 2);

	/* 2. Write corrected IP tot_len */
	bpf_skb_store_bytes(skb, ip_len_off, &new_tot_len, sizeof(new_tot_len), 0);

	/* 3. Write corrected UDP len (NIC inflates this field too) */
	bpf_skb_store_bytes(skb, udp_len_off, &new_udp_len, sizeof(new_udp_len), 0);

	/*
	 * 4. Zero the UDP checksum so the kernel skips verification.
	 *    The NIC produced a wrong checksum based on the inflated lengths.
	 *    A zero checksum is explicitly permitted for UDP/VXLAN (RFC 7348 §4).
	 */
	bpf_skb_store_bytes(skb, udp_csum_off, &zero, sizeof(zero), 0);

	return TC_ACT_OK;
}

char _license[] SEC("license") = "GPL";
