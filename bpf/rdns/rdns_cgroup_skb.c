// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build obi_bpf_ignore
#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_helpers.h>
#include <bpfcore/bpf_builtins.h>
#include <bpfcore/bpf_endian.h>
#include <bpfcore/utils.h>

#include <common/connection_info.h>
#include <common/pin_internal.h>
#include <common/protocol_defs.h>

#include <logger/bpf_dbg.h>

// Passes the DNS answers that sockets receive to user space, with the cgroup and the address that
// received them. Attached to the root cgroup, so it runs for every socket of the host.
// https://datatracker.ietf.org/doc/html/rfc1035

char LICENSE[] SEC("license") = "Dual BSD/GPL";

enum : u16 { k_dns_port = 53 };

enum {
    k_cgroup_skb_pass = 1,
    // the EDNS UDP payload size recommended by DNS Flag Day 2020
    k_dns_msg_max_len = 1232,
    k_ipv4_ihl_unit = 4,
    k_ipv6_max_ext_headers = 4,
    k_ipv6_ext_len_unit = 8,
    k_ipv6_frag_header_len = 8,
    // a wakeup costs far more than capturing an answer; user space polls for the answers below it
    k_dns_answers_wakeup_bytes = 1 << 16,
};

enum : u8 {
    k_ipproto_hopopts = 0,
    k_ipproto_routing = 43,
    k_ipproto_fragment = 44,
    k_ipproto_dstopts = 60,
};

// RFC 1035 section 4.1.1
enum : u8 {
    k_dns_flags_qr = 0x80,
    k_dns_flags_opcode = 0x78,
    k_dns_flags_z = 0x40,
    k_dns_flags_rcode = 0x0f,
};

struct dns_header {
    __be16 id;
    u8 flags_hi;
    u8 flags_lo;
    __be16 qdcount;
    __be16 ancount;
    __be16 nscount;
    __be16 arcount;
};

typedef struct dns_answer {
    u64 cgroup_id; // of the receiving socket, 0 for the root cgroup
    u8 client[IP_V6_ADDR_LEN];
    u16 len;
    unsigned char msg[k_dns_msg_max_len];
    u8 _pad[6];
} dns_answer_t;

const dns_answer_t *unused_dns_answer __attribute__((unused));

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 20);
    __uint(pinning, OBI_PIN_INTERNAL);
} dns_answers SEC(".maps");

static __always_inline bool from_dns_port(const void *udp, const void *data_end) {
    const struct udphdr *udph = udp;

    return (const void *)(udph + 1) <= data_end && udph->source == bpf_htons(k_dns_port);
}

// Both return the offset of the UDP header of an answer from the DNS port, or 0.
static __always_inline u32 ipv4_dns_udp_off(const struct __sk_buff *skb, u8 *client) {
    const void *data = (void *)(long)skb->data;
    const void *data_end = (void *)(long)skb->data_end;
    const struct iphdr *iph = data;

    if ((const void *)(iph + 1) > data_end || iph->protocol != IPPROTO_UDP) {
        return 0;
    }

    const u32 ihl_len = iph->ihl * k_ipv4_ihl_unit;

    if (ihl_len < sizeof(*iph) || !from_dns_port(data + ihl_len, data_end)) {
        return 0;
    }

    bpf_memcpy(client, ip4ip6_prefix, sizeof(ip4ip6_prefix));
    bpf_memcpy(client + sizeof(ip4ip6_prefix), &iph->daddr, sizeof(iph->daddr));

    return ihl_len;
}

static __always_inline u32 ipv6_dns_udp_off(const struct __sk_buff *skb, u8 *client) {
    const void *data = (void *)(long)skb->data;
    const void *data_end = (void *)(long)skb->data_end;
    const struct ipv6hdr *ip6h = data;

    if ((const void *)(ip6h + 1) > data_end) {
        return 0;
    }

    u32 off = sizeof(*ip6h);
    u8 next = ip6h->nexthdr;

    for (u8 i = 0; i < k_ipv6_max_ext_headers && next != IPPROTO_UDP; i++) {
        const struct ipv6_opt_hdr *opt = data + off;

        if ((const void *)(opt + 1) > data_end) {
            return 0;
        }

        switch (next) {
        case k_ipproto_hopopts:
        case k_ipproto_routing:
        case k_ipproto_dstopts:
            off += ((u32)opt->hdrlen + 1) * k_ipv6_ext_len_unit;
            break;
        case k_ipproto_fragment:
            off += k_ipv6_frag_header_len;
            break;
        default:
            return 0;
        }

        next = opt->nexthdr;
    }

    if (next != IPPROTO_UDP || !from_dns_port(data + off, data_end)) {
        return 0;
    }

    bpf_memcpy(client, &ip6h->daddr, IP_V6_ADDR_LEN);

    return off;
}

static __always_inline bool is_dns_answer(const struct dns_header *hdr) {
    return (hdr->flags_hi & (k_dns_flags_qr | k_dns_flags_opcode)) == k_dns_flags_qr &&
           (hdr->flags_lo & (k_dns_flags_z | k_dns_flags_rcode)) == 0 && hdr->qdcount &&
           hdr->ancount;
}

// Hosts that use only cgroup v1 have every socket in the cgroup v2 root, which identifies nothing.
static __always_inline u64 receiving_cgroup(struct __sk_buff *skb) {
    const u64 id = bpf_skb_cgroup_id(skb);

    return id == bpf_skb_ancestor_cgroup_id(skb, 0) ? 0 : id;
}

static __always_inline void
submit_dns_answer(struct __sk_buff *skb, const u8 *client, const u32 udp_off) {
    const u32 dns_off = udp_off + sizeof(struct udphdr);
    struct dns_header hdr;

    if (bpf_skb_load_bytes(skb, dns_off, &hdr, sizeof(hdr)) != 0 || !is_dns_answer(&hdr)) {
        return;
    }

    u32 len = skb->len - dns_off;

    if (len > k_dns_msg_max_len) {
        bpf_d_printk("DNS answer too long to capture: len=%u", len);
        return;
    }

    dns_answer_t *answer = bpf_ringbuf_reserve(&dns_answers, sizeof(*answer), 0);

    if (!answer) {
        bpf_d_printk("failed to reserve DNS answer: len=%u", len);
        return;
    }

    // the header read above guarantees the lower bound; the clamps show both bounds to the verifier
    bpf_clamp_umax(len, k_dns_msg_max_len);
    bpf_clamp_umin(len, sizeof(hdr));

    if (bpf_skb_load_bytes(skb, dns_off, answer->msg, len) != 0) {
        bpf_ringbuf_discard(answer, 0);
        return;
    }

    answer->cgroup_id = receiving_cgroup(skb);
    bpf_memcpy(answer->client, client, sizeof(answer->client));
    answer->len = len;

    // BPF_RB_AVAIL_DATA already counts this reserved answer
    const bool wakeup =
        bpf_ringbuf_query(&dns_answers, BPF_RB_AVAIL_DATA) >= k_dns_answers_wakeup_bytes;

    bpf_ringbuf_submit(answer, wakeup ? BPF_RB_FORCE_WAKEUP : BPF_RB_NO_WAKEUP);
}

SEC("cgroup_skb/ingress")
int obi_dns_answers(struct __sk_buff *skb) {
    u8 client[IP_V6_ADDR_LEN];
    u32 udp_off = 0;

    if (skb->protocol == bpf_htons(ETH_P_IP)) {
        udp_off = ipv4_dns_udp_off(skb, client);
    } else if (skb->protocol == bpf_htons(ETH_P_IPV6)) {
        udp_off = ipv6_dns_udp_off(skb, client);
    }

    if (udp_off) {
        submit_dns_answer(skb, client, udp_off);
    }

    return k_cgroup_skb_pass;
}
