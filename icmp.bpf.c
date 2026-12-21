#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#define ETH_P_IP 0x0800
#define ICMP_ECHO 8

struct
{
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 10240);
    __type(key,   __u32); /* IPv4 source address in network byte order */
    __type(value, __u64); /* ICMP packet count */
} icmp_counts SEC(".maps");

SEC("xdp")
int count_icmp_ipv4(struct xdp_md *ctx)
{
    void *data_end = (void *)(long)ctx->data_end;
    void *data = (void *)(long)ctx->data;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end) {
        return XDP_PASS;
    }

    if (eth->h_proto != __bpf_htons(ETH_P_IP)) {
        return XDP_PASS;
    }

    struct iphdr *iph = (void *)(eth + 1);
    if ((void *)(iph + 1) > data_end) {
        return XDP_PASS;
    }

    /* Validate variable IHL (header length in 32-bit words) */
    __u32 ihl_bytes = (__u32)iph->ihl * 4;
    if (ihl_bytes < sizeof(*iph) || (void *)iph + ihl_bytes > data_end) {
        return XDP_PASS;
    }

    if (iph->protocol != IPPROTO_ICMP) {
        return XDP_PASS;
    }

    struct icmphdr *icmph = (void *)iph + ihl_bytes;
    if ((void *)(icmph + 1) > data_end) {
        return XDP_PASS;
    }

    if (icmph->type != ICMP_ECHO) {
        return XDP_PASS;
    }

    __u32 src_ip = iph->saddr;
    __u64 *count = bpf_map_lookup_elem(&icmp_counts, &src_ip);
    if (count)
    {
        __sync_fetch_and_add(count, 1);
    }
    else
    {
        __u64 init_val = 1;
        bpf_map_update_elem(&icmp_counts, &src_ip, &init_val, BPF_ANY);
    }

    return XDP_PASS;
}

char LICENSE[] SEC("license") = "Dual MIT/GPL";
