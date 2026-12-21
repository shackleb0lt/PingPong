#include "icmp.skel.h"
#include <bpf/bpf.h>

#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <error.h>
#include <errno.h>
#include <dirent.h>
#include <net/if.h>
#include <sys/stat.h>
#include <arpa/inet.h>

#define MAX_ARG_LEN 256
#define BPF_DIR "/sys/fs/bpf"
#define ICMP_DIR BPF_DIR "/icmp"
#define ICMP_MAP ICMP_DIR "/icmp_stats"

static void cleanup_pins_on_error(void)
{
    struct if_nameindex *if_list = if_nameindex();
    if (if_list == NULL)
        return;

    for (int i = 0; if_list[i].if_index != 0 && if_list[i].if_name != NULL; i++)
    {
        char link_path[MAX_ARG_LEN];
        snprintf(link_path, MAX_ARG_LEN, "%s/xdp_%s", ICMP_DIR, if_list[i].if_name);
        unlink(link_path);
    }

    if_freenameindex(if_list);
    unlink(ICMP_MAP);
}

int enable_program()
{
    int err = 0, attached = 0;
    struct if_nameindex* if_list = NULL;
    struct icmp_bpf *skel = NULL;

    if (mkdir(BPF_DIR, 0755) < 0 && errno != EEXIST)
    {
        perror("mkdir " BPF_DIR);
        return -1;
    }

    if (mkdir(ICMP_DIR, 0755) < 0 && errno != EEXIST) {
        perror("mkdir " ICMP_DIR);
        return -1;
    }

    skel = icmp_bpf__open_and_load();
    if (skel == NULL) {
        fprintf(stderr, "Failed to open and load BPF skeleton\n");
        return -1;
    }

    unlink(ICMP_MAP);
    err = bpf_map__pin(skel->maps.icmp_counts, ICMP_MAP);
    if (err) {
        fprintf(stderr, "Failed to pin map at %s: %d\n", ICMP_MAP, err);
        goto out_err;
    }

    if_list = if_nameindex();
    if (if_list == NULL)
    {
        perror("if_nameindex");
        goto out_err;
    }

    for (int i = 0; if_list[i].if_index != 0 && if_list[i].if_name != NULL; i++)
    {
        const char *ifname = if_list[i].if_name;
        unsigned int ifindex = if_list[i].if_index;

        struct bpf_link *link = bpf_program__attach_xdp(skel->progs.count_icmp_ipv4, (int)ifindex);
        if (link == NULL)
        {
            fprintf(stderr, "Warning: XDP attach failed on %s (index %u): %s\n",
                    ifname, ifindex, strerror(errno));
            continue;
        }

        char link_path[MAX_ARG_LEN];
        snprintf(link_path, MAX_ARG_LEN, "%s/xdp_%s", ICMP_DIR, ifname);
        unlink(link_path);

        err = bpf_link__pin(link, link_path);
        if (err) {
            fprintf(stderr, "Failed to pin link for %s at %s: %d\n", ifname, link_path, err);
            bpf_link__destroy(link);
            if_freenameindex(if_list);
            goto out_err;
        }

        /* Frees the user-space handle; the pinned bpffs entry keeps the link alive */
        bpf_link__destroy(link);
        printf("%d) attached & pinned: index %u name %s -> %s\n", i, ifindex, ifname, link_path);
        attached++;
    }
    if_freenameindex(if_list);

    if (attached == 0)
    {
        fprintf(stderr, "No interfaces accepted XDP attachment\n");
        goto out_err;
    }

    icmp_bpf__destroy(skel);
    return 0;

out_err:
    cleanup_pins_on_error();
    icmp_bpf__destroy(skel);
    return -1;
}

static bool has_prefix(const char *str, const char *prefix)
{
    return strncmp(str, prefix, strnlen(prefix, MAX_ARG_LEN)) == 0;
}

int disable_program(void)
{
    DIR *dir = opendir(ICMP_DIR);
    int rc = 0;

    if (dir == NULL)
    {
        if (errno == ENOENT)
        {
            printf("Nothing to disable: %s does not exist.\n", ICMP_DIR);
            return 0;
        }
        fprintf(stderr, "Failed to open %s: %s\n", ICMP_DIR, strerror(errno));
        return -1;
    }

    struct dirent *entry;
    while ((entry = readdir(dir)) != NULL)
    {
        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0)
        {
            continue;
        }

        char path[PATH_MAX];
        int n = snprintf(path, sizeof(path), "%s/%s", ICMP_DIR, entry->d_name);
        if (n < 0 || (size_t)n >= sizeof(path)) {
            fprintf(stderr, "Path too long for %s\n", entry->d_name);
            rc = -1;
            continue;
        }

        if (has_prefix(entry->d_name, "xdp_"))
        {
            struct bpf_link *link = bpf_link__open(path);
            if (!link)
            {
                fprintf(stderr, "Warning: bpf_obj_get(%s) failed: %s\n", path, strerror(errno));
                rc = -1;
            }
            else
            {
                if (bpf_link__detach(link) != 0)
                {
                    fprintf(stderr, "Warning: bpf_link__detach(%s) failed: %s\n", path, strerror(errno));
                    rc = -1;
                }
                bpf_link__destroy(link);
            }
        }

        if (unlink(path) != 0 && errno != ENOENT)
        {
            fprintf(stderr, "Warning: unlink(%s) failed: %s\n", path, strerror(errno));
            rc = -1;
        }
        else
        {
            printf("Removed %s\n", path);
        }
    }

    closedir(dir);

    if (unlink(ICMP_MAP) != 0 && errno != ENOENT)
    {
        fprintf(stderr, "Warning: unlink(%s) failed: %s\n", ICMP_MAP, strerror(errno));
        rc = -1;
    }

    if (rmdir(ICMP_DIR) != 0 && errno != ENOENT && errno != ENOTEMPTY)
    {
        fprintf(stderr, "Warning: rmdir(%s) failed: %s\n", ICMP_DIR, strerror(errno));
        rc = -1;
    }

    return rc;
}

int show_stats()
{
    int map_fd = bpf_obj_get(ICMP_MAP);
    if (map_fd < 0)
    {
        fprintf(stderr, "bpf_obj_get(%s) failed: %s\n", ICMP_MAP, strerror(errno));
        return -1;
    }

    __u32 key = 0, next_key = 0;
    __u64 value = 0;
    bool has_prev = false;
    char ip_str[INET_ADDRSTRLEN];

    while (true)
    {
        int err = bpf_map_get_next_key(map_fd, has_prev ? &key : NULL, &next_key);
        if (err)
        {
            if (errno != ENOENT)
            {
                fprintf(stderr, "bpf_map_get_next_key failed: %s\n", strerror(errno));
            }
            break;
        }

        if (bpf_map_lookup_elem(map_fd, &next_key, &value) == 0)
        {
            struct in_addr addr = { .s_addr = next_key };
            if (inet_ntop(AF_INET, &addr, ip_str, sizeof(ip_str)))
            {
                printf("%-16s : %llu\n", ip_str, (unsigned long long)value);
            }
        }

        key = next_key;
        has_prev = true;
    }

    close(map_fd);
    return 0;
}

int main(int argc, char *argv[])
{
    if (argc == 1)
    {
        // Invalid action print usage
        printf("Usage: \n");
        return 0;
    }

    // if (strncmp(argv[1], "disable", strnlen(argv[1], MAX_ARG_LEN)) == 0)
    if (has_prefix("disable", argv[1]))
    {
        return disable_program();
    }
    else if (has_prefix("enable", argv[1]))
    {
        return enable_program();
    }
    else if (has_prefix("show", argv[1]))
    {
        return show_stats();
    }

    // Invalid action print usage
    printf("Usage: \n");

    return 0;
}
