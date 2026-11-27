#define _GNU_SOURCE
#include "wg_netlink.h"

#include <arpa/inet.h>
#include <errno.h>
#include <linux/genetlink.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <linux/time_types.h>
#include <linux/wireguard.h>
#include <net/if.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

/* ---------------- Low-level Netlink buffer builder ---------------- */

typedef struct {
    uint8_t buf[8192];
    size_t  len;
} nl_buf_t;

static struct nlmsghdr *nl_init_msg(nl_buf_t *b, uint16_t type, uint16_t flags, uint32_t seq) {
    memset(b, 0, sizeof(*b));
    struct nlmsghdr *nlh = (struct nlmsghdr *)b->buf;
    nlh->nlmsg_len = NLMSG_LENGTH(0);
    nlh->nlmsg_type = type;
    nlh->nlmsg_flags = flags;
    nlh->nlmsg_seq = seq;
    b->len = nlh->nlmsg_len;
    return nlh;
}

static void *nl_put_extra(nl_buf_t *b, size_t sz) {
    size_t aligned = NLMSG_ALIGN(sz);
    if (b->len + aligned > sizeof(b->buf)) return NULL;
    void *ptr = b->buf + b->len;
    memset(ptr, 0, aligned);
    b->len += aligned;
    ((struct nlmsghdr *)b->buf)->nlmsg_len = (uint32_t)b->len;
    return ptr;
}

static int nl_put_attr(nl_buf_t *b, uint16_t type, const void *data, size_t data_len) {
    size_t total = NLA_ALIGN(NLA_HDRLEN + data_len);
    if (b->len + total > sizeof(b->buf)) return -1;
    struct nlattr *nla = (struct nlattr *)(b->buf + b->len);
    nla->nla_len = (uint16_t)(NLA_HDRLEN + data_len);
    nla->nla_type = type;
    if (data_len > 0 && data != NULL) {
        memcpy((uint8_t *)nla + NLA_HDRLEN, data, data_len);
    }
    b->len += total;
    ((struct nlmsghdr *)b->buf)->nlmsg_len = (uint32_t)b->len;
    return 0;
}

static int nl_put_str(nl_buf_t *b, uint16_t type, const char *s) {
    return nl_put_attr(b, type, s, strlen(s) + 1);
}

static int nl_put_u32(nl_buf_t *b, uint16_t type, uint32_t v) {
    return nl_put_attr(b, type, &v, sizeof(v));
}

static int nl_put_u16(nl_buf_t *b, uint16_t type, uint16_t v) {
    return nl_put_attr(b, type, &v, sizeof(v));
}

static int nl_put_u8(nl_buf_t *b, uint16_t type, uint8_t v) {
    return nl_put_attr(b, type, &v, sizeof(v));
}

static size_t nl_nest_start(nl_buf_t *b, uint16_t type) {
    size_t off = b->len;
    if (b->len + NLA_HDRLEN > sizeof(b->buf)) return (size_t)-1;
    struct nlattr *nla = (struct nlattr *)(b->buf + off);
    nla->nla_type = (uint16_t)(type | NLA_F_NESTED);
    nla->nla_len = NLA_HDRLEN;
    b->len += NLA_HDRLEN;
    ((struct nlmsghdr *)b->buf)->nlmsg_len = (uint32_t)b->len;
    return off;
}

static void nl_nest_end(nl_buf_t *b, size_t off) {
    if (off == (size_t)-1) return;
    struct nlattr *nla = (struct nlattr *)(b->buf + off);
    nla->nla_len = (uint16_t)(b->len - off);
}

static int nl_open_socket(int protocol) {
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, protocol);
    if (fd < 0) return -1;

    struct timeval tv = { .tv_sec = 3, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    struct sockaddr_nl sa;
    memset(&sa, 0, sizeof(sa));
    sa.nl_family = AF_NETLINK;
    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int nl_send_and_ack(int fd, const nl_buf_t *b, int *out_errno) {
    struct sockaddr_nl dst;
    memset(&dst, 0, sizeof(dst));
    dst.nl_family = AF_NETLINK;

    if (sendto(fd, b->buf, b->len, 0, (struct sockaddr *)&dst, sizeof(dst)) < 0) {
        if (out_errno) *out_errno = errno;
        return -1;
    }

    uint8_t rx[8192];
    ssize_t rlen = recv(fd, rx, sizeof(rx), 0);
    if (rlen < 0) {
        if (out_errno) *out_errno = errno;
        return -1;
    }

    for (struct nlmsghdr *nlh = (struct nlmsghdr *)rx;
         NLMSG_OK(nlh, (unsigned int)rlen);
         nlh = NLMSG_NEXT(nlh, rlen)) {
        if (nlh->nlmsg_type == NLMSG_ERROR) {
            struct nlmsgerr *err = (struct nlmsgerr *)NLMSG_DATA(nlh);
            if (err->error == 0) return 0;
            if (out_errno) *out_errno = -err->error;
            return -1;
        }
    }
    return 0;
}

/* ---------------- Generic Netlink: resolve "wireguard" family ID ---------------- */

static int wg_resolve_genl_family(int fd, uint16_t *family_id) {
    nl_buf_t b;
    nl_init_msg(&b, GENL_ID_CTRL, NLM_F_REQUEST, 1);
    struct genlmsghdr *gh = nl_put_extra(&b, sizeof(*gh));
    if (!gh) return -1;
    gh->cmd = CTRL_CMD_GETFAMILY;
    gh->version = 1;
    nl_put_str(&b, CTRL_ATTR_FAMILY_NAME, WG_GENL_NAME);

    struct sockaddr_nl dst;
    memset(&dst, 0, sizeof(dst));
    dst.nl_family = AF_NETLINK;
    if (sendto(fd, b.buf, b.len, 0, (struct sockaddr *)&dst, sizeof(dst)) < 0) return -1;

    uint8_t rx[8192];
    ssize_t rlen = recv(fd, rx, sizeof(rx), 0);
    if (rlen < 0) return -1;

    for (struct nlmsghdr *nlh = (struct nlmsghdr *)rx;
         NLMSG_OK(nlh, (unsigned int)rlen);
         nlh = NLMSG_NEXT(nlh, rlen)) {
        if (nlh->nlmsg_type == NLMSG_ERROR) return -1;
        if (nlh->nlmsg_len < NLMSG_LENGTH(GENL_HDRLEN)) continue;

        uint8_t *attr_start = (uint8_t *)NLMSG_DATA(nlh) + GENL_HDRLEN;
        int rem = (int)nlh->nlmsg_len - (int)NLMSG_LENGTH(GENL_HDRLEN);
        for (struct nlattr *nla = (struct nlattr *)attr_start;
             rem >= (int)sizeof(struct nlattr) && nla->nla_len >= sizeof(struct nlattr) && (int)nla->nla_len <= rem;
             rem -= (int)NLA_ALIGN(nla->nla_len), nla = (struct nlattr *)((uint8_t *)nla + NLA_ALIGN(nla->nla_len))) {
            if ((nla->nla_type & NLA_TYPE_MASK) == CTRL_ATTR_FAMILY_ID &&
                nla->nla_len >= NLA_HDRLEN + sizeof(uint16_t)) {
                *family_id = *(uint16_t *)((uint8_t *)nla + NLA_HDRLEN);
                return 0;
            }
        }
    }
    return -1;
}

/* ---------------- NETLINK_ROUTE: create / bring up / delete wgwarp0 ---------------- */

static int rtnl_create_wg_iface(const char *ifname, uint32_t mtu, char *errbuf, size_t errlen) {
    int fd = nl_open_socket(NETLINK_ROUTE);
    if (fd < 0) {
        snprintf(errbuf, errlen, "Error NETLINK_ROUTE: %s", strerror(errno));
        return -1;
    }

    nl_buf_t b;
    nl_init_msg(&b, RTM_NEWLINK, NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL, 10);
    struct ifinfomsg *ifi = nl_put_extra(&b, sizeof(*ifi));
    if (!ifi) { close(fd); return -1; }
    ifi->ifi_family = AF_UNSPEC;

    nl_put_str(&b, IFLA_IFNAME, ifname);
    nl_put_u32(&b, IFLA_MTU, mtu);

    size_t linkinfo = nl_nest_start(&b, IFLA_LINKINFO);
    nl_put_str(&b, IFLA_INFO_KIND, "wireguard");
    nl_nest_end(&b, linkinfo);

    int nl_err = 0;
    int rc = nl_send_and_ack(fd, &b, &nl_err);
    close(fd);
    if (rc < 0 && nl_err != EEXIST) {
        snprintf(errbuf, errlen, "RTM_NEWLINK(%s) falló: %s", ifname, strerror(nl_err));
        return -1;
    }
    return 0;
}

static int rtnl_set_link_up(const char *ifname, uint32_t mtu, char *errbuf, size_t errlen) {
    int fd = nl_open_socket(NETLINK_ROUTE);
    if (fd < 0) {
        snprintf(errbuf, errlen, "Error NETLINK_ROUTE: %s", strerror(errno));
        return -1;
    }

    nl_buf_t b;
    nl_init_msg(&b, RTM_NEWLINK, NLM_F_REQUEST | NLM_F_ACK, 11);
    struct ifinfomsg *ifi = nl_put_extra(&b, sizeof(*ifi));
    if (!ifi) { close(fd); return -1; }
    ifi->ifi_family = AF_UNSPEC;
    ifi->ifi_flags = IFF_UP;
    ifi->ifi_change = IFF_UP;

    nl_put_str(&b, IFLA_IFNAME, ifname);
    nl_put_u32(&b, IFLA_MTU, mtu);

    int nl_err = 0;
    int rc = nl_send_and_ack(fd, &b, &nl_err);
    close(fd);
    if (rc < 0) {
        snprintf(errbuf, errlen, "No se pudo levantar %s: %s", ifname, strerror(nl_err));
        return -1;
    }
    return 0;
}

static int rtnl_delete_link(const char *ifname) {
    int fd = nl_open_socket(NETLINK_ROUTE);
    if (fd < 0) return -1;

    nl_buf_t b;
    nl_init_msg(&b, RTM_DELLINK, NLM_F_REQUEST | NLM_F_ACK, 12);
    struct ifinfomsg *ifi = nl_put_extra(&b, sizeof(*ifi));
    if (!ifi) { close(fd); return -1; }
    ifi->ifi_family = AF_UNSPEC;
    nl_put_str(&b, IFLA_IFNAME, ifname);

    int nl_err = 0;
    int rc = nl_send_and_ack(fd, &b, &nl_err);
    close(fd);
    return (rc == 0 || nl_err == ENODEV) ? 0 : -1;
}

/* ---------------- Generic Netlink: WG_CMD_SET_DEVICE ---------------- */

static int wg_set_device_netlink(const wg_tunnel_spec_t *spec, char *errbuf, size_t errlen) {
    int fd = nl_open_socket(NETLINK_GENERIC);
    if (fd < 0) {
        snprintf(errbuf, errlen, "Error NETLINK_GENERIC: %s", strerror(errno));
        return -1;
    }

    uint16_t wg_family = 0;
    if (wg_resolve_genl_family(fd, &wg_family) < 0) {
        close(fd);
        snprintf(errbuf, errlen, "Módulo kernel 'wireguard' no disponible");
        return -1;
    }

    struct sockaddr_in ep;
    memset(&ep, 0, sizeof(ep));
    ep.sin_family = AF_INET;
    ep.sin_port = htons(spec->endpoint_port);
    if (inet_pton(AF_INET, spec->endpoint_ip, &ep.sin_addr) != 1) {
        close(fd);
        snprintf(errbuf, errlen, "Endpoint IPv4 inválido: %s", spec->endpoint_ip);
        return -1;
    }

    nl_buf_t b;
    nl_init_msg(&b, wg_family, NLM_F_REQUEST | NLM_F_ACK, 20);
    struct genlmsghdr *gh = nl_put_extra(&b, sizeof(*gh));
    if (!gh) { close(fd); return -1; }
    gh->cmd = WG_CMD_SET_DEVICE;
    gh->version = WG_GENL_VERSION;

    nl_put_str(&b, WGDEVICE_A_IFNAME, FASTWARP_IFNAME);
    nl_put_attr(&b, WGDEVICE_A_PRIVATE_KEY, spec->privkey, 32);
    nl_put_u32(&b, WGDEVICE_A_FWMARK, FASTWARP_FWMARK);
    nl_put_u32(&b, WGDEVICE_A_FLAGS, WGDEVICE_F_REPLACE_PEERS);

    size_t peers_nest = nl_nest_start(&b, WGDEVICE_A_PEERS);
    size_t peer0_nest = nl_nest_start(&b, 0);

    nl_put_attr(&b, WGPEER_A_PUBLIC_KEY, spec->peer_pubkey, 32);
    if (spec->has_psk) {
        nl_put_attr(&b, WGPEER_A_PRESHARED_KEY, spec->preshared_key, 32);
    }
    nl_put_u32(&b, WGPEER_A_FLAGS, WGPEER_F_REPLACE_ALLOWEDIPS);
    nl_put_attr(&b, WGPEER_A_ENDPOINT, &ep, sizeof(ep));
    nl_put_u16(&b, WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL, spec->keepalive > 0 ? spec->keepalive : 25);

    size_t aips_nest = nl_nest_start(&b, WGPEER_A_ALLOWEDIPS);
    size_t aip0_nest = nl_nest_start(&b, 0);
    struct in_addr zero_ip = { .s_addr = 0 };
    nl_put_u16(&b, WGALLOWEDIP_A_FAMILY, AF_INET);
    nl_put_attr(&b, WGALLOWEDIP_A_IPADDR, &zero_ip, sizeof(zero_ip));
    nl_put_u8(&b, WGALLOWEDIP_A_CIDR_MASK, 0);
    nl_nest_end(&b, aip0_nest);
    nl_nest_end(&b, aips_nest);

    nl_nest_end(&b, peer0_nest);
    nl_nest_end(&b, peers_nest);

    int nl_err = 0;
    int rc = nl_send_and_ack(fd, &b, &nl_err);
    close(fd);
    if (rc < 0) {
        snprintf(errbuf, errlen, "WG_CMD_SET_DEVICE falló: %s", strerror(nl_err));
        return -1;
    }
    return 0;
}

/* ---------------- Safe exec helpers (zero /bin/sh) ---------------- */

static int run_exec(char *const argv[]) {
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        FILE *null_f = fopen("/dev/null", "w");
        if (null_f) {
            dup2(fileno(null_f), STDOUT_FILENO);
            dup2(fileno(null_f), STDERR_FILENO);
            fclose(null_f);
        }
        execv(argv[0], argv);
        _exit(127);
    }
    int status = 0;
    if (waitpid(pid, &status, 0) < 0) return -1;
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

static int run_exec_stdin(char *const argv[], const char *stdin_data) {
    int pfd[2];
    if (pipe(pfd) < 0) return -1;

    pid_t pid = fork();
    if (pid < 0) {
        close(pfd[0]); close(pfd[1]);
        return -1;
    }
    if (pid == 0) {
        dup2(pfd[0], STDIN_FILENO);
        close(pfd[0]); close(pfd[1]);
        FILE *null_f = fopen("/dev/null", "w");
        if (null_f) {
            dup2(fileno(null_f), STDOUT_FILENO);
            dup2(fileno(null_f), STDERR_FILENO);
            fclose(null_f);
        }
        execv(argv[0], argv);
        _exit(127);
    }

    close(pfd[0]);
    size_t len = strlen(stdin_data);
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(pfd[1], stdin_data + off, len - off);
        if (w <= 0) break;
        off += (size_t)w;
    }
    close(pfd[1]);

    int status = 0;
    if (waitpid(pid, &status, 0) < 0) return -1;
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

/* ---------------- Strict nftables Kill-Switch (inet wirepulse_killswitch) ---------------- */

static const char *KILLSWITCH_NFT_RULESET =
    "table inet wirepulse_killswitch\n"
    "flush table inet wirepulse_killswitch\n"
    "table inet wirepulse_killswitch {\n"
    "    chain output {\n"
    "        type filter hook output priority 0; policy drop;\n"
    "        oifname \"lo\" accept\n"
    "        oifname \"" FASTWARP_IFNAME "\" accept\n"
    "        meta mark 0x0000ca6c accept\n"
    "        ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16 } accept\n"
    "        ip6 daddr { fe80::/10, fc00::/7 } accept\n"
    "        udp sport 68 udp dport 67 accept\n"
    "    }\n"
    "}\n";

static int killswitch_is_loaded(void) {
    char *argv[] = { "/usr/sbin/nft", "list", "table", "inet", "wirepulse_killswitch", NULL };
    return (run_exec(argv) == 0) ? 1 : 0;
}

int wg_vpn_set_killswitch(int enable, char *errbuf, size_t errlen) {
    if (enable) {
        char *argv[] = { "/usr/sbin/nft", "-f", "-", NULL };
        if (run_exec_stdin(argv, KILLSWITCH_NFT_RULESET) != 0) {
            if (errbuf) snprintf(errbuf, errlen, "Error activando kill-switch nftables");
            return -1;
        }
        return 0;
    }
    char *del_argv[] = { "/usr/sbin/nft", "delete", "table", "inet", "wirepulse_killswitch", NULL };
    run_exec(del_argv); /* ignore ENOENT if already removed */
    return 0;
}

/* ---------------- Routing & DNS setup/teardown ---------------- */

static void apply_dns(const char *dns1, const char *dns2) {
    const char *d1 = (dns1 && dns1[0]) ? dns1 : "1.1.1.1";
    if (dns2 && dns2[0]) {
        char *cmd[] = { "/usr/bin/resolvectl", "dns", FASTWARP_IFNAME, (char *)d1, (char *)dns2, NULL };
        run_exec(cmd);
    } else {
        char *cmd[] = { "/usr/bin/resolvectl", "dns", FASTWARP_IFNAME, (char *)d1, NULL };
        run_exec(cmd);
    }
    char *dom[] = { "/usr/bin/resolvectl", "domain", FASTWARP_IFNAME, "~.", NULL };
    char *def[] = { "/usr/bin/resolvectl", "default-route", FASTWARP_IFNAME, "true", NULL };
    run_exec(dom);
    run_exec(def);
}

static void setup_routing_and_dns(const wg_tunnel_spec_t *spec) {
    char cidr[64];
    snprintf(cidr, sizeof(cidr), "%s/32", spec->local_ipv4);

    char *ip_addr_flush[] = { "/usr/sbin/ip", "-4", "addr", "flush", "dev", FASTWARP_IFNAME, NULL };
    char *ip_addr_add[]   = { "/usr/sbin/ip", "-4", "addr", "replace", cidr, "dev", FASTWARP_IFNAME, NULL };
    char *ip_r4[]         = { "/usr/sbin/ip", "-4", "route", "replace", "0.0.0.0/0", "dev", FASTWARP_IFNAME, "table", FASTWARP_RT_TABLE, NULL };
    char *ip_r6[]         = { "/usr/sbin/ip", "-6", "route", "replace", "blackhole", "default", "table", FASTWARP_RT_TABLE, NULL };

    char *del_r4a[] = { "/usr/sbin/ip", "-4", "rule", "del", "pref", "51820", NULL };
    char *del_r4b[] = { "/usr/sbin/ip", "-4", "rule", "del", "pref", "51819", NULL };
    char *del_r6a[] = { "/usr/sbin/ip", "-6", "rule", "del", "pref", "51820", NULL };
    char *del_r6b[] = { "/usr/sbin/ip", "-6", "rule", "del", "pref", "51819", NULL };

    char *add_r4a[] = { "/usr/sbin/ip", "-4", "rule", "add", "not", "fwmark", "0xca6c", "table", FASTWARP_RT_TABLE, "pref", "51820", NULL };
    char *add_r4b[] = { "/usr/sbin/ip", "-4", "rule", "add", "table", "main", "suppress_prefixlength", "0", "pref", "51819", NULL };
    char *add_r6a[] = { "/usr/sbin/ip", "-6", "rule", "add", "not", "fwmark", "0xca6c", "table", FASTWARP_RT_TABLE, "pref", "51820", NULL };
    char *add_r6b[] = { "/usr/sbin/ip", "-6", "rule", "add", "table", "main", "suppress_prefixlength", "0", "pref", "51819", NULL };

    run_exec(ip_addr_flush);
    run_exec(ip_addr_add);
    run_exec(ip_r4);
    run_exec(ip_r6);

    run_exec(del_r4a); run_exec(del_r4b);
    run_exec(del_r6a); run_exec(del_r6b);

    run_exec(add_r4a); run_exec(add_r4b);
    run_exec(add_r6a); run_exec(add_r6b);

    apply_dns(spec->dns1, spec->dns2);
}

static void teardown_routing_and_dns(void) {
    char *dns_rev[] = { "/usr/bin/resolvectl", "revert", FASTWARP_IFNAME, NULL };
    char *del_r4a[] = { "/usr/sbin/ip", "-4", "rule", "del", "pref", "51820", NULL };
    char *del_r4b[] = { "/usr/sbin/ip", "-4", "rule", "del", "pref", "51819", NULL };
    char *del_r6a[] = { "/usr/sbin/ip", "-6", "rule", "del", "pref", "51820", NULL };
    char *del_r6b[] = { "/usr/sbin/ip", "-6", "rule", "del", "pref", "51819", NULL };
    char *fl_r4[]   = { "/usr/sbin/ip", "-4", "route", "flush", "table", FASTWARP_RT_TABLE, NULL };
    char *fl_r6[]   = { "/usr/sbin/ip", "-6", "route", "flush", "table", FASTWARP_RT_TABLE, NULL };

    run_exec(dns_rev);
    run_exec(del_r4a); run_exec(del_r4b);
    run_exec(del_r6a); run_exec(del_r6b);
    run_exec(fl_r4);   run_exec(fl_r6);
}

/* ---------------- Public Kernel VPN Operations ---------------- */

int wg_vpn_connect(const wg_tunnel_spec_t *spec, char *errbuf, size_t errlen) {
    uint32_t mtu = (spec->mtu >= FASTWARP_MIN_MTU && spec->mtu <= FASTWARP_MAX_MTU)
                   ? spec->mtu : FASTWARP_DEFAULT_MTU;

    /* Remove any stale state cleanly */
    wg_vpn_set_killswitch(0, NULL, 0);
    teardown_routing_and_dns();
    rtnl_delete_link(FASTWARP_IFNAME);

    if (rtnl_create_wg_iface(FASTWARP_IFNAME, mtu, errbuf, errlen) < 0) {
        return -1;
    }
    if (wg_set_device_netlink(spec, errbuf, errlen) < 0) {
        rtnl_delete_link(FASTWARP_IFNAME);
        return -1;
    }
    if (rtnl_set_link_up(FASTWARP_IFNAME, mtu, errbuf, errlen) < 0) {
        rtnl_delete_link(FASTWARP_IFNAME);
        return -1;
    }

    setup_routing_and_dns(spec);

    if (spec->killswitch) {
        if (wg_vpn_set_killswitch(1, errbuf, errlen) < 0) {
            teardown_routing_and_dns();
            rtnl_delete_link(FASTWARP_IFNAME);
            return -1;
        }
    }
    return 0;
}

int wg_vpn_rotate(const wg_tunnel_spec_t *spec, char *errbuf, size_t errlen) {
    if (if_nametoindex(FASTWARP_IFNAME) == 0) {
        return wg_vpn_connect(spec, errbuf, errlen);
    }

    if (wg_set_device_netlink(spec, errbuf, errlen) < 0) {
        return -1;
    }

    char cidr[64];
    snprintf(cidr, sizeof(cidr), "%s/32", spec->local_ipv4);
    char *ip_addr_flush[] = { "/usr/sbin/ip", "-4", "addr", "flush", "dev", FASTWARP_IFNAME, NULL };
    char *ip_addr_add[]   = { "/usr/sbin/ip", "-4", "addr", "replace", cidr, "dev", FASTWARP_IFNAME, NULL };
    run_exec(ip_addr_flush);
    run_exec(ip_addr_add);
    apply_dns(spec->dns1, spec->dns2);

    return wg_vpn_set_killswitch(spec->killswitch, errbuf, errlen);
}

int wg_vpn_disconnect(char *errbuf, size_t errlen) {
    wg_vpn_set_killswitch(0, NULL, 0);
    teardown_routing_and_dns();
    if (rtnl_delete_link(FASTWARP_IFNAME) < 0) {
        if (errbuf) snprintf(errbuf, errlen, "Error eliminando interfaz %s", FASTWARP_IFNAME);
        return -1;
    }
    return 0;
}

/* ---------------- Generic Netlink: WG_CMD_GET_DEVICE ---------------- */

static void parse_peer_attrs(const uint8_t *buf, int len, wg_stats_t *st) {
    int rem = len;
    for (const struct nlattr *nla = (const struct nlattr *)buf;
         rem >= (int)sizeof(struct nlattr) && nla->nla_len >= sizeof(struct nlattr) && (int)nla->nla_len <= rem;
         rem -= (int)NLA_ALIGN(nla->nla_len), nla = (const struct nlattr *)((const uint8_t *)nla + NLA_ALIGN(nla->nla_len))) {
        uint16_t t = nla->nla_type & NLA_TYPE_MASK;
        const uint8_t *payload = (const uint8_t *)nla + NLA_HDRLEN;
        size_t plen = nla->nla_len - NLA_HDRLEN;

        if (t == WGPEER_A_RX_BYTES && plen >= sizeof(uint64_t)) {
            memcpy(&st->rx_bytes, payload, sizeof(uint64_t));
        } else if (t == WGPEER_A_TX_BYTES && plen >= sizeof(uint64_t)) {
            memcpy(&st->tx_bytes, payload, sizeof(uint64_t));
        } else if (t == WGPEER_A_LAST_HANDSHAKE_TIME && plen >= sizeof(struct __kernel_timespec)) {
            struct __kernel_timespec ts;
            memcpy(&ts, payload, sizeof(ts));
            st->last_handshake_sec = ts.tv_sec;
        } else if (t == WGPEER_A_ENDPOINT && plen >= sizeof(struct sockaddr_in)) {
            const struct sockaddr_in *sin = (const struct sockaddr_in *)payload;
            if (sin->sin_family == AF_INET) {
                inet_ntop(AF_INET, &sin->sin_addr, st->endpoint_ip, sizeof(st->endpoint_ip));
                st->endpoint_port = ntohs(sin->sin_port);
            }
        }
    }
}

int wg_vpn_get_stats(wg_stats_t *stats) {
    memset(stats, 0, sizeof(*stats));
    stats->killswitch_active = killswitch_is_loaded();
    if (if_nametoindex(FASTWARP_IFNAME) == 0) {
        stats->up = 0;
        return 0;
    }
    stats->up = 1;

    int fd = nl_open_socket(NETLINK_GENERIC);
    if (fd < 0) return -1;

    uint16_t wg_family = 0;
    if (wg_resolve_genl_family(fd, &wg_family) < 0) {
        close(fd);
        return -1;
    }

    nl_buf_t b;
    nl_init_msg(&b, wg_family, NLM_F_REQUEST | NLM_F_DUMP, 30);
    struct genlmsghdr *gh = nl_put_extra(&b, sizeof(*gh));
    if (!gh) { close(fd); return -1; }
    gh->cmd = WG_CMD_GET_DEVICE;
    gh->version = WG_GENL_VERSION;
    nl_put_str(&b, WGDEVICE_A_IFNAME, FASTWARP_IFNAME);

    struct sockaddr_nl dst;
    memset(&dst, 0, sizeof(dst));
    dst.nl_family = AF_NETLINK;
    if (sendto(fd, b.buf, b.len, 0, (struct sockaddr *)&dst, sizeof(dst)) < 0) {
        close(fd);
        return -1;
    }

    uint8_t rx[16384];
    int done = 0;
    while (!done) {
        ssize_t rlen = recv(fd, rx, sizeof(rx), 0);
        if (rlen <= 0) break;

        for (struct nlmsghdr *nlh = (struct nlmsghdr *)rx;
             NLMSG_OK(nlh, (unsigned int)rlen);
             nlh = NLMSG_NEXT(nlh, rlen)) {
            if (nlh->nlmsg_type == NLMSG_DONE || nlh->nlmsg_type == NLMSG_ERROR) {
                done = 1;
                break;
            }
            if (nlh->nlmsg_len < NLMSG_LENGTH(GENL_HDRLEN)) continue;

            const uint8_t *attr_start = (const uint8_t *)NLMSG_DATA(nlh) + GENL_HDRLEN;
            int rem = (int)nlh->nlmsg_len - (int)NLMSG_LENGTH(GENL_HDRLEN);
            for (const struct nlattr *nla = (const struct nlattr *)attr_start;
                 rem >= (int)sizeof(struct nlattr) && nla->nla_len >= sizeof(struct nlattr) && (int)nla->nla_len <= rem;
                 rem -= (int)NLA_ALIGN(nla->nla_len), nla = (const struct nlattr *)((const uint8_t *)nla + NLA_ALIGN(nla->nla_len))) {
                if ((nla->nla_type & NLA_TYPE_MASK) == WGDEVICE_A_PEERS) {
                    const uint8_t *pbuf = (const uint8_t *)nla + NLA_HDRLEN;
                    int prem = (int)nla->nla_len - NLA_HDRLEN;
                    for (const struct nlattr *p = (const struct nlattr *)pbuf;
                         prem >= (int)sizeof(struct nlattr) && p->nla_len >= sizeof(struct nlattr) && (int)p->nla_len <= prem;
                         prem -= (int)NLA_ALIGN(p->nla_len), p = (const struct nlattr *)((const uint8_t *)p + NLA_ALIGN(p->nla_len))) {
                        parse_peer_attrs((const uint8_t *)p + NLA_HDRLEN, (int)p->nla_len - NLA_HDRLEN, stats);
                    }
                }
            }
        }
    }

    close(fd);
    return 0;
}

