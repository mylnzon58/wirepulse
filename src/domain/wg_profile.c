#ifndef _WIN32
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <strings.h>
#else
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#define strcasecmp _stricmp
#define strtok_r   strtok_s
#endif
#include "wg_profile.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ---------------- Pure Base64 (RFC 4648) for 32-byte WireGuard keys ---------------- */

static int b64_val(unsigned char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

int wg_b64_decode_key32(const char *b64, uint8_t out[32]) {
    if (!b64 || strlen(b64) != 44 || b64[43] != '=') return -1;

    uint8_t tmp[33];
    size_t o = 0;
    for (size_t i = 0; i < 44; i += 4) {
        int a = b64_val((unsigned char)b64[i]);
        int b = b64_val((unsigned char)b64[i + 1]);
        int c = b64_val((unsigned char)b64[i + 2]);
        int d = (i == 40) ? 0 : b64_val((unsigned char)b64[i + 3]);
        if (a < 0 || b < 0 || c < 0 || d < 0) return -1;
        /* Last sextet before '=' must have zero trailing padding bits */
        if (i == 40 && (c & 0x03) != 0) return -1;

        uint32_t triple = ((uint32_t)a << 18) | ((uint32_t)b << 12) | ((uint32_t)c << 6) | (uint32_t)d;
        tmp[o++] = (uint8_t)((triple >> 16) & 0xFF);
        tmp[o++] = (uint8_t)((triple >> 8) & 0xFF);
        if (i < 40) tmp[o++] = (uint8_t)(triple & 0xFF);
    }
    if (o != 32) return -1;
    memcpy(out, tmp, 32);
    return 0;
}

int wg_b64_encode_key32(const uint8_t in[32], char out[64]) {
    static const char tbl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t o = 0;
    for (size_t i = 0; i < 32; i += 3) {
        uint32_t a = in[i];
        uint32_t b = (i + 1 < 32) ? in[i + 1] : 0;
        uint32_t c = (i + 2 < 32) ? in[i + 2] : 0;
        uint32_t t = (a << 16) | (b << 8) | c;
        out[o++] = tbl[(t >> 18) & 0x3F];
        out[o++] = tbl[(t >> 12) & 0x3F];
        out[o++] = (i + 1 < 32) ? tbl[(t >> 6) & 0x3F] : '=';
        out[o++] = (i + 2 < 32) ? tbl[t & 0x3F] : '=';
    }
    out[o] = '\0';
    return (o == 44) ? 0 : -1;
}

/* ---------------- Strict Input Validators ---------------- */

int wg_valid_ipv4(const char *s) {
    if (!s || !*s || strlen(s) > 15) return 0;
    struct in_addr a;
    return inet_pton(AF_INET, s, &a) == 1;
}

int wg_valid_hostname(const char *s) {
    if (!s || !*s) return 0;
    size_t len = strlen(s);
    if (len > 120) return 0;
    if (s[0] == '.' || s[0] == '-' || s[len - 1] == '.' || s[len - 1] == '-') return 0;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (!(isalnum(c) || c == '.' || c == '-')) return 0;
        if (c == '.' && i > 0 && s[i - 1] == '.') return 0;
    }
    return 1;
}

int wg_valid_profile_name(const char *s) {
    if (!s || !*s) return 0;
    size_t len = strlen(s);
    if (len > 48) return 0;
    if (s[0] == '.' || strstr(s, "..") != NULL) return 0;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (!(isalnum(c) || c == '-' || c == '_' || c == '.')) return 0;
    }
    return 1;
}

int wg_valid_mtu(uint32_t mtu) {
    return (mtu >= FASTWARP_MIN_MTU && mtu <= FASTWARP_MAX_MTU) ? 1 : 0;
}

int wg_sanitize_profile_name(const char *raw_name, char out[64]) {
    if (!raw_name || !*raw_name) return -1;
    const char *base = strrchr(raw_name, '/');
    base = base ? base + 1 : raw_name;

    size_t len = strlen(base);
    if (len > 5 && strcmp(base + len - 5, ".conf") == 0) {
        len -= 5;
    }
    size_t j = 0;
    for (size_t i = 0; i < len && j < 44; i++) {
        unsigned char c = (unsigned char)base[i];
        if (isalnum(c) || c == '-' || c == '_') {
            out[j++] = (char)c;
        } else if (c == ' ' || c == '.') {
            if (j > 0 && out[j - 1] != '-') out[j++] = '-';
        }
    }
    while (j > 0 && (out[j - 1] == '-' || out[j - 1] == '.')) j--;
    out[j] = '\0';
    return wg_valid_profile_name(out) ? 0 : -1;
}

/* ---------------- WireGuard INI (.conf) Parser ---------------- */

static char *trim_inplace(char *s) {
    while (*s && isspace((unsigned char)*s)) s++;
    size_t len = strlen(s);
    while (len > 0 && isspace((unsigned char)s[len - 1])) {
        s[--len] = '\0';
    }
    return s;
}

static void parse_csv_ipv4_list(const char *val, char out1[32], char out2[32]) {
    char copy[256];
    snprintf(copy, sizeof(copy), "%s", val);
    char *save = NULL;
    for (char *tok = strtok_r(copy, ",", &save); tok != NULL; tok = strtok_r(NULL, ",", &save)) {
        char *t = trim_inplace(tok);
        char *slash = strchr(t, '/');
        if (slash) *slash = '\0';
        t = trim_inplace(t);
        if (!wg_valid_ipv4(t)) continue;
        if (out1 && !out1[0]) {
            snprintf(out1, 32, "%s", t);
        } else if (out2 && !out2[0] && (!out1 || strcmp(out1, t) != 0)) {
            snprintf(out2, 32, "%s", t);
        }
    }
}

static int parse_endpoint(const char *val, char host_out[128], uint16_t *port_out) {
    /* Reject IPv6 bracket endpoints cleanly for IPv4 tunnel spec */
    if (!val || val[0] == '[') return -1;
    const char *colon = strrchr(val, ':');
    if (!colon || colon == val) return -1;

    size_t hlen = (size_t)(colon - val);
    if (hlen == 0 || hlen >= 120) return -1;

    char host[128];
    memcpy(host, val, hlen);
    host[hlen] = '\0';
    char *htrim = trim_inplace(host);
    if (!wg_valid_ipv4(htrim) && !wg_valid_hostname(htrim)) return -1;

    char *endp = NULL;
    long port = strtol(colon + 1, &endp, 10);
    if (!endp || *endp != '\0' || port < 1 || port > 65535) return -1;

    snprintf(host_out, 128, "%s", htrim);
    *port_out = (uint16_t)port;
    return 0;
}

int wg_parse_conf_text(const char *text,
                       const char *profile_name,
                       wg_profile_t *out,
                       char *errbuf,
                       size_t errlen) {
    if (!text || !out) {
        if (errbuf) snprintf(errbuf, errlen, "Entrada vacía");
        return -1;
    }

    memset(out, 0, sizeof(*out));
    out->mtu = FASTWARP_DEFAULT_MTU;
    out->keepalive = 25;

    if (!wg_valid_profile_name(profile_name)) {
        if (errbuf) snprintf(errbuf, errlen, "Nombre de perfil inválido");
        return -1;
    }
    snprintf(out->name, sizeof(out->name), "%s", profile_name);

    int section = 0; /* 1 = Interface, 2 = Peer */
    int peer_count = 0;

    const char *p = text;
    while (*p) {
        const char *nl = strchr(p, '\n');
        size_t llen = nl ? (size_t)(nl - p) : strlen(p);
        char line[512];
        if (llen >= sizeof(line)) llen = sizeof(line) - 1;
        memcpy(line, p, llen);
        line[llen] = '\0';
        p = nl ? nl + 1 : p + llen;

        /* Strip comments */
        char *hash = strchr(line, '#');
        if (hash) *hash = '\0';
        char *s = trim_inplace(line);
        if (!*s) continue;

        if (s[0] == '[') {
            if (strcasecmp(s, "[Interface]") == 0) {
                section = 1;
            } else if (strcasecmp(s, "[Peer]") == 0) {
                peer_count++;
                section = (peer_count == 1) ? 2 : 3;
            } else {
                section = 0;
            }
            continue;
        }

        char *eq = strchr(s, '=');
        if (!eq) continue;
        *eq = '\0';
        char *k = trim_inplace(s);
        char *v = trim_inplace(eq + 1);

        if (section == 1) {
            if (strcasecmp(k, "PrivateKey") == 0) {
                snprintf(out->privkey_b64, sizeof(out->privkey_b64), "%s", v);
            } else if (strcasecmp(k, "Address") == 0) {
                parse_csv_ipv4_list(v, out->local_ipv4, NULL);
            } else if (strcasecmp(k, "DNS") == 0) {
                parse_csv_ipv4_list(v, out->dns1, out->dns2);
            } else if (strcasecmp(k, "MTU") == 0) {
                char *endp = NULL;
                long mtu = strtol(v, &endp, 10);
                if (endp && *endp == '\0' && mtu >= (long)FASTWARP_MIN_MTU && mtu <= (long)FASTWARP_MAX_MTU) {
                    out->mtu = (uint32_t)mtu;
                }
            }
        } else if (section == 2) {
            if (strcasecmp(k, "PublicKey") == 0) {
                snprintf(out->peer_pubkey_b64, sizeof(out->peer_pubkey_b64), "%s", v);
            } else if (strcasecmp(k, "PresharedKey") == 0) {
                snprintf(out->preshared_key_b64, sizeof(out->preshared_key_b64), "%s", v);
            } else if (strcasecmp(k, "Endpoint") == 0) {
                if (parse_endpoint(v, out->endpoint_host, &out->endpoint_port) < 0) {
                    if (errbuf) snprintf(errbuf, errlen, "Endpoint inválido en [Peer]: %s", v);
                    return -1;
                }
            } else if (strcasecmp(k, "PersistentKeepalive") == 0) {
                char *endp = NULL;
                long ka = strtol(v, &endp, 10);
                if (endp && *endp == '\0' && ka >= 0 && ka <= 300) {
                    out->keepalive = (uint16_t)ka;
                }
            }
        }
    }

    uint8_t key_check[32];
    if (wg_b64_decode_key32(out->privkey_b64, key_check) < 0) {
        if (errbuf) snprintf(errbuf, errlen, "PrivateKey ausente o base64 inválida");
        return -1;
    }
    if (wg_b64_decode_key32(out->peer_pubkey_b64, key_check) < 0) {
        if (errbuf) snprintf(errbuf, errlen, "PublicKey del [Peer] ausente o base64 inválida");
        return -1;
    }
    if (out->preshared_key_b64[0] && wg_b64_decode_key32(out->preshared_key_b64, key_check) < 0) {
        if (errbuf) snprintf(errbuf, errlen, "PresharedKey inválida");
        return -1;
    }
    memset(key_check, 0, sizeof(key_check));

    if (!wg_valid_ipv4(out->local_ipv4)) {
        if (errbuf) snprintf(errbuf, errlen, "Falta Address IPv4 válida en [Interface]");
        return -1;
    }
    if (!out->endpoint_host[0] || out->endpoint_port == 0) {
        if (errbuf) snprintf(errbuf, errlen, "Falta Endpoint IPv4/host:puerto en [Peer]");
        return -1;
    }
    if (!out->dns1[0]) {
        snprintf(out->dns1, sizeof(out->dns1), "1.1.1.1");
        snprintf(out->dns2, sizeof(out->dns2), "1.0.0.1");
    }
    return 0;
}

int wg_format_conf_text(const wg_profile_t *p, char *buf, size_t cap) {
    if (!p || !buf || cap < 256) return -1;
    int n = snprintf(buf, cap,
                     "[Interface]\n"
                     "PrivateKey = %s\n"
                     "Address = %s/32\n"
                     "DNS = %s%s%s\n"
                     "MTU = %u\n\n"
                     "[Peer]\n"
                     "PublicKey = %s\n"
                     "%s%s%s"
                     "Endpoint = %s:%u\n"
                     "AllowedIPs = 0.0.0.0/0\n"
                     "PersistentKeepalive = %u\n",
                     p->privkey_b64,
                     p->local_ipv4,
                     p->dns1[0] ? p->dns1 : "1.1.1.1",
                     p->dns2[0] ? ", " : "",
                     p->dns2[0] ? p->dns2 : "",
                     (unsigned)p->mtu,
                     p->peer_pubkey_b64,
                     p->preshared_key_b64[0] ? "PresharedKey = " : "",
                     p->preshared_key_b64[0] ? p->preshared_key_b64 : "",
                     p->preshared_key_b64[0] ? "\n" : "",
                     p->endpoint_host,
                     (unsigned)p->endpoint_port,
                     (unsigned)p->keepalive);
    return (n > 0 && (size_t)n < cap) ? 0 : -1;
}

