#define _GNU_SOURCE
#include "warp_api.h"
#include "../domain/wg_profile.h"

#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

/* Cloudflare WARP universal public server key (public infrastructure constant, not a secret) */
#define WARP_PUBLIC_PEER_KEY "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="

static const char *const WARP_ENDPOINT_PREFIXES[] = {
    "162.159.192.", "162.159.193.", "162.159.195.",
    "188.114.96.",  "188.114.97.",  "188.114.98.", "188.114.99."
};

static const uint16_t WARP_PORTS[] = {
    2408, 500, 1701, 4500,
    854, 859, 864, 878, 880, 890, 891, 894,
    903, 908, 928, 934, 939, 942, 943, 945,
    946, 955, 968, 987, 988, 2371, 2506, 4198,
    7156, 8854
};

uint32_t warp_rand_u32(uint32_t bound) {
    if (bound <= 1) return 0;
    uint32_t v = 0;
    if (RAND_bytes((unsigned char *)&v, sizeof(v)) != 1) {
        v = (uint32_t)time(NULL) ^ (uint32_t)getpid();
    }
    return v % bound;
}

void warp_pick_random_endpoint(const char *prev_ip, char out_ip[64], uint16_t *out_port) {
    size_t npref = sizeof(WARP_ENDPOINT_PREFIXES) / sizeof(WARP_ENDPOINT_PREFIXES[0]);
    size_t nport = sizeof(WARP_PORTS) / sizeof(WARP_PORTS[0]);

    for (int tries = 0; tries < 8; tries++) {
        const char *prefix = WARP_ENDPOINT_PREFIXES[warp_rand_u32((uint32_t)npref)];
        uint32_t host = 1 + warp_rand_u32(10);
        snprintf(out_ip, 64, "%s%u", prefix, host);
        if (!prev_ip || strcmp(prev_ip, out_ip) != 0) break;
    }
    *out_port = WARP_PORTS[warp_rand_u32((uint32_t)nport)];
}

int warp_resolve_ipv4(const char *host_or_ip, char out_ip[64], char *errbuf, size_t errlen) {
    if (wg_valid_ipv4(host_or_ip)) {
        snprintf(out_ip, 64, "%s", host_or_ip);
        return 0;
    }
    if (!wg_valid_hostname(host_or_ip)) {
        if (errbuf) snprintf(errbuf, errlen, "Host de endpoint inválido");
        return -1;
    }
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_DGRAM;
    if (getaddrinfo(host_or_ip, NULL, &hints, &res) != 0 || !res) {
        if (errbuf) snprintf(errbuf, errlen, "No se pudo resolver DNS de %s", host_or_ip);
        return -1;
    }
    struct sockaddr_in *sin = (struct sockaddr_in *)res->ai_addr;
    const char *r = inet_ntop(AF_INET, &sin->sin_addr, out_ip, 64);
    freeaddrinfo(res);
    if (!r) {
        if (errbuf) snprintf(errbuf, errlen, "Error convirtiendo IP resuelta");
        return -1;
    }
    return 0;
}

/* ---------------- OpenSSL TLS 1.3 HTTPS client ---------------- */

static int connect_tcp_timeout(const char *host, const char *port, int timeout_sec) {
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, port, &hints, &res) != 0 || !res) return -1;

    int fd = -1;
    for (struct addrinfo *rp = res; rp != NULL; rp = rp->ai_next) {
        fd = socket(rp->ai_family, rp->ai_socktype | SOCK_CLOEXEC, rp->ai_protocol);
        if (fd < 0) continue;

        int flags = fcntl(fd, F_GETFL, 0);
        fcntl(fd, F_SETFL, flags | O_NONBLOCK);
        int rc = connect(fd, rp->ai_addr, rp->ai_addrlen);
        if (rc < 0 && errno != EINPROGRESS) {
            close(fd); fd = -1; continue;
        }
        if (rc != 0) {
            fd_set wfds;
            FD_ZERO(&wfds);
            FD_SET(fd, &wfds);
            struct timeval tv = { .tv_sec = timeout_sec, .tv_usec = 0 };
            int sel = select(fd + 1, NULL, &wfds, NULL, &tv);
            int so_err = 0;
            socklen_t slen = sizeof(so_err);
            if (sel <= 0 || getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &slen) < 0 || so_err != 0) {
                close(fd); fd = -1; continue;
            }
        }
        fcntl(fd, F_SETFL, flags);
        struct timeval tv = { .tv_sec = timeout_sec, .tv_usec = 0 };
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        break;
    }
    freeaddrinfo(res);
    return fd;
}

static int https_request(const char *host, const char *req, char *resp_buf, size_t resp_cap, int timeout_sec) {
    int fd = connect_tcp_timeout(host, "443", timeout_sec);
    if (fd < 0) return -1;

    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) { close(fd); return -1; }
    SSL_CTX_set_default_verify_paths(ctx);
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);

    SSL *ssl = SSL_new(ctx);
    if (!ssl) { SSL_CTX_free(ctx); close(fd); return -1; }
    SSL_set_tlsext_host_name(ssl, host);
    SSL_set1_host(ssl, host);
    SSL_set_fd(ssl, fd);

    if (SSL_connect(ssl) != 1) {
        SSL_free(ssl); SSL_CTX_free(ctx); close(fd); return -1;
    }

    size_t req_len = strlen(req), sent = 0;
    while (sent < req_len) {
        int w = SSL_write(ssl, req + sent, (int)(req_len - sent));
        if (w <= 0) { SSL_free(ssl); SSL_CTX_free(ctx); close(fd); return -1; }
        sent += (size_t)w;
    }

    size_t total = 0;
    while (total + 1 < resp_cap) {
        int r = SSL_read(ssl, resp_buf + total, (int)(resp_cap - 1 - total));
        if (r <= 0) break;
        total += (size_t)r;
    }
    resp_buf[total] = '\0';

    SSL_shutdown(ssl);
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    close(fd);
    return total > 0 ? 0 : -1;
}

static int json_extract_string(const char *json, const char *key, char *out, size_t out_cap) {
    char pat[128];
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *p = strstr(json, pat);
    if (!p) return -1;
    p += strlen(pat);
    while (*p == ' ' || *p == '\t' || *p == ':') p++;
    if (*p != '"') return -1;
    p++;
    size_t i = 0;
    while (*p && *p != '"' && i + 1 < out_cap) {
        if (*p == '\\' && *(p + 1)) p++;
        out[i++] = *p++;
    }
    out[i] = '\0';
    return (i > 0) ? 0 : -1;
}

int warp_register_new_identity(warp_identity_t *out, char *errbuf, size_t errlen) {
    memset(out, 0, sizeof(*out));

    EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL);
    EVP_PKEY *pkey = NULL;
    if (!pctx || EVP_PKEY_keygen_init(pctx) <= 0 || EVP_PKEY_keygen(pctx, &pkey) <= 0) {
        if (pctx) EVP_PKEY_CTX_free(pctx);
        snprintf(errbuf, errlen, "Error generando claves X25519");
        return -1;
    }
    EVP_PKEY_CTX_free(pctx);

    uint8_t priv[32], pub[32];
    size_t priv_len = sizeof(priv), pub_len = sizeof(pub);
    if (EVP_PKEY_get_raw_private_key(pkey, priv, &priv_len) != 1 ||
        EVP_PKEY_get_raw_public_key(pkey, pub, &pub_len) != 1 ||
        priv_len != 32 || pub_len != 32) {
        EVP_PKEY_free(pkey);
        snprintf(errbuf, errlen, "Error leyendo claves X25519");
        return -1;
    }
    EVP_PKEY_free(pkey);

    char pub_b64[64];
    wg_b64_encode_key32(priv, out->privkey_b64);
    wg_b64_encode_key32(pub, pub_b64);
    explicit_bzero(priv, sizeof(priv));

    time_t now = time(NULL);
    struct tm gm;
    gmtime_r(&now, &gm);
    char tos[64];
    strftime(tos, sizeof(tos), "%Y-%m-%dT%H:%M:%S.000Z", &gm);

    char body[512];
    snprintf(body, sizeof(body),
             "{\"key\":\"%s\",\"install_id\":\"\",\"fcm_token\":\"\","
             "\"tos\":\"%s\",\"type\":\"Android\",\"locale\":\"en_US\"}",
             pub_b64, tos);

    char req[1024];
    snprintf(req, sizeof(req),
             "POST /v0a2158/reg HTTP/1.1\r\n"
             "Host: api.cloudflareclient.com\r\n"
             "User-Agent: okhttp/3.12.1\r\n"
             "CF-Client-Version: a-6.10-2158\r\n"
             "Content-Type: application/json; charset=UTF-8\r\n"
             "Content-Length: %zu\r\n"
             "Connection: close\r\n\r\n%s",
             strlen(body), body);

    char resp[8192];
    if (https_request("api.cloudflareclient.com", req, resp, sizeof(resp), 6) < 0) {
        snprintf(errbuf, errlen, "Sin respuesta de api.cloudflareclient.com");
        return -1;
    }

    const char *http_body = strstr(resp, "\r\n\r\n");
    if (!http_body || strncmp(resp, "HTTP/1.", 7) != 0 || strstr(resp, " 200 ") == NULL) {
        snprintf(errbuf, errlen, "Registro WARP con rate-limit temporal");
        return -1;
    }
    http_body += 4;

    if (json_extract_string(http_body, "public_key", out->peer_pubkey_b64, sizeof(out->peer_pubkey_b64)) < 0) {
        snprintf(out->peer_pubkey_b64, sizeof(out->peer_pubkey_b64), "%s", WARP_PUBLIC_PEER_KEY);
    }

    const char *iface = strstr(http_body, "\"addresses\"");
    if (!iface || json_extract_string(iface, "v4", out->local_ipv4, sizeof(out->local_ipv4)) < 0 ||
        !wg_valid_ipv4(out->local_ipv4)) {
        snprintf(out->local_ipv4, sizeof(out->local_ipv4), "172.16.0.2");
    }
    return 0;
}

int warp_fetch_trace(warp_trace_t *out, int timeout_sec) {
    memset(out, 0, sizeof(*out));
    const char *req =
        "GET /cdn-cgi/trace HTTP/1.1\r\n"
        "Host: cloudflare.com\r\n"
        "User-Agent: WirePulse/1.0\r\n"
        "Connection: close\r\n\r\n";

    char resp[4096];
    if (https_request("cloudflare.com", req, resp, sizeof(resp), timeout_sec) < 0) return -1;

    const char *body = strstr(resp, "\r\n\r\n");
    if (!body) return -1;
    body += 4;

    char copy[2048];
    snprintf(copy, sizeof(copy), "%s", body);

    char *saveptr = NULL;
    for (char *line = strtok_r(copy, "\r\n", &saveptr); line != NULL; line = strtok_r(NULL, "\r\n", &saveptr)) {
        if (strncmp(line, "ip=", 3) == 0)        snprintf(out->ip, sizeof(out->ip), "%s", line + 3);
        else if (strncmp(line, "colo=", 5) == 0) snprintf(out->colo, sizeof(out->colo), "%s", line + 5);
        else if (strncmp(line, "loc=", 4) == 0)  snprintf(out->loc, sizeof(out->loc), "%s", line + 4);
        else if (strncmp(line, "warp=", 5) == 0) snprintf(out->warp, sizeof(out->warp), "%s", line + 5);
    }
    return (out->ip[0] != '\0') ? 0 : -1;
}

/* ---------------- Config & Profile Storage (0600, zero hardcoded secrets) ---------------- */

static void get_base_dir(char *buf, size_t cap) {
    const char *home = getenv("HOME");
    if (!home || !*home) home = "/tmp";
    snprintf(buf, cap, "%s/.config/wirepulse", home);
}

static void ensure_dirs(void) {
    char base[512], pdir[576];
    get_base_dir(base, sizeof(base));
    mkdir(base, 0700);
    snprintf(pdir, sizeof(pdir), "%s/profiles", base);
    mkdir(pdir, 0700);
}

int warp_load_identities(warp_identity_t *list, int max_count) {
    char base[512], path[576];
    get_base_dir(base, sizeof(base));
    snprintf(path, sizeof(path), "%s/identities.conf", base);

    FILE *f = fopen(path, "r");
    int count = 0;
    if (f) {
        char line[256];
        while (count < max_count && fgets(line, sizeof(line), f)) {
            if (line[0] == '#' || line[0] == '\n' || line[0] == '\r') continue;
            warp_identity_t id;
            memset(&id, 0, sizeof(id));
            if (sscanf(line, "%63s %63s %31s", id.privkey_b64, id.peer_pubkey_b64, id.local_ipv4) == 3) {
                uint8_t dummy[32];
                if (wg_b64_decode_key32(id.privkey_b64, dummy) == 0 &&
                    wg_b64_decode_key32(id.peer_pubkey_b64, dummy) == 0 &&
                    wg_valid_ipv4(id.local_ipv4)) {
                    list[count++] = id;
                }
                memset(dummy, 0, sizeof(dummy));
            }
        }
        fclose(f);
    }

    /* Zero hardcoded secrets: if pool is empty, register a fresh anonymous identity on demand */
    if (count == 0 && max_count > 0) {
        char err[128];
        if (warp_register_new_identity(&list[0], err, sizeof(err)) == 0) {
            count = 1;
            warp_save_identities(list, count);
        }
    }
    return count;
}

int warp_save_identities(const warp_identity_t *list, int count) {
    ensure_dirs();
    char base[512], path[576];
    get_base_dir(base, sizeof(base));
    snprintf(path, sizeof(path), "%s/identities.conf", base);

    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) return -1;
    FILE *f = fdopen(fd, "w");
    if (!f) { close(fd); return -1; }

    fprintf(f, "# WirePulse saved identities (mode 0600)\n");
    for (int i = 0; i < count; i++) {
        fprintf(f, "%s %s %s\n", list[i].privkey_b64, list[i].peer_pubkey_b64, list[i].local_ipv4);
    }
    fclose(f);
    return 0;
}

static int read_small_file(const char *path, char *buf, size_t cap) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    ssize_t n = read(fd, buf, cap - 1);
    close(fd);
    if (n <= 0) return -1;
    buf[n] = '\0';
    return 0;
}

int wg_store_list_profiles(wg_profile_t *list, int max_count) {
    ensure_dirs();
    char base[512], pdir[576];
    get_base_dir(base, sizeof(base));
    snprintf(pdir, sizeof(pdir), "%s/profiles", base);

    DIR *d = opendir(pdir);
    if (!d) return 0;

    int count = 0;
    struct dirent *ent;
    while (count < max_count && (ent = readdir(d)) != NULL) {
        size_t nlen = strlen(ent->d_name);
        if (nlen <= 5 || strcmp(ent->d_name + nlen - 5, ".conf") != 0) continue;

        char pname[64];
        if (wg_sanitize_profile_name(ent->d_name, pname) < 0) continue;

        char full[768];
        snprintf(full, sizeof(full), "%s/%s", pdir, ent->d_name);
        char text[8192];
        if (read_small_file(full, text, sizeof(text)) < 0) continue;

        char err[128];
        if (wg_parse_conf_text(text, pname, &list[count], err, sizeof(err)) == 0) {
            count++;
        }
    }
    closedir(d);
    return count;
}

int wg_store_import_file(const char *filepath, wg_profile_t *out, char *errbuf, size_t errlen) {
    if (!filepath || !*filepath) {
        snprintf(errbuf, errlen, "Ruta de archivo vacía");
        return -1;
    }
    char text[8192];
    if (read_small_file(filepath, text, sizeof(text)) < 0) {
        snprintf(errbuf, errlen, "No se pudo leer el archivo .conf");
        return -1;
    }

    char pname[64];
    if (wg_sanitize_profile_name(filepath, pname) < 0) {
        snprintf(pname, sizeof(pname), "perfil-%u", warp_rand_u32(9999));
    }

    wg_profile_t parsed;
    if (wg_parse_conf_text(text, pname, &parsed, errbuf, errlen) < 0) {
        return -1;
    }

    ensure_dirs();
    char base[512], dst[704];
    get_base_dir(base, sizeof(base));
    snprintf(dst, sizeof(dst), "%s/profiles/%s.conf", base, parsed.name);

    char canonical[4096];
    if (wg_format_conf_text(&parsed, canonical, sizeof(canonical)) < 0) {
        snprintf(errbuf, errlen, "Error serializando perfil");
        return -1;
    }

    int fd = open(dst, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) {
        snprintf(errbuf, errlen, "No se pudo guardar el perfil en disco");
        return -1;
    }
    ssize_t wr = write(fd, canonical, strlen(canonical));
    close(fd);
    if (wr < 0) {
        snprintf(errbuf, errlen, "Error escribiendo perfil");
        return -1;
    }

    if (out) *out = parsed;
    return 0;
}

int wg_store_delete_profile(const char *profile_name) {
    if (!wg_valid_profile_name(profile_name)) return -1;
    char base[512], dst[704];
    get_base_dir(base, sizeof(base));
    snprintf(dst, sizeof(dst), "%s/profiles/%s.conf", base, profile_name);
    return unlink(dst);
}

