#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <bcrypt.h>
#include <shlobj.h>
#include <winhttp.h>

#include "../../domain/wg_profile.h"
#include "../../infrastructure/ui_prefs.h"
#include "../../infrastructure/warp_api.h"
#include "curve25519.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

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
    if (BCryptGenRandom(NULL, (PUCHAR)&v, sizeof(v), BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
        v = (uint32_t)GetTickCount() ^ (uint32_t)GetCurrentProcessId();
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
    return r ? 0 : -1;
}

/* ---------------- Built-in Windows TLS 1.3 via WinHTTP (zero OpenSSL DLLs) ---------------- */

static int winhttp_request(const wchar_t *host,
                           const wchar_t *method,
                           const wchar_t *path,
                           const wchar_t *headers,
                           const char *body,
                           char *resp_buf,
                           size_t resp_cap,
                           int timeout_sec) {
    HINTERNET hSession = WinHttpOpen(L"WirePulse/1.1", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                                     WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!hSession) return -1;

    DWORD ms = (DWORD)(timeout_sec * 1000);
    WinHttpSetTimeouts(hSession, ms, ms, ms, ms);

    HINTERNET hConnect = WinHttpConnect(hSession, host, INTERNET_DEFAULT_HTTPS_PORT, 0);
    if (!hConnect) { WinHttpCloseHandle(hSession); return -1; }

    HINTERNET hReq = WinHttpOpenRequest(hConnect, method, path, NULL,
                                        WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
                                        WINHTTP_FLAG_SECURE);
    if (!hReq) { WinHttpCloseHandle(hConnect); WinHttpCloseHandle(hSession); return -1; }

    DWORD body_len = body ? (DWORD)strlen(body) : 0;
    BOOL ok = WinHttpSendRequest(hReq,
                                 headers ? headers : WINHTTP_NO_ADDITIONAL_HEADERS,
                                 headers ? (DWORD)-1L : 0,
                                 body ? (LPVOID)body : WINHTTP_NO_REQUEST_DATA,
                                 body_len, body_len, 0);
    if (!ok || !WinHttpReceiveResponse(hReq, NULL)) {
        WinHttpCloseHandle(hReq); WinHttpCloseHandle(hConnect); WinHttpCloseHandle(hSession);
        return -1;
    }

    DWORD status_code = 0, sz = sizeof(status_code);
    WinHttpQueryHeaders(hReq, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                        WINHTTP_HEADER_NAME_BY_INDEX, &status_code, &sz, WINHTTP_NO_HEADER_INDEX);

    size_t total = 0;
    DWORD avail = 0;
    while (total + 1 < resp_cap && WinHttpQueryDataAvailable(hReq, &avail) && avail > 0) {
        DWORD to_read = (avail < (DWORD)(resp_cap - 1 - total)) ? avail : (DWORD)(resp_cap - 1 - total);
        DWORD got = 0;
        if (!WinHttpReadData(hReq, resp_buf + total, to_read, &got) || got == 0) break;
        total += (size_t)got;
    }
    resp_buf[total] = '\0';

    WinHttpCloseHandle(hReq);
    WinHttpCloseHandle(hConnect);
    WinHttpCloseHandle(hSession);
    return (status_code == 200 && total > 0) ? 0 : -1;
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
    uint8_t priv[32], pub[32];
    if (BCryptGenRandom(NULL, priv, 32, BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
        snprintf(errbuf, errlen, "Error generando entropía BCrypt");
        return -1;
    }
    priv[0]  &= 248;
    priv[31] &= 127;
    priv[31] |= 64;
    wp_x25519_public_from_private(pub, priv);

    char pub_b64[64];
    wg_b64_encode_key32(priv, out->privkey_b64);
    wg_b64_encode_key32(pub, pub_b64);
    SecureZeroMemory(priv, sizeof(priv));

    SYSTEMTIME st;
    GetSystemTime(&st);
    char tos[64];
    snprintf(tos, sizeof(tos), "%04u-%02u-%02uT%02u:%02u:%02u.000Z",
             st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);

    char body[512];
    snprintf(body, sizeof(body),
             "{\"key\":\"%s\",\"install_id\":\"\",\"fcm_token\":\"\","
             "\"tos\":\"%s\",\"type\":\"Android\",\"locale\":\"en_US\"}",
             pub_b64, tos);

    char resp[8192];
    const wchar_t *hdrs =
        L"Content-Type: application/json; charset=UTF-8\r\n"
        L"CF-Client-Version: a-6.10-2158\r\n";
    if (winhttp_request(L"api.cloudflareclient.com", L"POST", L"/v0a2158/reg",
                        hdrs, body, resp, sizeof(resp), 6) < 0) {
        snprintf(errbuf, errlen, "Sin respuesta o rate-limit en api.cloudflareclient.com");
        return -1;
    }

    if (json_extract_string(resp, "public_key", out->peer_pubkey_b64, sizeof(out->peer_pubkey_b64)) < 0) {
        snprintf(out->peer_pubkey_b64, sizeof(out->peer_pubkey_b64), "%s", WARP_PUBLIC_PEER_KEY);
    }
    const char *iface = strstr(resp, "\"addresses\"");
    if (!iface || json_extract_string(iface, "v4", out->local_ipv4, sizeof(out->local_ipv4)) < 0 ||
        !wg_valid_ipv4(out->local_ipv4)) {
        snprintf(out->local_ipv4, sizeof(out->local_ipv4), "172.16.0.2");
    }
    return 0;
}

int warp_fetch_trace(warp_trace_t *out, int timeout_sec) {
    memset(out, 0, sizeof(*out));
    char resp[4096];
    if (winhttp_request(L"cloudflare.com", L"GET", L"/cdn-cgi/trace", NULL, NULL,
                        resp, sizeof(resp), timeout_sec) < 0) {
        return -1;
    }

    char *ctx = NULL;
    for (char *line = strtok_s(resp, "\r\n", &ctx); line != NULL; line = strtok_s(NULL, "\r\n", &ctx)) {
        if (strncmp(line, "ip=", 3) == 0)        snprintf(out->ip, sizeof(out->ip), "%s", line + 3);
        else if (strncmp(line, "colo=", 5) == 0) snprintf(out->colo, sizeof(out->colo), "%s", line + 5);
        else if (strncmp(line, "loc=", 4) == 0)  snprintf(out->loc, sizeof(out->loc), "%s", line + 4);
        else if (strncmp(line, "warp=", 5) == 0) snprintf(out->warp, sizeof(out->warp), "%s", line + 5);
    }
    return out->ip[0] ? 0 : -1;
}

/* ---------------- %APPDATA%\WirePulse Storage ---------------- */

static void get_base_dir(char *buf, size_t cap) {
    char appdata[MAX_PATH] = {0};
    if (GetEnvironmentVariableA("APPDATA", appdata, MAX_PATH) > 0) {
        snprintf(buf, cap, "%s\\WirePulse", appdata);
    } else {
        snprintf(buf, cap, ".\\WirePulseData");
    }
}

static void ensure_dirs(void) {
    char base[512], pdir[576];
    get_base_dir(base, sizeof(base));
    CreateDirectoryA(base, NULL);
    snprintf(pdir, sizeof(pdir), "%s\\profiles", base);
    CreateDirectoryA(pdir, NULL);
}

int warp_load_identities(warp_identity_t *list, int max_count) {
    char base[512], path[576];
    get_base_dir(base, sizeof(base));
    snprintf(path, sizeof(path), "%s\\identities.conf", base);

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
                SecureZeroMemory(dummy, sizeof(dummy));
            }
        }
        fclose(f);
    }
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
    snprintf(path, sizeof(path), "%s\\identities.conf", base);
    FILE *f = fopen(path, "w");
    if (!f) return -1;
    fprintf(f, "# WirePulse saved identities\n");
    for (int i = 0; i < count; i++) {
        fprintf(f, "%s %s %s\n", list[i].privkey_b64, list[i].peer_pubkey_b64, list[i].local_ipv4);
    }
    fclose(f);
    return 0;
}

static int read_small_file(const char *path, char *buf, size_t cap) {
    FILE *f = fopen(path, "rb");
    if (!f) return -1;
    size_t n = fread(buf, 1, cap - 1, f);
    fclose(f);
    if (n == 0) return -1;
    buf[n] = '\0';
    return 0;
}

int wg_store_list_profiles(wg_profile_t *list, int max_count) {
    ensure_dirs();
    char base[512], pat[600];
    get_base_dir(base, sizeof(base));
    snprintf(pat, sizeof(pat), "%s\\profiles\\*.conf", base);

    WIN32_FIND_DATAA fd;
    HANDLE h = FindFirstFileA(pat, &fd);
    if (h == INVALID_HANDLE_VALUE) return 0;

    int count = 0;
    do {
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
        char pname[64];
        if (wg_sanitize_profile_name(fd.cFileName, pname) < 0) continue;

        char full[768];
        snprintf(full, sizeof(full), "%s\\profiles\\%s", base, fd.cFileName);
        char text[8192];
        if (read_small_file(full, text, sizeof(text)) < 0) continue;

        char err[128];
        if (wg_parse_conf_text(text, pname, &list[count], err, sizeof(err)) == 0) {
            count++;
        }
    } while (count < max_count && FindNextFileA(h, &fd));

    FindClose(h);
    return count;
}

int wg_store_import_file(const char *filepath, wg_profile_t *out, char *errbuf, size_t errlen) {
    if (!filepath || !*filepath) {
        snprintf(errbuf, errlen, "Ruta vacía");
        return -1;
    }
    char text[8192];
    if (read_small_file(filepath, text, sizeof(text)) < 0) {
        snprintf(errbuf, errlen, "No se pudo leer el archivo .conf");
        return -1;
    }

    /* Handle Windows backslash path separator when deriving profile name */
    const char *base_name = strrchr(filepath, '\\');
    base_name = base_name ? base_name + 1 : filepath;

    char pname[64];
    if (wg_sanitize_profile_name(base_name, pname) < 0) {
        snprintf(pname, sizeof(pname), "perfil-%u", warp_rand_u32(9999));
    }

    wg_profile_t parsed;
    if (wg_parse_conf_text(text, pname, &parsed, errbuf, errlen) < 0) return -1;

    ensure_dirs();
    char base[512], dst[704];
    get_base_dir(base, sizeof(base));
    snprintf(dst, sizeof(dst), "%s\\profiles\\%s.conf", base, parsed.name);

    char canonical[4096];
    if (wg_format_conf_text(&parsed, canonical, sizeof(canonical)) < 0) {
        snprintf(errbuf, errlen, "Error serializando perfil");
        return -1;
    }

    FILE *f = fopen(dst, "w");
    if (!f) {
        snprintf(errbuf, errlen, "No se pudo guardar el perfil");
        return -1;
    }
    fputs(canonical, f);
    fclose(f);

    if (out) *out = parsed;
    SecureZeroMemory(&parsed, sizeof(parsed));
    return 0;
}

int wg_store_delete_profile(const char *profile_name) {
    if (!wg_valid_profile_name(profile_name)) return -1;
    char base[512], dst[704];
    get_base_dir(base, sizeof(base));
    snprintf(dst, sizeof(dst), "%s\\profiles\\%s.conf", base, profile_name);
    return DeleteFileA(dst) ? 0 : -1;
}

int ui_prefs_load_dark_mode(void) {
    char base[512], path[576];
    get_base_dir(base, sizeof(base));
    snprintf(path, sizeof(path), "%s\\ui.conf", base);
    FILE *f = fopen(path, "r");
    if (!f) return 0;
    int dark = 0;
    if (fscanf(f, "dark=%d", &dark) != 1) dark = 0;
    fclose(f);
    return (dark == 1) ? 1 : 0;
}

void ui_prefs_save_dark_mode(int dark) {
    ensure_dirs();
    char base[512], path[576];
    get_base_dir(base, sizeof(base));
    snprintf(path, sizeof(path), "%s\\ui.conf", base);
    FILE *f = fopen(path, "w");
    if (!f) return;
    fprintf(f, "dark=%d\n", dark ? 1 : 0);
    fclose(f);
}

