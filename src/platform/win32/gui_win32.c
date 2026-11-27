#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <commctrl.h>
#include <commdlg.h>

#include "../../domain/vpn_types.h"
#include "../../domain/wg_profile.h"
#include "../../infrastructure/ui_prefs.h"
#include "../../infrastructure/warp_api.h"
#include "../../infrastructure/wg_netlink.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define WM_APP_REFRESH   (WM_APP + 1)
#define TIMER_TICK_ID    1

/* Control IDs */
#define ID_BTN_THEME     101
#define ID_BTN_PRIMARY   102
#define ID_BTN_TAB_WARP  103
#define ID_BTN_TAB_CONF  104
#define ID_BTN_ROTATE    105
#define ID_CHK_AUTO      106
#define ID_CMB_INTERVAL  107
#define ID_CHK_FRESH     108
#define ID_CMB_PROFILES  109
#define ID_BTN_IMPORT    110
#define ID_BTN_DELETE    111
#define ID_CHK_KS        112

/* Actor job queue */
#define JOB_CAP 16
typedef enum {
    WJOB_INITIAL_IP = 1,
    WJOB_CONNECT_WARP,
    WJOB_CONNECT_PROFILE,
    WJOB_ROTATE,
    WJOB_DISCONNECT,
    WJOB_KILLSWITCH,
    WJOB_STATS
} wjob_kind_t;

typedef struct {
    wjob_kind_t kind;
    char        profile_name[64];
    int         want_fresh;
    int         killswitch;
} wjob_t;

typedef struct {
    CRITICAL_SECTION   cs;
    CONDITION_VARIABLE cv;
    HANDLE             thread;
    int                shutting_down;

    wjob_t queue[JOB_CAP];
    int    q_head, q_tail, q_count;

    warp_identity_t identities[FASTWARP_MAX_IDENTITIES];
    int             id_count;
    int             id_current;

    wg_profile_t    profiles[FASTWARP_MAX_PROFILES];
    int             profile_count;

    /* Live UI state */
    int        connected;
    int        busy;
    vpn_mode_t active_mode;
    vpn_mode_t ui_tab;
    int        dark_mode;
    int        killswitch_enabled;
    int        killswitch_active;

    char     active_profile[64];
    char     endpoint_ip[64];
    uint16_t endpoint_port;
    char     public_ip[64];
    char     colo[32];
    char     loc[16];
    char     warp_mode[16];
    uint64_t rx_bytes;
    uint64_t tx_bytes;
    int64_t  handshake_sec;
    char     status_msg[256];

    int auto_interval_sec;
    int auto_countdown;

    /* Win32 handles */
    HWND   hwnd;
    HWND   hBtnTheme, hBtnPrimary, hBtnTabWarp, hBtnTabConf;
    HWND   hBtnRotate, hChkAuto, hCmbInterval, hChkFresh;
    HWND   hCmbProfiles, hBtnImport, hBtnDelete, hChkKS;
    HFONT  hFontTitle, hFontIP, hFontBody, hFontBold, hFontSmall, hFontMono;
    HBRUSH hBrCanvas, hBrSurface;
} wp_win_t;

static wp_win_t g_wp;
static const int INTERVALS[] = { 15, 30, 60, 120, 300 };

static void post_refresh(void) {
    if (g_wp.hwnd && !g_wp.shutting_down) {
        PostMessageW(g_wp.hwnd, WM_APP_REFRESH, 0, 0);
    }
}

static void format_bytes(uint64_t b, char *out, size_t cap) {
    if (b >= 1024ULL * 1024ULL * 1024ULL) snprintf(out, cap, "%.2f GB", (double)b / (1024.0 * 1024.0 * 1024.0));
    else if (b >= 1024ULL * 1024ULL)      snprintf(out, cap, "%.2f MB", (double)b / (1024.0 * 1024.0));
    else if (b >= 1024ULL)                snprintf(out, cap, "%.1f KB", (double)b / 1024.0);
    else                                  snprintf(out, cap, "%llu B", (unsigned long long)b);
}

static void apply_dwm_dark_titlebar(HWND hwnd, int dark) {
    HMODULE hDwm = LoadLibraryW(L"dwmapi.dll");
    if (!hDwm) return;
    typedef HRESULT (WINAPI *PFN_DwmSetWindowAttribute)(HWND, DWORD, LPCVOID, DWORD);
    PFN_DwmSetWindowAttribute fn = (PFN_DwmSetWindowAttribute)(void *)GetProcAddress(hDwm, "DwmSetWindowAttribute");
    if (fn) {
        BOOL val = dark ? TRUE : FALSE;
        /* 20 = DWMWA_USE_IMMERSIVE_DARK_MODE (Win10 2004+ / Win11) */
        fn(hwnd, 20, &val, sizeof(val));
    }
    FreeLibrary(hDwm);
}

/* ---------------- Persistent Background Actor Thread ---------------- */

static void refresh_trace(void) {
    warp_trace_t tr;
    if (warp_fetch_trace(&tr, 4) == 0) {
        EnterCriticalSection(&g_wp.cs);
        snprintf(g_wp.public_ip, sizeof(g_wp.public_ip), "%s", tr.ip);
        snprintf(g_wp.colo, sizeof(g_wp.colo), "%s", tr.colo);
        snprintf(g_wp.loc, sizeof(g_wp.loc), "%s", tr.loc);
        snprintf(g_wp.warp_mode, sizeof(g_wp.warp_mode), "%s", tr.warp);
        LeaveCriticalSection(&g_wp.cs);
    }
}

static void do_connect(const wjob_t *j) {
    wg_tunnel_spec_t spec;
    memset(&spec, 0, sizeof(spec));
    char err[256] = {0}, chosen_prof[64] = {0};
    int chosen_id = 0;
    vpn_mode_t mode = (j->kind == WJOB_CONNECT_PROFILE) ? VPN_MODE_CUSTOM : VPN_MODE_WARP;

    EnterCriticalSection(&g_wp.cs);
    g_wp.busy = 1;
    g_wp.killswitch_enabled = j->killswitch ? 1 : 0;
    snprintf(g_wp.status_msg, sizeof(g_wp.status_msg), "Creando adaptador WireGuard NT en kernel...");
    LeaveCriticalSection(&g_wp.cs);
    post_refresh();

    if (mode == VPN_MODE_WARP) {
        EnterCriticalSection(&g_wp.cs);
        int cnt = g_wp.id_count;
        LeaveCriticalSection(&g_wp.cs);

        if (cnt == 0) {
            warp_identity_t fresh;
            if (warp_register_new_identity(&fresh, err, sizeof(err)) < 0) {
                EnterCriticalSection(&g_wp.cs);
                g_wp.busy = 0;
                snprintf(g_wp.status_msg, sizeof(g_wp.status_msg), "Error: %s", err);
                LeaveCriticalSection(&g_wp.cs);
                post_refresh();
                return;
            }
            EnterCriticalSection(&g_wp.cs);
            g_wp.identities[0] = fresh;
            g_wp.id_count = 1;
            warp_save_identities(g_wp.identities, 1);
            LeaveCriticalSection(&g_wp.cs);
        }

        EnterCriticalSection(&g_wp.cs);
        chosen_id = (int)warp_rand_u32((uint32_t)g_wp.id_count);
        warp_identity_t id = g_wp.identities[chosen_id];
        warp_pick_random_endpoint(g_wp.endpoint_ip, spec.endpoint_ip, &spec.endpoint_port);
        LeaveCriticalSection(&g_wp.cs);

        wg_b64_decode_key32(id.privkey_b64, spec.privkey);
        wg_b64_decode_key32(id.peer_pubkey_b64, spec.peer_pubkey);
        snprintf(spec.local_ipv4, sizeof(spec.local_ipv4), "%s", id.local_ipv4);
        snprintf(spec.dns1, sizeof(spec.dns1), "1.1.1.1");
        snprintf(spec.dns2, sizeof(spec.dns2), "1.0.0.1");
        spec.mtu = FASTWARP_DEFAULT_MTU;
        spec.keepalive = 25;
        spec.killswitch = j->killswitch ? 1 : 0;
        snprintf(chosen_prof, sizeof(chosen_prof), "Cloudflare WARP");
        SecureZeroMemory(&id, sizeof(id));
    } else {
        wg_profile_t prof;
        int found = 0;
        EnterCriticalSection(&g_wp.cs);
        for (int i = 0; i < g_wp.profile_count; i++) {
            if (strcmp(g_wp.profiles[i].name, j->profile_name) == 0) {
                prof = g_wp.profiles[i];
                found = 1;
                break;
            }
        }
        LeaveCriticalSection(&g_wp.cs);

        if (!found) {
            EnterCriticalSection(&g_wp.cs);
            g_wp.busy = 0;
            snprintf(g_wp.status_msg, sizeof(g_wp.status_msg), "Importa o selecciona un perfil .conf primero");
            LeaveCriticalSection(&g_wp.cs);
            post_refresh();
            return;
        }
        if (warp_resolve_ipv4(prof.endpoint_host, spec.endpoint_ip, err, sizeof(err)) < 0) {
            SecureZeroMemory(&prof, sizeof(prof));
            EnterCriticalSection(&g_wp.cs);
            g_wp.busy = 0;
            snprintf(g_wp.status_msg, sizeof(g_wp.status_msg), "Error: %s", err);
            LeaveCriticalSection(&g_wp.cs);
            post_refresh();
            return;
        }
        wg_b64_decode_key32(prof.privkey_b64, spec.privkey);
        wg_b64_decode_key32(prof.peer_pubkey_b64, spec.peer_pubkey);
        if (prof.preshared_key_b64[0]) {
            wg_b64_decode_key32(prof.preshared_key_b64, spec.preshared_key);
            spec.has_psk = 1;
        }
        snprintf(spec.local_ipv4, sizeof(spec.local_ipv4), "%s", prof.local_ipv4);
        spec.endpoint_port = prof.endpoint_port;
        snprintf(spec.dns1, sizeof(spec.dns1), "%s", prof.dns1);
        snprintf(spec.dns2, sizeof(spec.dns2), "%s", prof.dns2);
        spec.mtu = prof.mtu;
        spec.keepalive = prof.keepalive;
        spec.killswitch = j->killswitch ? 1 : 0;
        snprintf(chosen_prof, sizeof(chosen_prof), "%s", prof.name);
        SecureZeroMemory(&prof, sizeof(prof));
    }

    char ep_copy[64];
    uint16_t port_copy = spec.endpoint_port;
    snprintf(ep_copy, sizeof(ep_copy), "%s", spec.endpoint_ip);

    int ok = (wg_vpn_connect(&spec, err, sizeof(err)) == 0);
    SecureZeroMemory(&spec, sizeof(spec));

    EnterCriticalSection(&g_wp.cs);
    if (ok) {
        g_wp.connected = 1;
        g_wp.active_mode = mode;
        g_wp.id_current = chosen_id;
        g_wp.killswitch_active = j->killswitch ? 1 : 0;
        snprintf(g_wp.active_profile, sizeof(g_wp.active_profile), "%s", chosen_prof);
        snprintf(g_wp.endpoint_ip, sizeof(g_wp.endpoint_ip), "%s", ep_copy);
        g_wp.endpoint_port = port_copy;
        snprintf(g_wp.status_msg, sizeof(g_wp.status_msg), "Túnel activo en %s:%u · verificando IP...", ep_copy, (unsigned)port_copy);
    } else {
        g_wp.connected = 0;
        g_wp.killswitch_active = 0;
        snprintf(g_wp.status_msg, sizeof(g_wp.status_msg), "Error: %s", err);
    }
    LeaveCriticalSection(&g_wp.cs);
    post_refresh();

    if (ok) {
        Sleep(450);
        refresh_trace();
        EnterCriticalSection(&g_wp.cs);
        snprintf(g_wp.status_msg, sizeof(g_wp.status_msg),
                 j->killswitch ? "Conectado · Kill-Switch WFP activo" : "Conectado · WireGuard NT kernel");
        g_wp.busy = 0;
        LeaveCriticalSection(&g_wp.cs);
    } else {
        EnterCriticalSection(&g_wp.cs);
        g_wp.busy = 0;
        LeaveCriticalSection(&g_wp.cs);
    }
    post_refresh();
}

static void do_rotate(const wjob_t *j) {
    char err[256] = {0};
    EnterCriticalSection(&g_wp.cs);
    if (!g_wp.connected || g_wp.active_mode != VPN_MODE_WARP) {
        LeaveCriticalSection(&g_wp.cs);
        return;
    }
    g_wp.busy = 1;
    snprintf(g_wp.status_msg, sizeof(g_wp.status_msg),
             j->want_fresh ? "Generando clave X25519 fresca y rotando..." : "Rotando endpoint WireGuard al azar...");
    LeaveCriticalSection(&g_wp.cs);
    post_refresh();

    warp_identity_t chosen;
    int chosen_idx = 0, reg_new = 0;

    if (j->want_fresh) {
        warp_identity_t fresh;
        if (warp_register_new_identity(&fresh, err, sizeof(err)) == 0) {
            EnterCriticalSection(&g_wp.cs);
            if (g_wp.id_count < FASTWARP_MAX_IDENTITIES) {
                chosen_idx = g_wp.id_count;
                g_wp.identities[g_wp.id_count++] = fresh;
            } else {
                chosen_idx = 1 + (int)warp_rand_u32(FASTWARP_MAX_IDENTITIES - 1);
                g_wp.identities[chosen_idx] = fresh;
            }
            warp_save_identities(g_wp.identities, g_wp.id_count);
            chosen = fresh;
            reg_new = 1;
            LeaveCriticalSection(&g_wp.cs);
        }
    }

    wg_tunnel_spec_t spec;
    memset(&spec, 0, sizeof(spec));
    EnterCriticalSection(&g_wp.cs);
    if (!reg_new) {
        if (g_wp.id_count > 1) {
            for (int k = 0; k < 4; k++) {
                chosen_idx = (int)warp_rand_u32((uint32_t)g_wp.id_count);
                if (chosen_idx != g_wp.id_current) break;
            }
        }
        chosen = g_wp.identities[chosen_idx];
    }
    warp_pick_random_endpoint(g_wp.endpoint_ip, spec.endpoint_ip, &spec.endpoint_port);
    LeaveCriticalSection(&g_wp.cs);

    wg_b64_decode_key32(chosen.privkey_b64, spec.privkey);
    wg_b64_decode_key32(chosen.peer_pubkey_b64, spec.peer_pubkey);
    snprintf(spec.local_ipv4, sizeof(spec.local_ipv4), "%s", chosen.local_ipv4);
    snprintf(spec.dns1, sizeof(spec.dns1), "1.1.1.1");
    snprintf(spec.dns2, sizeof(spec.dns2), "1.0.0.1");
    spec.mtu = FASTWARP_DEFAULT_MTU;
    spec.keepalive = 25;
    spec.killswitch = j->killswitch ? 1 : 0;
    SecureZeroMemory(&chosen, sizeof(chosen));

    char ep_copy[64];
    uint16_t port_copy = spec.endpoint_port;
    snprintf(ep_copy, sizeof(ep_copy), "%s", spec.endpoint_ip);

    int ok = (wg_vpn_rotate(&spec, err, sizeof(err)) == 0);
    SecureZeroMemory(&spec, sizeof(spec));

    EnterCriticalSection(&g_wp.cs);
    if (ok) {
        g_wp.id_current = chosen_idx;
        snprintf(g_wp.endpoint_ip, sizeof(g_wp.endpoint_ip), "%s", ep_copy);
        g_wp.endpoint_port = port_copy;
        g_wp.killswitch_active = j->killswitch ? 1 : 0;
        snprintf(g_wp.status_msg, sizeof(g_wp.status_msg),
                 "Rotado a %s:%u%s · verificando IP...", ep_copy, (unsigned)port_copy,
                 reg_new ? " (clave nueva)" : "");
    } else {
        g_wp.busy = 0;
        snprintf(g_wp.status_msg, sizeof(g_wp.status_msg), "Error al rotar: %s", err);
    }
    LeaveCriticalSection(&g_wp.cs);
    post_refresh();

    if (ok) {
        Sleep(450);
        refresh_trace();
        EnterCriticalSection(&g_wp.cs);
        g_wp.busy = 0;
        snprintf(g_wp.status_msg, sizeof(g_wp.status_msg), "Rotación completada · %s:%u", ep_copy, (unsigned)port_copy);
        LeaveCriticalSection(&g_wp.cs);
        post_refresh();
    }
}

static void do_disconnect(void) {
    EnterCriticalSection(&g_wp.cs);
    g_wp.busy = 1;
    snprintf(g_wp.status_msg, sizeof(g_wp.status_msg), "Desconectando túnel y liberando WFP...");
    LeaveCriticalSection(&g_wp.cs);
    post_refresh();

    wg_vpn_disconnect(NULL, 0);

    EnterCriticalSection(&g_wp.cs);
    g_wp.connected = 0;
    g_wp.killswitch_active = 0;
    g_wp.rx_bytes = 0;
    g_wp.tx_bytes = 0;
    g_wp.handshake_sec = 0;
    g_wp.endpoint_ip[0] = '\0';
    g_wp.active_profile[0] = '\0';
    LeaveCriticalSection(&g_wp.cs);

    Sleep(300);
    refresh_trace();

    EnterCriticalSection(&g_wp.cs);
    g_wp.busy = 0;
    snprintf(g_wp.status_msg, sizeof(g_wp.status_msg), "Desconectado · red, DNS y firewall restaurados");
    LeaveCriticalSection(&g_wp.cs);
    post_refresh();
}

static DWORD WINAPI actor_thread_proc(LPVOID arg) {
    (void)arg;
    for (;;) {
        EnterCriticalSection(&g_wp.cs);
        while (g_wp.q_count == 0 && !g_wp.shutting_down) {
            SleepConditionVariableCS(&g_wp.cv, &g_wp.cs, INFINITE);
        }
        if (g_wp.shutting_down) {
            LeaveCriticalSection(&g_wp.cs);
            break;
        }
        wjob_t job = g_wp.queue[g_wp.q_head];
        g_wp.q_head = (g_wp.q_head + 1) % JOB_CAP;
        g_wp.q_count--;
        LeaveCriticalSection(&g_wp.cs);

        switch (job.kind) {
            case WJOB_INITIAL_IP:
                refresh_trace();
                post_refresh();
                break;
            case WJOB_CONNECT_WARP:
            case WJOB_CONNECT_PROFILE:
                do_connect(&job);
                break;
            case WJOB_ROTATE:
                do_rotate(&job);
                break;
            case WJOB_DISCONNECT:
                do_disconnect();
                break;
            case WJOB_KILLSWITCH: {
                char err[256] = {0};
                int ok = (wg_vpn_set_killswitch(job.killswitch, err, sizeof(err)) == 0);
                EnterCriticalSection(&g_wp.cs);
                if (ok) {
                    g_wp.killswitch_enabled = job.killswitch;
                    g_wp.killswitch_active = g_wp.connected ? job.killswitch : 0;
                    snprintf(g_wp.status_msg, sizeof(g_wp.status_msg),
                             job.killswitch ? "Kill-Switch WFP activado (0 fugas)" : "Kill-Switch WFP desactivado");
                } else {
                    g_wp.killswitch_enabled = g_wp.killswitch_active;
                    snprintf(g_wp.status_msg, sizeof(g_wp.status_msg), "Error WFP: %s", err);
                }
                LeaveCriticalSection(&g_wp.cs);
                post_refresh();
                break;
            }
            case WJOB_STATS: {
                wg_stats_t st;
                wg_vpn_get_stats(&st);
                EnterCriticalSection(&g_wp.cs);
                g_wp.rx_bytes = st.rx_bytes;
                g_wp.tx_bytes = st.tx_bytes;
                g_wp.handshake_sec = st.last_handshake_sec;
                g_wp.killswitch_active = st.killswitch_active;
                if (!st.up) g_wp.connected = 0;
                LeaveCriticalSection(&g_wp.cs);
                post_refresh();
                break;
            }
        }
    }
    wg_vpn_disconnect(NULL, 0);
    return 0;
}

static void enqueue_wjob(const wjob_t *j) {
    EnterCriticalSection(&g_wp.cs);
    if (!g_wp.shutting_down && g_wp.q_count < JOB_CAP) {
        if (j->kind == WJOB_STATS) {
            for (int i = 0; i < g_wp.q_count; i++) {
                if (g_wp.queue[(g_wp.q_head + i) % JOB_CAP].kind == WJOB_STATS) {
                    LeaveCriticalSection(&g_wp.cs);
                    return;
                }
            }
        }
        g_wp.queue[g_wp.q_tail] = *j;
        g_wp.q_tail = (g_wp.q_tail + 1) % JOB_CAP;
        g_wp.q_count++;
        WakeConditionVariable(&g_wp.cv);
    }
    LeaveCriticalSection(&g_wp.cs);
}

/* ---------------- Win32 Theme Palette & Drawing Helpers ---------------- */

static COLORREF clr_canvas(void)   { return g_wp.dark_mode ? RGB(0, 0, 0)       : RGB(245, 245, 247); }
static COLORREF clr_surface(void)  { return g_wp.dark_mode ? RGB(28, 28, 30)    : RGB(255, 255, 255); }
static COLORREF clr_track(void)    { return g_wp.dark_mode ? RGB(44, 44, 46)    : RGB(229, 229, 234); }
static COLORREF clr_text(void)     { return g_wp.dark_mode ? RGB(245, 245, 247) : RGB(29, 29, 31); }
static COLORREF clr_sub(void)      { return g_wp.dark_mode ? RGB(152, 152, 157) : RGB(92, 92, 96); }
static COLORREF clr_accent(void)   { return g_wp.dark_mode ? RGB(64, 156, 255)  : RGB(0, 98, 204); }
static COLORREF clr_acc_ink(void)  { return g_wp.dark_mode ? RGB(0, 0, 0)       : RGB(255, 255, 255); }
static COLORREF clr_danger(void)   { return g_wp.dark_mode ? RGB(201, 29, 26)   : RGB(196, 0, 20); }
static COLORREF clr_ok_bg(void)    { return g_wp.dark_mode ? RGB(13, 51, 25)    : RGB(227, 245, 232); }
static COLORREF clr_ok_fg(void)    { return g_wp.dark_mode ? RGB(48, 209, 88)   : RGB(27, 110, 48); }

static void rebuild_brushes(void) {
    if (g_wp.hBrCanvas)  DeleteObject(g_wp.hBrCanvas);
    if (g_wp.hBrSurface) DeleteObject(g_wp.hBrSurface);
    g_wp.hBrCanvas  = CreateSolidBrush(clr_canvas());
    g_wp.hBrSurface = CreateSolidBrush(clr_surface());
}

static void draw_round_rect(HDC hdc, RECT rc, int r, COLORREF fill, COLORREF border) {
    HBRUSH br = CreateSolidBrush(fill);
    HPEN pen = CreatePen(PS_SOLID, 1, border);
    HGDIOBJ ob = SelectObject(hdc, br);
    HGDIOBJ op = SelectObject(hdc, pen);
    RoundRect(hdc, rc.left, rc.top, rc.right, rc.bottom, r, r);
    SelectObject(hdc, ob);
    SelectObject(hdc, op);
    DeleteObject(br);
    DeleteObject(pen);
}

static void reload_profiles_combo(const char *select_name) {
    SendMessageA(g_wp.hCmbProfiles, CB_RESETCONTENT, 0, 0);
    EnterCriticalSection(&g_wp.cs);
    int n = g_wp.profile_count;
    int sel = 0;
    for (int i = 0; i < n; i++) {
        SendMessageA(g_wp.hCmbProfiles, CB_ADDSTRING, 0, (LPARAM)g_wp.profiles[i].name);
        if (select_name && strcmp(g_wp.profiles[i].name, select_name) == 0) sel = i;
    }
    LeaveCriticalSection(&g_wp.cs);
    if (n > 0) {
        SendMessageA(g_wp.hCmbProfiles, CB_SETCURSEL, (WPARAM)sel, 0);
        EnableWindow(g_wp.hBtnDelete, TRUE);
    } else {
        SendMessageA(g_wp.hCmbProfiles, CB_ADDSTRING, 0, (LPARAM)"Sin perfiles importados");
        SendMessageA(g_wp.hCmbProfiles, CB_SETCURSEL, 0, 0);
        EnableWindow(g_wp.hBtnDelete, FALSE);
    }
}

static void sync_controls(void) {
    EnterCriticalSection(&g_wp.cs);
    int conn = g_wp.connected, busy = g_wp.busy, ks = g_wp.killswitch_enabled;
    vpn_mode_t tab = g_wp.ui_tab, amode = g_wp.active_mode;
    LeaveCriticalSection(&g_wp.cs);

    SetWindowTextW(g_wp.hBtnTheme, g_wp.dark_mode ? L"Claro" : L"OLED");
    SetWindowTextW(g_wp.hBtnPrimary,
                   conn ? (busy ? L"Procesando..." : L"Desconectar")
                        : (busy ? L"Conectando..." : L"Conectar VPN"));
    EnableWindow(g_wp.hBtnPrimary, !busy);
    EnableWindow(g_wp.hChkKS, !busy);
    EnableWindow(g_wp.hBtnRotate, conn && !busy && amode == VPN_MODE_WARP);
    SendMessageW(g_wp.hChkKS, BM_SETCHECK, ks ? BST_CHECKED : BST_UNCHECKED, 0);

    int show_warp = (tab == VPN_MODE_WARP);
    ShowWindow(g_wp.hBtnRotate,   show_warp ? SW_SHOW : SW_HIDE);
    ShowWindow(g_wp.hChkAuto,     show_warp ? SW_SHOW : SW_HIDE);
    ShowWindow(g_wp.hCmbInterval, show_warp ? SW_SHOW : SW_HIDE);
    ShowWindow(g_wp.hChkFresh,    show_warp ? SW_SHOW : SW_HIDE);

    ShowWindow(g_wp.hCmbProfiles, show_warp ? SW_HIDE : SW_SHOW);
    ShowWindow(g_wp.hBtnImport,   show_warp ? SW_HIDE : SW_SHOW);
    ShowWindow(g_wp.hBtnDelete,   show_warp ? SW_HIDE : SW_SHOW);

    InvalidateRect(g_wp.hwnd, NULL, TRUE);
}

static void draw_owner_button(const DRAWITEMSTRUCT *dis) {
    RECT rc = dis->rcItem;
    COLORREF bg = clr_track(), fg = clr_text(), brd = clr_track();
    int disabled = (dis->itemState & ODS_DISABLED) != 0;

    if (dis->CtlID == ID_BTN_PRIMARY) {
        bg = g_wp.connected ? clr_danger() : clr_accent();
        fg = g_wp.connected ? RGB(255, 255, 255) : clr_acc_ink();
        brd = bg;
    } else if (dis->CtlID == ID_BTN_TAB_WARP || dis->CtlID == ID_BTN_TAB_CONF) {
        int active = (dis->CtlID == ID_BTN_TAB_WARP && g_wp.ui_tab == VPN_MODE_WARP) ||
                     (dis->CtlID == ID_BTN_TAB_CONF && g_wp.ui_tab == VPN_MODE_CUSTOM);
        bg = active ? clr_surface() : clr_track();
        fg = active ? clr_text() : clr_sub();
        brd = active ? clr_track() : clr_track();
    }
    if (disabled) {
        bg = clr_track();
        fg = clr_sub();
        brd = clr_track();
    }

    draw_round_rect(dis->hDC, rc, 12, bg, brd);
    wchar_t text[128] = {0};
    GetWindowTextW(dis->hwndItem, text, 128);
    SetBkMode(dis->hDC, TRANSPARENT);
    SetTextColor(dis->hDC, fg);
    HGDIOBJ of = SelectObject(dis->hDC, dis->CtlID == ID_BTN_PRIMARY ? g_wp.hFontBold : g_wp.hFontBody);
    DrawTextW(dis->hDC, text, -1, &rc, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    SelectObject(dis->hDC, of);
}

static void paint_window(HWND hwnd) {
    PAINTSTRUCT ps;
    HDC hdc = BeginPaint(hwnd, &ps);

    RECT client;
    GetClientRect(hwnd, &client);
    FillRect(hdc, &client, g_wp.hBrCanvas);

    EnterCriticalSection(&g_wp.cs);
    int conn = g_wp.connected, ks_act = g_wp.killswitch_active, id_cur = g_wp.id_current, id_cnt = g_wp.id_count;
    vpn_mode_t amode = g_wp.active_mode;
    char ip[64], colo[32], loc[16], wmode[16], ep[64], prof[64], msg[256];
    uint16_t eport = g_wp.endpoint_port;
    uint64_t rx = g_wp.rx_bytes, tx = g_wp.tx_bytes;
    int64_t hs = g_wp.handshake_sec;
    snprintf(ip, sizeof(ip), "%s", g_wp.public_ip);
    snprintf(colo, sizeof(colo), "%s", g_wp.colo);
    snprintf(loc, sizeof(loc), "%s", g_wp.loc);
    snprintf(wmode, sizeof(wmode), "%s", g_wp.warp_mode);
    snprintf(ep, sizeof(ep), "%s", g_wp.endpoint_ip);
    snprintf(prof, sizeof(prof), "%s", g_wp.active_profile);
    snprintf(msg, sizeof(msg), "%s", g_wp.status_msg);
    LeaveCriticalSection(&g_wp.cs);

    SetBkMode(hdc, TRANSPARENT);

    /* Title */
    SelectObject(hdc, g_wp.hFontTitle);
    SetTextColor(hdc, clr_text());
    RECT rTitle = { 24, 22, 300, 56 };
    DrawTextW(hdc, L"WirePulse", -1, &rTitle, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

    /* Status & Kill-Switch pills */
    RECT rPill1 = { 24, 72, 236, 100 };
    draw_round_rect(hdc, rPill1, 14, conn ? clr_ok_bg() : clr_track(), conn ? clr_ok_bg() : clr_track());
    SelectObject(hdc, g_wp.hFontSmall);
    SetTextColor(hdc, conn ? clr_ok_fg() : clr_text());
    char pill1[96];
    snprintf(pill1, sizeof(pill1), conn ? "Conectado · %s" : "Desconectado", prof[0] ? prof : "WireGuard");
    DrawTextA(hdc, pill1, -1, &rPill1, DT_CENTER | DT_VCENTER | DT_SINGLELINE);

    RECT rPill2 = { 246, 72, 436, 100 };
    draw_round_rect(hdc, rPill2, 14, clr_track(), clr_track());
    SetTextColor(hdc, clr_text());
    DrawTextA(hdc, ks_act ? "Kill-Switch WFP: Activo" : "Kill-Switch WFP: En espera",
              -1, &rPill2, DT_CENTER | DT_VCENTER | DT_SINGLELINE);

    /* Hero IP directly on canvas */
    SelectObject(hdc, g_wp.hFontSmall);
    SetTextColor(hdc, clr_sub());
    RECT rKicker = { 24, 114, 436, 134 };
    DrawTextW(hdc, L"IP PÚBLICA DE SALIDA", -1, &rKicker, DT_LEFT | DT_SINGLELINE);

    SelectObject(hdc, g_wp.hFontIP);
    SetTextColor(hdc, clr_text());
    RECT rIP = { 24, 134, 436, 178 };
    DrawTextA(hdc, ip[0] ? ip : "Consultando IP...", -1, &rIP, DT_LEFT | DT_SINGLELINE);

    SelectObject(hdc, g_wp.hFontSmall);
    SetTextColor(hdc, clr_sub());
    char meta[160];
    if (ip[0]) snprintf(meta, sizeof(meta), "Nodo %s  ·  País %s  ·  WARP %s", colo[0]?colo:"-", loc[0]?loc:"-", wmode[0]?wmode:"off");
    else       snprintf(meta, sizeof(meta), "Comprobando salida de red...");
    RECT rMeta = { 24, 180, 436, 200 };
    DrawTextA(hdc, meta, -1, &rMeta, DT_LEFT | DT_SINGLELINE);

    /* Single clean Surface container (y=276..522) */
    RECT rSurf = { 24, 276, 436, 524 };
    draw_round_rect(hdc, rSurf, 14, clr_surface(), clr_track());

    /* Surface dividers */
    HPEN hLine = CreatePen(PS_SOLID, 1, clr_track());
    HGDIOBJ op = SelectObject(hdc, hLine);
    MoveToEx(hdc, 40, 428, NULL); LineTo(hdc, 420, 428);
    MoveToEx(hdc, 40, 470, NULL); LineTo(hdc, 420, 470);
    SelectObject(hdc, op);
    DeleteObject(hLine);

    /* Telemetry lines inside surface */
    SelectObject(hdc, g_wp.hFontMono);
    SetTextColor(hdc, clr_sub());
    char ep_line[160], rx_s[32], tx_s[32], tr_line[160];
    if (conn && ep[0]) {
        if (amode == VPN_MODE_WARP) snprintf(ep_line, sizeof(ep_line), "Endpoint %s:%u  ·  Clave #%d/%d", ep, (unsigned)eport, id_cur + 1, id_cnt);
        else                        snprintf(ep_line, sizeof(ep_line), "Endpoint %s:%u  ·  Perfil %s", ep, (unsigned)eport, prof);
    } else {
        snprintf(ep_line, sizeof(ep_line), "Adaptador WirePulse inactivo  ·  Pool: %d claves", id_cnt);
    }
    format_bytes(rx, rx_s, sizeof(rx_s));
    format_bytes(tx, tx_s, sizeof(tx_s));
    if (conn) {
        long age = (hs > 0) ? (long)(time(NULL) - hs) : -1;
        if (age >= 0) snprintf(tr_line, sizeof(tr_line), "RX %s   TX %s   ·   Handshake hace %lds", rx_s, tx_s, age);
        else          snprintf(tr_line, sizeof(tr_line), "RX %s   TX %s   ·   Negociando...", rx_s, tx_s);
    } else {
        snprintf(tr_line, sizeof(tr_line), "Tráfico del túnel: 0 B   ·   DNS del sistema");
    }
    RECT rEp = { 40, 478, 420, 496 };
    RECT rTr = { 40, 498, 420, 516 };
    DrawTextA(hdc, ep_line, -1, &rEp, DT_LEFT | DT_SINGLELINE);
    DrawTextA(hdc, tr_line, -1, &rTr, DT_LEFT | DT_SINGLELINE);

    /* Footer status line directly on canvas */
    SelectObject(hdc, g_wp.hFontSmall);
    SetTextColor(hdc, clr_sub());
    RECT rFoot = { 24, 534, 436, 556 };
    DrawTextA(hdc, msg, -1, &rFoot, DT_LEFT | DT_SINGLELINE);

    EndPaint(hwnd, &ps);
}

static LRESULT CALLBACK wp_wndproc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
        case WM_CREATE: {
            g_wp.hFontTitle = CreateFontW(24, 0, 0, 0, FW_BOLD, 0, 0, 0, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, L"Segoe UI");
            g_wp.hFontIP    = CreateFontW(34, 0, 0, 0, FW_BOLD, 0, 0, 0, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, FIXED_PITCH, L"Consolas");
            g_wp.hFontBold  = CreateFontW(17, 0, 0, 0, FW_BOLD, 0, 0, 0, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, L"Segoe UI");
            g_wp.hFontBody  = CreateFontW(15, 0, 0, 0, FW_SEMIBOLD, 0, 0, 0, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, L"Segoe UI");
            g_wp.hFontSmall = CreateFontW(14, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, L"Segoe UI");
            g_wp.hFontMono  = CreateFontW(13, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, FIXED_PITCH, L"Consolas");

            g_wp.hBtnTheme   = CreateWindowW(L"BUTTON", L"OLED", WS_CHILD | WS_VISIBLE | BS_OWNERDRAW, 346, 18, 90, 44, hwnd, (HMENU)ID_BTN_THEME, NULL, NULL);
            g_wp.hBtnPrimary = CreateWindowW(L"BUTTON", L"Conectar VPN", WS_CHILD | WS_VISIBLE | BS_OWNERDRAW, 24, 214, 412, 48, hwnd, (HMENU)ID_BTN_PRIMARY, NULL, NULL);

            /* 2-Tab segmented buttons inside surface */
            g_wp.hBtnTabWarp = CreateWindowW(L"BUTTON", L"WARP Rápido", WS_CHILD | WS_VISIBLE | BS_OWNERDRAW, 40, 290, 188, 44, hwnd, (HMENU)ID_BTN_TAB_WARP, NULL, NULL);
            g_wp.hBtnTabConf = CreateWindowW(L"BUTTON", L"Perfil .conf", WS_CHILD | WS_VISIBLE | BS_OWNERDRAW, 232, 290, 188, 44, hwnd, (HMENU)ID_BTN_TAB_CONF, NULL, NULL);

            /* Tab 1: WARP controls */
            g_wp.hBtnRotate   = CreateWindowW(L"BUTTON", L"Rotar IP / Endpoint ahora", WS_CHILD | WS_VISIBLE | BS_OWNERDRAW, 40, 344, 380, 44, hwnd, (HMENU)ID_BTN_ROTATE, NULL, NULL);
            g_wp.hChkAuto     = CreateWindowW(L"BUTTON", L"Auto-rotar cada:", WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX, 40, 396, 130, 24, hwnd, (HMENU)ID_CHK_AUTO, NULL, NULL);
            g_wp.hCmbInterval = CreateWindowW(L"COMBOBOX", NULL, WS_CHILD | WS_VISIBLE | CBS_DROPDOWNLIST, 174, 394, 88, 160, hwnd, (HMENU)ID_CMB_INTERVAL, NULL, NULL);
            g_wp.hChkFresh    = CreateWindowW(L"BUTTON", L"Clave X25519 nueva", WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX, 270, 396, 154, 24, hwnd, (HMENU)ID_CHK_FRESH, NULL, NULL);

            SendMessageW(g_wp.hCmbInterval, CB_ADDSTRING, 0, (LPARAM)L"15 seg");
            SendMessageW(g_wp.hCmbInterval, CB_ADDSTRING, 0, (LPARAM)L"30 seg");
            SendMessageW(g_wp.hCmbInterval, CB_ADDSTRING, 0, (LPARAM)L"60 seg");
            SendMessageW(g_wp.hCmbInterval, CB_ADDSTRING, 0, (LPARAM)L"2 min");
            SendMessageW(g_wp.hCmbInterval, CB_ADDSTRING, 0, (LPARAM)L"5 min");
            SendMessageW(g_wp.hCmbInterval, CB_SETCURSEL, 1, 0);

            /* Tab 2: Custom .conf controls */
            g_wp.hCmbProfiles = CreateWindowW(L"COMBOBOX", NULL, WS_CHILD | CBS_DROPDOWNLIST, 40, 346, 380, 180, hwnd, (HMENU)ID_CMB_PROFILES, NULL, NULL);
            g_wp.hBtnImport   = CreateWindowW(L"BUTTON", L"Importar .conf", WS_CHILD | BS_OWNERDRAW, 40, 380, 186, 44, hwnd, (HMENU)ID_BTN_IMPORT, NULL, NULL);
            g_wp.hBtnDelete   = CreateWindowW(L"BUTTON", L"Eliminar perfil", WS_CHILD | BS_OWNERDRAW, 234, 380, 186, 44, hwnd, (HMENU)ID_BTN_DELETE, NULL, NULL);

            /* Kill-Switch WFP checkbox inside surface */
            g_wp.hChkKS = CreateWindowW(L"BUTTON", L"Kill-Switch Estricto WFP (bloquea fugas fuera del túnel)", WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX,
                                        40, 438, 380, 24, hwnd, (HMENU)ID_CHK_KS, NULL, NULL);
            SendMessageW(g_wp.hChkKS, BM_SETCHECK, BST_CHECKED, 0);

            HWND font_ctrls[] = { g_wp.hChkAuto, g_wp.hCmbInterval, g_wp.hChkFresh, g_wp.hCmbProfiles, g_wp.hChkKS };
            for (size_t i = 0; i < sizeof(font_ctrls)/sizeof(font_ctrls[0]); i++) {
                SendMessageW(font_ctrls[i], WM_SETFONT, (WPARAM)g_wp.hFontSmall, TRUE);
            }

            reload_profiles_combo(NULL);
            apply_dwm_dark_titlebar(hwnd, g_wp.dark_mode);
            sync_controls();
            SetTimer(hwnd, TIMER_TICK_ID, 2000, NULL);
            return 0;
        }
        case WM_DRAWITEM:
            draw_owner_button((const DRAWITEMSTRUCT *)lParam);
            return TRUE;
        case WM_CTLCOLORSTATIC:
        case WM_CTLCOLORBTN: {
            HDC hdc = (HDC)wParam;
            SetTextColor(hdc, clr_text());
            SetBkColor(hdc, clr_surface());
            return (LRESULT)g_wp.hBrSurface;
        }
        case WM_PAINT:
            paint_window(hwnd);
            return 0;
        case WM_APP_REFRESH:
            sync_controls();
            return 0;
        case WM_TIMER: {
            if (wParam != TIMER_TICK_ID) break;
            EnterCriticalSection(&g_wp.cs);
            int conn = g_wp.connected, busy = g_wp.busy;
            vpn_mode_t amode = g_wp.active_mode;
            LeaveCriticalSection(&g_wp.cs);

            if (conn && !busy && GetForegroundWindow() == hwnd) {
                wjob_t j = { .kind = WJOB_STATS };
                enqueue_wjob(&j);
            }
            if (conn && !busy && amode == VPN_MODE_WARP &&
                SendMessageW(g_wp.hChkAuto, BM_GETCHECK, 0, 0) == BST_CHECKED) {
                LRESULT idx = SendMessageW(g_wp.hCmbInterval, CB_GETCURSEL, 0, 0);
                if (idx < 0 || idx >= 5) idx = 1;
                int iv = INTERVALS[idx];
                if (g_wp.auto_interval_sec != iv) {
                    g_wp.auto_interval_sec = iv;
                    g_wp.auto_countdown = iv;
                }
                g_wp.auto_countdown -= 2;
                if (g_wp.auto_countdown <= 0) {
                    g_wp.auto_countdown = iv;
                    wjob_t j = {
                        .kind = WJOB_ROTATE,
                        .want_fresh = (SendMessageW(g_wp.hChkFresh, BM_GETCHECK, 0, 0) == BST_CHECKED) ? 1 : 0,
                        .killswitch = (SendMessageW(g_wp.hChkKS, BM_GETCHECK, 0, 0) == BST_CHECKED) ? 1 : 0
                    };
                    enqueue_wjob(&j);
                }
            } else {
                g_wp.auto_countdown = g_wp.auto_interval_sec > 0 ? g_wp.auto_interval_sec : 30;
            }
            return 0;
        }
        case WM_COMMAND: {
            int id = LOWORD(wParam);
            if (id == ID_BTN_THEME) {
                g_wp.dark_mode = !g_wp.dark_mode;
                ui_prefs_save_dark_mode(g_wp.dark_mode);
                rebuild_brushes();
                apply_dwm_dark_titlebar(hwnd, g_wp.dark_mode);
                sync_controls();
            } else if (id == ID_BTN_TAB_WARP) {
                g_wp.ui_tab = VPN_MODE_WARP;
                sync_controls();
            } else if (id == ID_BTN_TAB_CONF) {
                g_wp.ui_tab = VPN_MODE_CUSTOM;
                sync_controls();
            } else if (id == ID_BTN_PRIMARY) {
                EnterCriticalSection(&g_wp.cs);
                int conn = g_wp.connected, busy = g_wp.busy;
                LeaveCriticalSection(&g_wp.cs);
                if (busy) return 0;
                if (conn) {
                    wjob_t j = { .kind = WJOB_DISCONNECT };
                    enqueue_wjob(&j);
                } else {
                    int ks = (SendMessageW(g_wp.hChkKS, BM_GETCHECK, 0, 0) == BST_CHECKED) ? 1 : 0;
                    if (g_wp.ui_tab == VPN_MODE_CUSTOM) {
                        char pname[64] = {0};
                        LRESULT sel = SendMessageA(g_wp.hCmbProfiles, CB_GETCURSEL, 0, 0);
                        if (sel >= 0) SendMessageA(g_wp.hCmbProfiles, CB_GETLBTEXT, (WPARAM)sel, (LPARAM)pname);
                        wjob_t j = { .kind = WJOB_CONNECT_PROFILE, .killswitch = ks };
                        snprintf(j.profile_name, sizeof(j.profile_name), "%s", pname);
                        enqueue_wjob(&j);
                    } else {
                        wjob_t j = { .kind = WJOB_CONNECT_WARP, .killswitch = ks };
                        enqueue_wjob(&j);
                    }
                }
            } else if (id == ID_BTN_ROTATE) {
                wjob_t j = {
                    .kind = WJOB_ROTATE,
                    .want_fresh = (SendMessageW(g_wp.hChkFresh, BM_GETCHECK, 0, 0) == BST_CHECKED) ? 1 : 0,
                    .killswitch = (SendMessageW(g_wp.hChkKS, BM_GETCHECK, 0, 0) == BST_CHECKED) ? 1 : 0
                };
                enqueue_wjob(&j);
            } else if (id == ID_CHK_KS) {
                int ks = (SendMessageW(g_wp.hChkKS, BM_GETCHECK, 0, 0) == BST_CHECKED) ? 1 : 0;
                wjob_t j = { .kind = WJOB_KILLSWITCH, .killswitch = ks };
                enqueue_wjob(&j);
            } else if (id == ID_BTN_IMPORT) {
                char file[MAX_PATH] = {0};
                OPENFILENAMEA ofn;
                memset(&ofn, 0, sizeof(ofn));
                ofn.lStructSize = sizeof(ofn);
                ofn.hwndOwner = hwnd;
                ofn.lpstrFilter = "Perfiles WireGuard (*.conf)\0*.conf\0Todos (*.*)\0*.*\0";
                ofn.lpstrFile = file;
                ofn.nMaxFile = MAX_PATH;
                ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST;
                if (GetOpenFileNameA(&ofn)) {
                    wg_profile_t imp;
                    char err[256] = {0};
                    if (wg_store_import_file(file, &imp, err, sizeof(err)) == 0) {
                        EnterCriticalSection(&g_wp.cs);
                        g_wp.profile_count = wg_store_list_profiles(g_wp.profiles, FASTWARP_MAX_PROFILES);
                        snprintf(g_wp.status_msg, sizeof(g_wp.status_msg), "Perfil '%s' importado", imp.name);
                        LeaveCriticalSection(&g_wp.cs);
                        reload_profiles_combo(imp.name);
                    } else {
                        EnterCriticalSection(&g_wp.cs);
                        snprintf(g_wp.status_msg, sizeof(g_wp.status_msg), "Error: %s", err);
                        LeaveCriticalSection(&g_wp.cs);
                    }
                    sync_controls();
                }
            } else if (id == ID_BTN_DELETE) {
                char pname[64] = {0};
                LRESULT sel = SendMessageA(g_wp.hCmbProfiles, CB_GETCURSEL, 0, 0);
                if (sel >= 0) SendMessageA(g_wp.hCmbProfiles, CB_GETLBTEXT, (WPARAM)sel, (LPARAM)pname);
                if (wg_store_delete_profile(pname) == 0) {
                    EnterCriticalSection(&g_wp.cs);
                    g_wp.profile_count = wg_store_list_profiles(g_wp.profiles, FASTWARP_MAX_PROFILES);
                    snprintf(g_wp.status_msg, sizeof(g_wp.status_msg), "Perfil '%s' eliminado", pname);
                    LeaveCriticalSection(&g_wp.cs);
                    reload_profiles_combo(NULL);
                    sync_controls();
                }
            }
            return 0;
        }
        case WM_DESTROY:
            KillTimer(hwnd, TIMER_TICK_ID);
            EnterCriticalSection(&g_wp.cs);
            g_wp.shutting_down = 1;
            WakeAllConditionVariable(&g_wp.cv);
            LeaveCriticalSection(&g_wp.cs);
            if (g_wp.thread) {
                WaitForSingleObject(g_wp.thread, 5000);
                CloseHandle(g_wp.thread);
                g_wp.thread = NULL;
            }
            PostQuitMessage(0);
            return 0;
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

static int run_cli_args(int argc, char **argv) {
    if (AttachConsole(ATTACH_PARENT_PROCESS)) {
        (void)freopen("CONOUT$", "w", stdout);
        (void)freopen("CONOUT$", "w", stderr);
    }

    if (strcmp(argv[1], "--help") == 0 || strcmp(argv[1], "-h") == 0) {
        printf("WirePulse Windows — Cliente WireGuard NT + Kill-Switch WFP\n"
               "  wirepulse.exe                  Abre la interfaz gráfica (Claro / OLED)\n"
               "  wirepulse.exe --status         Muestra IP pública y estado del túnel\n"
               "  wirepulse.exe --import <ruta>  Importa un archivo .conf\n"
               "  wirepulse.exe --register       Registra una clave X25519 WARP nueva\n");
        return 0;
    }
    if (strcmp(argv[1], "--status") == 0) {
        warp_trace_t tr;
        if (warp_fetch_trace(&tr, 5) == 0) {
            printf("IP Pública: %s | WARP: %s | Nodo: %s | País: %s\n", tr.ip, tr.warp, tr.colo, tr.loc);
        } else {
            printf("No se pudo consultar cloudflare.com/cdn-cgi/trace\n");
        }
        return 0;
    }
    if (strcmp(argv[1], "--import") == 0 && argc >= 3) {
        wg_profile_t imp;
        char err[256] = {0};
        if (wg_store_import_file(argv[2], &imp, err, sizeof(err)) < 0) {
            fprintf(stderr, "Error: %s\n", err);
            return 1;
        }
        printf("Perfil '%s' importado (%s:%u).\n", imp.name, imp.endpoint_host, (unsigned)imp.endpoint_port);
        return 0;
    }
    if (strcmp(argv[1], "--register") == 0) {
        warp_identity_t list[FASTWARP_MAX_IDENTITIES];
        int cnt = warp_load_identities(list, FASTWARP_MAX_IDENTITIES);
        warp_identity_t fresh;
        char err[256] = {0};
        if (warp_register_new_identity(&fresh, err, sizeof(err)) < 0) {
            fprintf(stderr, "Error: %s\n", err);
            return 1;
        }
        if (cnt < FASTWARP_MAX_IDENTITIES) list[cnt++] = fresh;
        else list[1 + warp_rand_u32(FASTWARP_MAX_IDENTITIES - 1)] = fresh;
        warp_save_identities(list, cnt);
        printf("Nueva identidad registrada (%d en pool).\n", cnt);
        return 0;
    }
    return 0;
}

int main(int argc, char **argv) {
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);

    if (argc >= 2) {
        int rc = run_cli_args(argc, argv);
        WSACleanup();
        return rc;
    }

    INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_STANDARD_CLASSES };
    InitCommonControlsEx(&icc);

    memset(&g_wp, 0, sizeof(g_wp));
    InitializeCriticalSection(&g_wp.cs);
    InitializeConditionVariable(&g_wp.cv);
    g_wp.dark_mode = ui_prefs_load_dark_mode();
    g_wp.killswitch_enabled = 1;
    g_wp.auto_interval_sec = 30;
    g_wp.auto_countdown = 30;
    g_wp.id_count = warp_load_identities(g_wp.identities, FASTWARP_MAX_IDENTITIES);
    g_wp.profile_count = wg_store_list_profiles(g_wp.profiles, FASTWARP_MAX_PROFILES);
    snprintf(g_wp.status_msg, sizeof(g_wp.status_msg), "Listo · WireGuard NT kernel + WFP");
    rebuild_brushes();

    HINSTANCE hInst = GetModuleHandleW(NULL);
    WNDCLASSEXW wc;
    memset(&wc, 0, sizeof(wc));
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = wp_wndproc;
    wc.hInstance = hInst;
    wc.hCursor = LoadCursorW(NULL, IDC_ARROW);
    wc.lpszClassName = L"WirePulseWindowClass";
    RegisterClassExW(&wc);

    RECT wr = { 0, 0, 460, 570 };
    DWORD style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX;
    AdjustWindowRect(&wr, style, FALSE);

    int w = wr.right - wr.left;
    int h = wr.bottom - wr.top;
    int sx = (GetSystemMetrics(SM_CXSCREEN) - w) / 2;
    int sy = (GetSystemMetrics(SM_CYSCREEN) - h) / 2;

    g_wp.hwnd = CreateWindowExW(0, wc.lpszClassName, L"WirePulse", style,
                                sx, sy, w, h, NULL, NULL, hInst, NULL);
    g_wp.thread = CreateThread(NULL, 0, actor_thread_proc, NULL, 0, NULL);

    wjob_t init_job = { .kind = WJOB_INITIAL_IP };
    enqueue_wjob(&init_job);

    ShowWindow(g_wp.hwnd, SW_SHOW);
    UpdateWindow(g_wp.hwnd);

    MSG m;
    while (GetMessageW(&m, NULL, 0, 0) > 0) {
        TranslateMessage(&m);
        DispatchMessageW(&m);
    }

    SecureZeroMemory(g_wp.identities, sizeof(g_wp.identities));
    SecureZeroMemory(g_wp.profiles, sizeof(g_wp.profiles));
    DeleteCriticalSection(&g_wp.cs);
    WSACleanup();
    return 0;
}
