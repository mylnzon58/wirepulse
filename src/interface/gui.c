#define _GNU_SOURCE
#include "gui.h"
#include "../application/controller.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* ---------------- Minimal GTK3 / GObject / GLib ABI bindings ---------------- */

typedef int            gboolean;
typedef int            gint;
typedef unsigned int   guint;
typedef unsigned long  gulong;
typedef long           gssize;
typedef void          *gpointer;
typedef void         (*GCallback)(void);
typedef gboolean     (*GSourceFunc)(gpointer user_data);

#define TRUE  1
#define FALSE 0
#define GTK_WINDOW_TOPLEVEL                     0
#define GTK_WIN_POS_CENTER                      1
#define GTK_ORIENTATION_HORIZONTAL              0
#define GTK_ORIENTATION_VERTICAL                1
#define GTK_ALIGN_CENTER                        3
#define GTK_STYLE_PROVIDER_PRIORITY_APPLICATION 600
#define GTK_STACK_TRANSITION_TYPE_CROSSFADE     1
#define GTK_FILE_CHOOSER_ACTION_OPEN            0
#define GTK_RESPONSE_ACCEPT                     -3
#define GTK_RESPONSE_CANCEL                     -6

extern void        gtk_init(int *argc, char ***argv);
extern void        gtk_main(void);
extern void        gtk_main_quit(void);
extern gpointer    gtk_window_new(gint type);
extern void        gtk_window_set_title(gpointer window, const char *title);
extern void        gtk_window_set_default_size(gpointer window, gint width, gint height);
extern void        gtk_window_set_resizable(gpointer window, gboolean resizable);
extern void        gtk_window_set_position(gpointer window, gint pos);
extern gboolean    gtk_window_is_active(gpointer window);
extern gpointer    gtk_box_new(gint orientation, gint spacing);
extern void        gtk_box_pack_start(gpointer box, gpointer child, gboolean expand, gboolean fill, guint padding);
extern void        gtk_box_set_homogeneous(gpointer box, gboolean homogeneous);
extern void        gtk_container_add(gpointer container, gpointer widget);
extern void        gtk_container_set_border_width(gpointer container, guint border_width);
extern gpointer    gtk_label_new(const char *str);
extern void        gtk_label_set_text(gpointer label, const char *str);
extern void        gtk_label_set_xalign(gpointer label, float xalign);
extern void        gtk_label_set_selectable(gpointer label, gboolean setting);
extern gpointer    gtk_button_new_with_label(const char *label);
extern void        gtk_button_set_label(gpointer button, const char *label);
extern gpointer    gtk_switch_new(void);
extern gboolean    gtk_switch_get_active(gpointer sw);
extern void        gtk_switch_set_active(gpointer sw, gboolean is_active);
extern gpointer    gtk_check_button_new_with_label(const char *label);
extern gboolean    gtk_toggle_button_get_active(gpointer tb);
extern gpointer    gtk_combo_box_text_new(void);
extern void        gtk_combo_box_text_append_text(gpointer cb, const char *text);
extern void        gtk_combo_box_text_remove_all(gpointer cb);
extern char       *gtk_combo_box_text_get_active_text(gpointer cb);
extern void        gtk_combo_box_set_active(gpointer cb, gint index);
extern gint        gtk_combo_box_get_active(gpointer cb);
extern gpointer    gtk_stack_new(void);
extern void        gtk_stack_add_titled(gpointer stack, gpointer child, const char *name, const char *title);
extern void        gtk_stack_set_transition_type(gpointer stack, gint transition);
extern const char *gtk_stack_get_visible_child_name(gpointer stack);
extern gpointer    gtk_stack_switcher_new(void);
extern void        gtk_stack_switcher_set_stack(gpointer switcher, gpointer stack);
extern gpointer    gtk_separator_new(gint orientation);
extern void        gtk_widget_set_sensitive(gpointer widget, gboolean sensitive);
extern void        gtk_widget_show_all(gpointer widget);
extern void        gtk_widget_destroy(gpointer widget);
extern void        gtk_widget_set_size_request(gpointer widget, gint width, gint height);
extern void        gtk_widget_set_margin_top(gpointer widget, gint margin);
extern void        gtk_widget_set_margin_bottom(gpointer widget, gint margin);
extern void        gtk_widget_set_valign(gpointer widget, gint align);
extern void        gtk_widget_set_hexpand(gpointer widget, gboolean expand);
extern void        gtk_widget_set_tooltip_text(gpointer widget, const char *text);
extern gpointer    gtk_widget_get_style_context(gpointer widget);
extern void        gtk_style_context_add_class(gpointer ctx, const char *class_name);
extern void        gtk_style_context_remove_class(gpointer ctx, const char *class_name);
extern void        gtk_style_context_add_provider_for_screen(gpointer screen, gpointer provider, guint priority);
extern gpointer    gtk_css_provider_new(void);
extern gboolean    gtk_css_provider_load_from_data(gpointer provider, const char *data, gssize length, gpointer *error);
extern gpointer    gdk_screen_get_default(void);
extern gpointer    gtk_file_chooser_dialog_new(const char *title, gpointer parent, gint action,
                                               const char *first_button_text, ...);
extern gint        gtk_dialog_run(gpointer dialog);
extern char       *gtk_file_chooser_get_filename(gpointer chooser);
extern gpointer    gtk_file_filter_new(void);
extern void        gtk_file_filter_set_name(gpointer filter, const char *name);
extern void        gtk_file_filter_add_pattern(gpointer filter, const char *pattern);
extern void        gtk_file_chooser_add_filter(gpointer chooser, gpointer filter);
extern gulong      g_signal_connect_data(gpointer instance, const char *sig, GCallback cb,
                                         gpointer data, gpointer destroy_data, gint flags);
extern guint       g_idle_add(GSourceFunc fn, gpointer data);
extern guint       g_timeout_add(guint interval, GSourceFunc fn, gpointer data);
extern gboolean    g_source_remove(guint tag);
extern void        g_free(gpointer mem);

#define g_signal_connect(inst, sig, cb, data) \
    g_signal_connect_data((inst), (sig), (GCallback)(cb), (data), NULL, 0)

/* ---------------- Dual Palette CSS: WCAG AA >= 4.5:1 & Fitts >= 44px ---------------- */

static const char *CSS_LIGHT =
    "window { background-color: #F5F5F7; color: #1D1D1F; font-family: 'Ubuntu', 'Inter', sans-serif; }\n"
    ".app-title { font-size: 18px; font-weight: 700; color: #1D1D1F; }\n"
    ".theme-btn { background-image: none; background-color: #E5E5EA; color: #1D1D1F; border: none; border-radius: 12px; padding: 0 14px; font-size: 13px; font-weight: 600; min-height: 44px; }\n"
    ".theme-btn:hover { background-color: #D1D1D6; }\n"
    ".hero-kicker { font-size: 11px; font-weight: 700; letter-spacing: 0.8px; color: #5C5C60; }\n"
    ".hero-ip { font-family: 'Ubuntu Mono', monospace; font-size: 32px; font-weight: 700; color: #1D1D1F; font-feature-settings: \"tnum\"; }\n"
    ".hero-meta { font-size: 13px; color: #5C5C60; font-feature-settings: \"tnum\"; }\n"
    ".pill-off { background-color: #E5E5EA; color: #1D1D1F; border-radius: 999px; padding: 5px 12px; font-size: 12px; font-weight: 600; }\n"
    ".pill-on  { background-color: #E3F5E8; color: #1B6E30; border-radius: 999px; padding: 5px 12px; font-size: 12px; font-weight: 700; }\n"
    ".pill-ks  { background-color: #E5F0FF; color: #004A9E; border-radius: 999px; padding: 5px 10px; font-size: 11px; font-weight: 700; }\n"
    ".surface { background-color: #FFFFFF; border: 1px solid #E5E5EA; border-radius: 14px; padding: 14px; }\n"
    ".hairline { background-color: #E5E5EA; min-height: 1px; }\n"
    ".sec-lbl { font-size: 13px; font-weight: 600; color: #1D1D1F; }\n"
    ".sub-lbl { font-size: 12px; color: #5C5C60; font-feature-settings: \"tnum\"; }\n"
    ".mono-lbl { font-family: 'Ubuntu Mono', monospace; font-size: 12px; color: #5C5C60; font-feature-settings: \"tnum\"; }\n"
    ".btn-primary { background-image: none; background-color: #0062CC; color: #FFFFFF; border: none; border-radius: 12px; font-size: 15px; font-weight: 700; min-height: 48px; padding: 0 18px; }\n"
    ".btn-primary:hover { background-color: #004FA3; }\n"
    ".btn-primary:disabled { background-color: #E5E5EA; color: #8E8E93; }\n"
    ".btn-danger { background-image: none; background-color: #C40014; color: #FFFFFF; border: none; border-radius: 12px; font-size: 15px; font-weight: 700; min-height: 48px; padding: 0 18px; }\n"
    ".btn-danger:hover { background-color: #9E0010; }\n"
    ".btn-secondary { background-image: none; background-color: #E5E5EA; color: #1D1D1F; border: none; border-radius: 10px; font-size: 13px; font-weight: 600; min-height: 44px; padding: 0 14px; }\n"
    ".btn-secondary:hover { background-color: #D8D8DF; }\n"
    ".btn-secondary:disabled { background-color: #EFEFF4; color: #8E8E93; }\n"
    "stackswitcher { background-color: #E5E5EA; border-radius: 12px; padding: 3px; }\n"
    "stackswitcher button { background-image: none; background-color: transparent; color: #3A3A3C; border: none; border-radius: 9px; font-size: 13px; font-weight: 600; min-height: 44px; box-shadow: none; }\n"
    "stackswitcher button:checked { background-color: #FFFFFF; color: #1D1D1F; }\n"
    "checkbutton { color: #1D1D1F; font-size: 13px; }\n"
    "combobox button { background-image: none; background-color: #F5F5F7; color: #1D1D1F; border: 1px solid #E5E5EA; border-radius: 10px; min-height: 44px; }\n"
    "switch { background-color: #D1D1D6; border-radius: 999px; border: none; }\n"
    "switch:checked { background-color: #248A3D; }\n"
    "switch slider { background-color: #FFFFFF; border-radius: 999px; }\n";

static const char *CSS_OLED =
    "window { background-color: #000000; color: #F5F5F7; font-family: 'Ubuntu', 'Inter', sans-serif; }\n"
    ".app-title { font-size: 18px; font-weight: 700; color: #F5F5F7; }\n"
    ".theme-btn { background-image: none; background-color: #2C2C2E; color: #F5F5F7; border: none; border-radius: 12px; padding: 0 14px; font-size: 13px; font-weight: 600; min-height: 44px; }\n"
    ".theme-btn:hover { background-color: #3A3A3C; }\n"
    ".hero-kicker { font-size: 11px; font-weight: 700; letter-spacing: 0.8px; color: #98989D; }\n"
    ".hero-ip { font-family: 'Ubuntu Mono', monospace; font-size: 32px; font-weight: 700; color: #F5F5F7; font-feature-settings: \"tnum\"; }\n"
    ".hero-meta { font-size: 13px; color: #98989D; font-feature-settings: \"tnum\"; }\n"
    ".pill-off { background-color: #2C2C2E; color: #F5F5F7; border-radius: 999px; padding: 5px 12px; font-size: 12px; font-weight: 600; }\n"
    ".pill-on  { background-color: #0D3319; color: #30D158; border-radius: 999px; padding: 5px 12px; font-size: 12px; font-weight: 700; }\n"
    ".pill-ks  { background-color: #0A2540; color: #7CC2FF; border-radius: 999px; padding: 5px 10px; font-size: 11px; font-weight: 700; }\n"
    ".surface { background-color: #1C1C1E; border: 1px solid #2C2C2E; border-radius: 14px; padding: 14px; }\n"
    ".hairline { background-color: #2C2C2E; min-height: 1px; }\n"
    ".sec-lbl { font-size: 13px; font-weight: 600; color: #F5F5F7; }\n"
    ".sub-lbl { font-size: 12px; color: #98989D; font-feature-settings: \"tnum\"; }\n"
    ".mono-lbl { font-family: 'Ubuntu Mono', monospace; font-size: 12px; color: #98989D; font-feature-settings: \"tnum\"; }\n"
    ".btn-primary { background-image: none; background-color: #409CFF; color: #000000; border: none; border-radius: 12px; font-size: 15px; font-weight: 700; min-height: 48px; padding: 0 18px; }\n"
    ".btn-primary:hover { background-color: #66B0FF; }\n"
    ".btn-primary:disabled { background-color: #2C2C2E; color: #636366; }\n"
    ".btn-danger { background-image: none; background-color: #C91D1A; color: #FFFFFF; border: none; border-radius: 12px; font-size: 15px; font-weight: 700; min-height: 48px; padding: 0 18px; }\n"
    ".btn-danger:hover { background-color: #A81613; }\n"
    ".btn-secondary { background-image: none; background-color: #2C2C2E; color: #F5F5F7; border: none; border-radius: 10px; font-size: 13px; font-weight: 600; min-height: 44px; padding: 0 14px; }\n"
    ".btn-secondary:hover { background-color: #3A3A3C; }\n"
    ".btn-secondary:disabled { background-color: #1C1C1E; color: #636366; }\n"
    "stackswitcher { background-color: #2C2C2E; border-radius: 12px; padding: 3px; }\n"
    "stackswitcher button { background-image: none; background-color: transparent; color: #B5B5BA; border: none; border-radius: 9px; font-size: 13px; font-weight: 600; min-height: 44px; box-shadow: none; }\n"
    "stackswitcher button:checked { background-color: #1C1C1E; color: #F5F5F7; }\n"
    "checkbutton { color: #F5F5F7; font-size: 13px; }\n"
    "combobox button { background-image: none; background-color: #2C2C2E; color: #F5F5F7; border: 1px solid #3A3A3C; border-radius: 10px; min-height: 44px; }\n"
    "switch { background-color: #3A3A3C; border-radius: 999px; border: none; }\n"
    "switch:checked { background-color: #30D158; }\n"
    "switch slider { background-color: #F5F5F7; border-radius: 999px; }\n";

/* ---------------- Presentation State ---------------- */

typedef struct {
    vpn_controller_t *ctrl;
    int               dark_mode;
    int               syncing_ui;
    gpointer          css_provider;
    guint             timer_id;

    int               auto_interval_sec;
    int               auto_countdown;

    gpointer win;
    gpointer btn_theme;
    gpointer lbl_pill_status;
    gpointer lbl_pill_ks;
    gpointer lbl_ip;
    gpointer lbl_meta;
    gpointer lbl_endpoint;
    gpointer lbl_traffic;
    gpointer lbl_footer;

    gpointer btn_primary;
    gpointer sw_killswitch;
    gpointer stack;

    /* Tab 1: Cloudflare WARP */
    gpointer btn_rotate;
    gpointer chk_auto;
    gpointer cmb_interval;
    gpointer chk_fresh_key;

    /* Tab 2: Custom WireGuard .conf */
    gpointer cmb_profiles;
    gpointer lbl_profile_info;
    gpointer btn_import;
    gpointer btn_delete_profile;
} ui_t;

static ui_t g_ui;
static const int INTERVAL_SECS[] = { 15, 30, 60, 120, 300 };

static void format_bytes(uint64_t b, char *out, size_t cap) {
    if (b >= 1024ULL * 1024ULL * 1024ULL)      snprintf(out, cap, "%.2f GB", (double)b / (1024.0 * 1024.0 * 1024.0));
    else if (b >= 1024ULL * 1024ULL)           snprintf(out, cap, "%.2f MB", (double)b / (1024.0 * 1024.0));
    else if (b >= 1024ULL)                     snprintf(out, cap, "%.1f KB", (double)b / 1024.0);
    else                                       snprintf(out, cap, "%llu B", (unsigned long long)b);
}

static void apply_theme(int dark) {
    /* Reuse single GtkCssProvider (zero GObject leaks) */
    if (!g_ui.css_provider) {
        g_ui.css_provider = gtk_css_provider_new();
        gtk_style_context_add_provider_for_screen(gdk_screen_get_default(), g_ui.css_provider,
                                                  GTK_STYLE_PROVIDER_PRIORITY_APPLICATION);
    }
    gtk_css_provider_load_from_data(g_ui.css_provider, dark ? CSS_OLED : CSS_LIGHT, -1, NULL);
    g_ui.dark_mode = dark;
    if (g_ui.btn_theme) {
        gtk_button_set_label(g_ui.btn_theme, dark ? "☀ Claro" : "☾ OLED");
    }
}

static void reload_profile_combo(const char *select_name) {
    if (!g_ui.ctrl) return;
    wg_profile_t list[FASTWARP_MAX_PROFILES];
    int n = ctrl_list_profiles(g_ui.ctrl, list, FASTWARP_MAX_PROFILES);

    gtk_combo_box_text_remove_all(g_ui.cmb_profiles);
    int select_idx = 0;
    for (int i = 0; i < n; i++) {
        gtk_combo_box_text_append_text(g_ui.cmb_profiles, list[i].name);
        if (select_name && strcmp(list[i].name, select_name) == 0) {
            select_idx = i;
        }
    }
    if (n > 0) {
        gtk_combo_box_set_active(g_ui.cmb_profiles, select_idx);
        char info[256];
        snprintf(info, sizeof(info), "Servidor: %s:%u  ·  DNS: %s  ·  MTU %u%s",
                 list[select_idx].endpoint_host,
                 (unsigned)list[select_idx].endpoint_port,
                 list[select_idx].dns1,
                 (unsigned)list[select_idx].mtu,
                 list[select_idx].preshared_key_b64[0] ? "  ·  PSK" : "");
        gtk_label_set_text(g_ui.lbl_profile_info, info);
        gtk_widget_set_sensitive(g_ui.btn_delete_profile, TRUE);
    } else {
        gtk_combo_box_text_append_text(g_ui.cmb_profiles, "Sin perfiles importados");
        gtk_combo_box_set_active(g_ui.cmb_profiles, 0);
        gtk_label_set_text(g_ui.lbl_profile_info, "Importa un .conf de Mullvad, IVPN, Proton o tu VPS.");
        gtk_widget_set_sensitive(g_ui.btn_delete_profile, FALSE);
    }
}

static gboolean ui_render_idle(gpointer unused) {
    (void)unused;
    if (!g_ui.ctrl) return FALSE;

    ctrl_snapshot_t s;
    ctrl_get_snapshot(g_ui.ctrl, &s);

    gpointer pill_ctx = gtk_widget_get_style_context(g_ui.lbl_pill_status);
    gpointer btn_ctx  = gtk_widget_get_style_context(g_ui.btn_primary);

    if (s.connected) {
        gtk_style_context_remove_class(pill_ctx, "pill-off");
        gtk_style_context_add_class(pill_ctx, "pill-on");
        char badge[96];
        snprintf(badge, sizeof(badge), "● Conectado · %s",
                 s.active_profile_name[0] ? s.active_profile_name : "WireGuard");
        gtk_label_set_text(g_ui.lbl_pill_status, badge);

        gtk_style_context_remove_class(btn_ctx, "btn-primary");
        gtk_style_context_add_class(btn_ctx, "btn-danger");
        gtk_button_set_label(g_ui.btn_primary, s.busy ? "Procesando..." : "Desconectar");
    } else {
        gtk_style_context_remove_class(pill_ctx, "pill-on");
        gtk_style_context_add_class(pill_ctx, "pill-off");
        gtk_label_set_text(g_ui.lbl_pill_status, "● Desconectado");

        gtk_style_context_remove_class(btn_ctx, "btn-danger");
        gtk_style_context_add_class(btn_ctx, "btn-primary");
        gtk_button_set_label(g_ui.btn_primary, s.busy ? "Conectando..." : "Conectar VPN");
    }

    gtk_label_set_text(g_ui.lbl_pill_ks,
                       s.killswitch_kernel_active ? "Kill-Switch: Activo" : "Kill-Switch: En espera");

    g_ui.syncing_ui = 1;
    if ((gtk_switch_get_active(g_ui.sw_killswitch) ? 1 : 0) != s.killswitch_enabled) {
        gtk_switch_set_active(g_ui.sw_killswitch, s.killswitch_enabled ? TRUE : FALSE);
    }
    g_ui.syncing_ui = 0;

    gtk_label_set_text(g_ui.lbl_ip, s.public_ip[0] ? s.public_ip : "Consultando IP...");

    char meta[160];
    if (s.public_ip[0]) {
        snprintf(meta, sizeof(meta), "Nodo %s  ·  País %s  ·  WARP %s",
                 s.colo[0] ? s.colo : "-",
                 s.loc[0] ? s.loc : "-",
                 s.warp_mode[0] ? s.warp_mode : "off");
    } else {
        snprintf(meta, sizeof(meta), "Comprobando salida de red...");
    }
    gtk_label_set_text(g_ui.lbl_meta, meta);

    char ep_line[160];
    if (s.connected && s.endpoint_ip[0]) {
        if (s.active_mode == VPN_MODE_WARP) {
            snprintf(ep_line, sizeof(ep_line), "Endpoint %s:%u  ·  Clave #%d/%d",
                     s.endpoint_ip, (unsigned)s.endpoint_port, s.id_current + 1, s.id_count);
        } else {
            snprintf(ep_line, sizeof(ep_line), "Endpoint %s:%u  ·  Perfil %s",
                     s.endpoint_ip, (unsigned)s.endpoint_port, s.active_profile_name);
        }
    } else {
        snprintf(ep_line, sizeof(ep_line), "Interfaz wgpulse0 inactiva  ·  Pool WARP: %d claves", s.id_count);
    }
    gtk_label_set_text(g_ui.lbl_endpoint, ep_line);

    char rx_s[32], tx_s[32], tr_line[160];
    format_bytes(s.rx_bytes, rx_s, sizeof(rx_s));
    format_bytes(s.tx_bytes, tx_s, sizeof(tx_s));
    if (s.connected) {
        if (s.handshake_sec > 0) {
            long age = (long)(time(NULL) - s.handshake_sec);
            if (age < 0) age = 0;
            snprintf(tr_line, sizeof(tr_line), "↓ %s   ↑ %s   ·   Handshake hace %lds", rx_s, tx_s, age);
        } else {
            snprintf(tr_line, sizeof(tr_line), "↓ %s   ↑ %s   ·   Negociando handshake...", rx_s, tx_s);
        }
    } else {
        snprintf(tr_line, sizeof(tr_line), "Tráfico del túnel: 0 B   ·   DNS del sistema");
    }
    gtk_label_set_text(g_ui.lbl_traffic, tr_line);
    gtk_label_set_text(g_ui.lbl_footer, s.status_msg);

    gtk_widget_set_sensitive(g_ui.btn_primary, !s.busy);
    gtk_widget_set_sensitive(g_ui.sw_killswitch, !s.busy);
    gtk_widget_set_sensitive(g_ui.btn_rotate, s.connected && !s.busy && s.active_mode == VPN_MODE_WARP);
    return FALSE;
}

static void on_ctrl_changed(void *user_data) {
    (void)user_data;
    g_idle_add(ui_render_idle, NULL);
}

/* ---------------- Event Handlers ---------------- */

static void on_theme_clicked(gpointer w, gpointer d) {
    (void)w; (void)d;
    int next = !g_ui.dark_mode;
    apply_theme(next);
    ctrl_save_dark_mode(next);
}

static void on_primary_clicked(gpointer w, gpointer d) {
    (void)w; (void)d;
    if (!g_ui.ctrl) return;
    ctrl_snapshot_t s;
    ctrl_get_snapshot(g_ui.ctrl, &s);
    if (s.busy) return;

    if (s.connected) {
        ctrl_disconnect_async(g_ui.ctrl);
        return;
    }

    int ks = gtk_switch_get_active(g_ui.sw_killswitch) ? 1 : 0;
    const char *tab = gtk_stack_get_visible_child_name(g_ui.stack);
    if (tab && strcmp(tab, "custom") == 0) {
        char *pname = gtk_combo_box_text_get_active_text(g_ui.cmb_profiles);
        if (pname) {
            ctrl_connect_profile_async(g_ui.ctrl, pname, ks);
            g_free(pname);
        }
    } else {
        ctrl_connect_warp_async(g_ui.ctrl, ks);
    }
}

static void on_rotate_clicked(gpointer w, gpointer d) {
    (void)w; (void)d;
    if (!g_ui.ctrl) return;
    int fresh = gtk_toggle_button_get_active(g_ui.chk_fresh_key) ? 1 : 0;
    int ks    = gtk_switch_get_active(g_ui.sw_killswitch) ? 1 : 0;
    ctrl_rotate_warp_async(g_ui.ctrl, fresh, ks);
}

static gboolean on_killswitch_state_set(gpointer sw, gboolean state, gpointer d) {
    (void)sw; (void)d;
    if (g_ui.syncing_ui || !g_ui.ctrl) return FALSE;
    ctrl_set_killswitch_async(g_ui.ctrl, state ? 1 : 0);
    return FALSE;
}

static void on_profile_changed(gpointer cb, gpointer d) {
    (void)d;
    if (!g_ui.ctrl) return;
    char *pname = gtk_combo_box_text_get_active_text(cb);
    if (!pname) return;

    wg_profile_t list[FASTWARP_MAX_PROFILES];
    int n = ctrl_list_profiles(g_ui.ctrl, list, FASTWARP_MAX_PROFILES);
    for (int i = 0; i < n; i++) {
        if (strcmp(list[i].name, pname) == 0) {
            char info[256];
            snprintf(info, sizeof(info), "Servidor: %s:%u  ·  DNS: %s  ·  MTU %u%s",
                     list[i].endpoint_host,
                     (unsigned)list[i].endpoint_port,
                     list[i].dns1,
                     (unsigned)list[i].mtu,
                     list[i].preshared_key_b64[0] ? "  ·  PSK" : "");
            gtk_label_set_text(g_ui.lbl_profile_info, info);
            break;
        }
    }
    g_free(pname);
}

static void on_import_clicked(gpointer w, gpointer d) {
    (void)w; (void)d;
    if (!g_ui.ctrl) return;
    gpointer dlg = gtk_file_chooser_dialog_new(
        "Importar perfil WireGuard (.conf)", g_ui.win, GTK_FILE_CHOOSER_ACTION_OPEN,
        "Cancelar", GTK_RESPONSE_CANCEL,
        "Importar", GTK_RESPONSE_ACCEPT,
        NULL);

    gpointer flt = gtk_file_filter_new();
    gtk_file_filter_set_name(flt, "Perfiles WireGuard (*.conf)");
    gtk_file_filter_add_pattern(flt, "*.conf");
    gtk_file_chooser_add_filter(dlg, flt);

    if (gtk_dialog_run(dlg) == GTK_RESPONSE_ACCEPT) {
        char *path = gtk_file_chooser_get_filename(dlg);
        if (path) {
            char name[64] = {0}, err[256] = {0};
            if (ctrl_import_profile(g_ui.ctrl, path, name, err, sizeof(err)) == 0) {
                reload_profile_combo(name);
            } else {
                gtk_label_set_text(g_ui.lbl_footer, err);
            }
            g_free(path);
        }
    }
    gtk_widget_destroy(dlg);
}

static void on_delete_profile_clicked(gpointer w, gpointer d) {
    (void)w; (void)d;
    if (!g_ui.ctrl) return;
    char *pname = gtk_combo_box_text_get_active_text(g_ui.cmb_profiles);
    if (!pname) return;
    if (ctrl_delete_profile(g_ui.ctrl, pname) == 0) {
        reload_profile_combo(NULL);
    }
    g_free(pname);
}

static gboolean on_periodic_tick(gpointer d) {
    (void)d;
    if (!g_ui.ctrl) return FALSE;
    ctrl_snapshot_t s;
    ctrl_get_snapshot(g_ui.ctrl, &s);

    /* Non-blocking stats poll only while connected and focused */
    if (s.connected && !s.busy && gtk_window_is_active(g_ui.win)) {
        ctrl_poll_stats_async(g_ui.ctrl);
    }

    if (s.connected && !s.busy && s.active_mode == VPN_MODE_WARP &&
        gtk_toggle_button_get_active(g_ui.chk_auto)) {
        gint idx = gtk_combo_box_get_active(g_ui.cmb_interval);
        if (idx < 0 || idx >= 5) idx = 1;
        int interval = INTERVAL_SECS[idx];
        if (g_ui.auto_interval_sec != interval) {
            g_ui.auto_interval_sec = interval;
            g_ui.auto_countdown = interval;
        }
        g_ui.auto_countdown -= 2;
        if (g_ui.auto_countdown <= 0) {
            g_ui.auto_countdown = interval;
            int fresh = gtk_toggle_button_get_active(g_ui.chk_fresh_key) ? 1 : 0;
            int ks    = gtk_switch_get_active(g_ui.sw_killswitch) ? 1 : 0;
            ctrl_rotate_warp_async(g_ui.ctrl, fresh, ks);
        }
    } else {
        g_ui.auto_countdown = g_ui.auto_interval_sec > 0 ? g_ui.auto_interval_sec : 30;
    }
    return TRUE;
}

static void on_window_destroy(gpointer w, gpointer d) {
    (void)w; (void)d;
    if (g_ui.timer_id) {
        g_source_remove(g_ui.timer_id);
        g_ui.timer_id = 0;
    }
    vpn_controller_t *ctrl = g_ui.ctrl;
    g_ui.ctrl = NULL;
    if (ctrl) ctrl_destroy(ctrl);
    gtk_main_quit();
}

/* ---------------- Main Window Construction ---------------- */

int run_gui(int argc, char **argv, const char *self_exe) {
    memset(&g_ui, 0, sizeof(g_ui));
    g_ui.auto_interval_sec = 30;
    g_ui.auto_countdown = 30;
    g_ui.ctrl = ctrl_create(self_exe, on_ctrl_changed, NULL);
    if (!g_ui.ctrl) return 1;

    gtk_init(&argc, &argv);

    g_ui.win = gtk_window_new(GTK_WINDOW_TOPLEVEL);
    gtk_window_set_title(g_ui.win, "WirePulse");
    gtk_window_set_default_size(g_ui.win, 464, 580);
    gtk_window_set_resizable(g_ui.win, FALSE);
    gtk_window_set_position(g_ui.win, GTK_WIN_POS_CENTER);
    g_signal_connect(g_ui.win, "destroy", on_window_destroy, NULL);

    gpointer root = gtk_box_new(GTK_ORIENTATION_VERTICAL, 14);
    gtk_container_set_border_width(root, 20);
    gtk_container_add(g_ui.win, root);

    /* Top header bar: Title + Light/OLED toggle */
    gpointer topbar = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    gtk_box_pack_start(root, topbar, FALSE, FALSE, 0);

    gpointer lbl_title = gtk_label_new("WirePulse");
    gtk_label_set_xalign(lbl_title, 0.0f);
    gtk_widget_set_hexpand(lbl_title, TRUE);
    gtk_style_context_add_class(gtk_widget_get_style_context(lbl_title), "app-title");
    gtk_box_pack_start(topbar, lbl_title, TRUE, TRUE, 0);

    g_ui.btn_theme = gtk_button_new_with_label("☾ OLED");
    gtk_widget_set_size_request(g_ui.btn_theme, -1, 44);
    gtk_widget_set_tooltip_text(g_ui.btn_theme, "Alternar entre Tema Claro y Oscuro OLED Puro");
    gtk_style_context_add_class(gtk_widget_get_style_context(g_ui.btn_theme), "theme-btn");
    g_signal_connect(g_ui.btn_theme, "clicked", on_theme_clicked, NULL);
    gtk_box_pack_start(topbar, g_ui.btn_theme, FALSE, FALSE, 0);

    /* Hero section directly on canvas (Anti-Overboxing) */
    gpointer pill_row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    gtk_box_pack_start(root, pill_row, FALSE, FALSE, 0);

    g_ui.lbl_pill_status = gtk_label_new("● Desconectado");
    gtk_style_context_add_class(gtk_widget_get_style_context(g_ui.lbl_pill_status), "pill-off");
    gtk_box_pack_start(pill_row, g_ui.lbl_pill_status, FALSE, FALSE, 0);

    g_ui.lbl_pill_ks = gtk_label_new("Kill-Switch: En espera");
    gtk_widget_set_tooltip_text(g_ui.lbl_pill_ks, "Firewall nftables del kernel contra fugas de IP");
    gtk_style_context_add_class(gtk_widget_get_style_context(g_ui.lbl_pill_ks), "pill-ks");
    gtk_box_pack_start(pill_row, g_ui.lbl_pill_ks, FALSE, FALSE, 0);

    gpointer hero_box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 4);
    gtk_widget_set_margin_top(hero_box, 4);
    gtk_widget_set_margin_bottom(hero_box, 4);
    gtk_box_pack_start(root, hero_box, FALSE, FALSE, 0);

    gpointer lbl_kicker = gtk_label_new("IP PÚBLICA DE SALIDA");
    gtk_label_set_xalign(lbl_kicker, 0.0f);
    gtk_style_context_add_class(gtk_widget_get_style_context(lbl_kicker), "hero-kicker");
    gtk_box_pack_start(hero_box, lbl_kicker, FALSE, FALSE, 0);

    g_ui.lbl_ip = gtk_label_new("Consultando IP...");
    gtk_label_set_xalign(g_ui.lbl_ip, 0.0f);
    gtk_label_set_selectable(g_ui.lbl_ip, TRUE);
    gtk_style_context_add_class(gtk_widget_get_style_context(g_ui.lbl_ip), "hero-ip");
    gtk_box_pack_start(hero_box, g_ui.lbl_ip, FALSE, FALSE, 0);

    g_ui.lbl_meta = gtk_label_new("Verificando conexión...");
    gtk_label_set_xalign(g_ui.lbl_meta, 0.0f);
    gtk_style_context_add_class(gtk_widget_get_style_context(g_ui.lbl_meta), "hero-meta");
    gtk_box_pack_start(hero_box, g_ui.lbl_meta, FALSE, FALSE, 0);

    /* Primary CTA (Hick's Law + Fitts >= 48px) */
    g_ui.btn_primary = gtk_button_new_with_label("Conectar VPN");
    gtk_widget_set_size_request(g_ui.btn_primary, -1, 48);
    gtk_widget_set_tooltip_text(g_ui.btn_primary, "Activa o detiene el túnel WireGuard nativo del kernel");
    gtk_style_context_add_class(gtk_widget_get_style_context(g_ui.btn_primary), "btn-primary");
    g_signal_connect(g_ui.btn_primary, "clicked", on_primary_clicked, NULL);
    gtk_box_pack_start(root, g_ui.btn_primary, FALSE, FALSE, 2);

    /* Single clean Surface container */
    gpointer surface = gtk_box_new(GTK_ORIENTATION_VERTICAL, 12);
    gtk_style_context_add_class(gtk_widget_get_style_context(surface), "surface");
    gtk_box_pack_start(root, surface, TRUE, TRUE, 0);

    /* Segmented 2-tab selector: WARP Rápido | Perfil .conf */
    g_ui.stack = gtk_stack_new();
    gtk_stack_set_transition_type(g_ui.stack, GTK_STACK_TRANSITION_TYPE_CROSSFADE);

    gpointer switcher = gtk_stack_switcher_new();
    gtk_stack_switcher_set_stack(switcher, g_ui.stack);
    gtk_box_set_homogeneous(switcher, TRUE);
    gtk_box_pack_start(surface, switcher, FALSE, FALSE, 0);

    /* --- Tab 1: WARP Rápido --- */
    gpointer tab_warp = gtk_box_new(GTK_ORIENTATION_VERTICAL, 10);
    gtk_stack_add_titled(g_ui.stack, tab_warp, "warp", "WARP Rápido");

    g_ui.btn_rotate = gtk_button_new_with_label("Rotar IP / Endpoint ahora");
    gtk_widget_set_size_request(g_ui.btn_rotate, -1, 44);
    gtk_widget_set_sensitive(g_ui.btn_rotate, FALSE);
    gtk_widget_set_tooltip_text(g_ui.btn_rotate, "Cambia al instante endpoint UDP y clave en el kernel vía Netlink");
    gtk_style_context_add_class(gtk_widget_get_style_context(g_ui.btn_rotate), "btn-secondary");
    g_signal_connect(g_ui.btn_rotate, "clicked", on_rotate_clicked, NULL);
    gtk_box_pack_start(tab_warp, g_ui.btn_rotate, FALSE, FALSE, 0);

    gpointer auto_row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 10);
    gtk_box_pack_start(tab_warp, auto_row, FALSE, FALSE, 0);

    g_ui.chk_auto = gtk_check_button_new_with_label("Auto-rotar cada");
    gtk_widget_set_tooltip_text(g_ui.chk_auto, "Rota automáticamente el endpoint WARP según el intervalo elegido");
    gtk_box_pack_start(auto_row, g_ui.chk_auto, FALSE, FALSE, 0);

    g_ui.cmb_interval = gtk_combo_box_text_new();
    gtk_combo_box_text_append_text(g_ui.cmb_interval, "15 seg");
    gtk_combo_box_text_append_text(g_ui.cmb_interval, "30 seg");
    gtk_combo_box_text_append_text(g_ui.cmb_interval, "60 seg");
    gtk_combo_box_text_append_text(g_ui.cmb_interval, "2 min");
    gtk_combo_box_text_append_text(g_ui.cmb_interval, "5 min");
    gtk_combo_box_set_active(g_ui.cmb_interval, 1);
    gtk_box_pack_start(auto_row, g_ui.cmb_interval, TRUE, TRUE, 0);

    g_ui.chk_fresh_key = gtk_check_button_new_with_label("Registrar clave X25519 nueva al rotar");
    gtk_widget_set_tooltip_text(g_ui.chk_fresh_key, "Crea una identidad anónima nueva en Cloudflare al rotar");
    gtk_box_pack_start(tab_warp, g_ui.chk_fresh_key, FALSE, FALSE, 0);

    /* --- Tab 2: Perfil .conf (Mullvad / IVPN / VPS) --- */
    gpointer tab_custom = gtk_box_new(GTK_ORIENTATION_VERTICAL, 10);
    gtk_stack_add_titled(g_ui.stack, tab_custom, "custom", "Perfil .conf");

    g_ui.cmb_profiles = gtk_combo_box_text_new();
    g_signal_connect(g_ui.cmb_profiles, "changed", on_profile_changed, NULL);
    gtk_box_pack_start(tab_custom, g_ui.cmb_profiles, FALSE, FALSE, 0);

    g_ui.lbl_profile_info = gtk_label_new("Importa un .conf de Mullvad, IVPN, Proton o tu VPS.");
    gtk_label_set_xalign(g_ui.lbl_profile_info, 0.0f);
    gtk_style_context_add_class(gtk_widget_get_style_context(g_ui.lbl_profile_info), "sub-lbl");
    gtk_box_pack_start(tab_custom, g_ui.lbl_profile_info, FALSE, FALSE, 0);

    gpointer prof_btns = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    gtk_box_set_homogeneous(prof_btns, TRUE);
    gtk_box_pack_start(tab_custom, prof_btns, FALSE, FALSE, 0);

    g_ui.btn_import = gtk_button_new_with_label("Importar .conf");
    gtk_widget_set_size_request(g_ui.btn_import, -1, 44);
    gtk_widget_set_tooltip_text(g_ui.btn_import, "Importa un archivo WireGuard .conf (soporta PresharedKey y DNS propio)");
    gtk_style_context_add_class(gtk_widget_get_style_context(g_ui.btn_import), "btn-secondary");
    g_signal_connect(g_ui.btn_import, "clicked", on_import_clicked, NULL);
    gtk_box_pack_start(prof_btns, g_ui.btn_import, TRUE, TRUE, 0);

    g_ui.btn_delete_profile = gtk_button_new_with_label("Eliminar perfil");
    gtk_widget_set_size_request(g_ui.btn_delete_profile, -1, 44);
    gtk_widget_set_tooltip_text(g_ui.btn_delete_profile, "Borra de forma segura el perfil seleccionado");
    gtk_style_context_add_class(gtk_widget_get_style_context(g_ui.btn_delete_profile), "btn-secondary");
    g_signal_connect(g_ui.btn_delete_profile, "clicked", on_delete_profile_clicked, NULL);
    gtk_box_pack_start(prof_btns, g_ui.btn_delete_profile, TRUE, TRUE, 0);

    gtk_box_pack_start(surface, g_ui.stack, FALSE, FALSE, 2);

    /* Hairline divider */
    gpointer sep1 = gtk_separator_new(GTK_ORIENTATION_HORIZONTAL);
    gtk_style_context_add_class(gtk_widget_get_style_context(sep1), "hairline");
    gtk_box_pack_start(surface, sep1, FALSE, FALSE, 0);

    /* Strict nftables Kill-Switch row */
    gpointer ks_row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 10);
    gtk_box_pack_start(surface, ks_row, FALSE, FALSE, 0);

    gpointer ks_txt = gtk_box_new(GTK_ORIENTATION_VERTICAL, 2);
    gtk_widget_set_hexpand(ks_txt, TRUE);
    gtk_box_pack_start(ks_row, ks_txt, TRUE, TRUE, 0);

    gpointer lbl_ks_t = gtk_label_new("Kill-Switch Estricto (nftables)");
    gtk_label_set_xalign(lbl_ks_t, 0.0f);
    gtk_style_context_add_class(gtk_widget_get_style_context(lbl_ks_t), "sec-lbl");
    gtk_box_pack_start(ks_txt, lbl_ks_t, FALSE, FALSE, 0);

    gpointer lbl_ks_sub = gtk_label_new("Bloquea todo tráfico externo fuera del túnel");
    gtk_label_set_xalign(lbl_ks_sub, 0.0f);
    gtk_style_context_add_class(gtk_widget_get_style_context(lbl_ks_sub), "sub-lbl");
    gtk_box_pack_start(ks_txt, lbl_ks_sub, FALSE, FALSE, 0);

    g_ui.sw_killswitch = gtk_switch_new();
    gtk_switch_set_active(g_ui.sw_killswitch, TRUE);
    gtk_widget_set_valign(g_ui.sw_killswitch, GTK_ALIGN_CENTER);
    gtk_widget_set_tooltip_text(g_ui.sw_killswitch,
                                "Aplica tabla nftables 'inet wirepulse_killswitch' (policy drop) mientras el túnel esté conectado");
    g_signal_connect(g_ui.sw_killswitch, "state-set", on_killswitch_state_set, NULL);
    gtk_box_pack_start(ks_row, g_ui.sw_killswitch, FALSE, FALSE, 0);

    /* Hairline divider */
    gpointer sep2 = gtk_separator_new(GTK_ORIENTATION_HORIZONTAL);
    gtk_style_context_add_class(gtk_widget_get_style_context(sep2), "hairline");
    gtk_box_pack_start(surface, sep2, FALSE, FALSE, 0);

    /* Compact kernel telemetry footer inside surface */
    g_ui.lbl_endpoint = gtk_label_new("Interfaz wgpulse0 inactiva");
    gtk_label_set_xalign(g_ui.lbl_endpoint, 0.0f);
    gtk_style_context_add_class(gtk_widget_get_style_context(g_ui.lbl_endpoint), "mono-lbl");
    gtk_box_pack_start(surface, g_ui.lbl_endpoint, FALSE, FALSE, 0);

    g_ui.lbl_traffic = gtk_label_new("Tráfico del túnel: 0 B   ·   DNS del sistema");
    gtk_label_set_xalign(g_ui.lbl_traffic, 0.0f);
    gtk_style_context_add_class(gtk_widget_get_style_context(g_ui.lbl_traffic), "mono-lbl");
    gtk_box_pack_start(surface, g_ui.lbl_traffic, FALSE, FALSE, 0);

    /* Status line directly on canvas */
    g_ui.lbl_footer = gtk_label_new("Listo · WireGuard nativo en el kernel");
    gtk_label_set_xalign(g_ui.lbl_footer, 0.0f);
    gtk_style_context_add_class(gtk_widget_get_style_context(g_ui.lbl_footer), "sub-lbl");
    gtk_box_pack_start(root, g_ui.lbl_footer, FALSE, FALSE, 0);

    apply_theme(ctrl_load_dark_mode());
    reload_profile_combo(NULL);
    ui_render_idle(NULL);

    gtk_widget_show_all(g_ui.win);
    ctrl_fetch_initial_ip_async(g_ui.ctrl);
    g_ui.timer_id = g_timeout_add(2000, on_periodic_tick, NULL);

    gtk_main();
    return 0;
}
