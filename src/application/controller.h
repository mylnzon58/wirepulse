#ifndef CONTROLLER_H
#define CONTROLLER_H

#include "../domain/vpn_types.h"

typedef void (*ctrl_notify_cb)(void *user_data);

typedef struct {
    int             connected;
    int             busy;
    vpn_mode_t      active_mode;
    int             killswitch_enabled;
    int             killswitch_kernel_active;

    char            active_profile_name[64];
    char            endpoint_ip[64];
    uint16_t        endpoint_port;
    char            public_ip[64];
    char            colo[32];
    char            loc[16];
    char            warp_mode[16];
    uint64_t        rx_bytes;
    uint64_t        tx_bytes;
    int64_t         handshake_sec;
    int             id_current;
    int             id_count;
    int             profile_count;
    char            status_msg[256];
} ctrl_snapshot_t;

typedef struct vpn_controller vpn_controller_t;

vpn_controller_t *ctrl_create(const char *self_exe, ctrl_notify_cb on_change, void *user_data);
void              ctrl_destroy(vpn_controller_t *c);

void ctrl_get_snapshot(vpn_controller_t *c, ctrl_snapshot_t *out);
int  ctrl_list_profiles(vpn_controller_t *c, wg_profile_t *out, int max_count);

/* Theme preference (abstracted behind application layer) */
int  ctrl_load_dark_mode(void);
void ctrl_save_dark_mode(int dark);

/* Async non-blocking use cases processed by persistent controller actor thread */
void ctrl_fetch_initial_ip_async(vpn_controller_t *c);
void ctrl_connect_warp_async(vpn_controller_t *c, int killswitch);
void ctrl_connect_profile_async(vpn_controller_t *c, const char *profile_name, int killswitch);
void ctrl_rotate_warp_async(vpn_controller_t *c, int want_fresh_key, int killswitch);
void ctrl_disconnect_async(vpn_controller_t *c);
void ctrl_set_killswitch_async(vpn_controller_t *c, int enable);
void ctrl_poll_stats_async(vpn_controller_t *c);

/* Fast synchronous store actions */
int  ctrl_import_profile(vpn_controller_t *c, const char *filepath, char *imported_name, char *errbuf, size_t errlen);
int  ctrl_delete_profile(vpn_controller_t *c, const char *profile_name);

/* Shared synchronous CLI use cases (DRY: single source of truth for tunnel specs) */
int  ctrl_cli_connect_warp(int is_rotate);
int  ctrl_cli_connect_profile(const char *name);

#endif /* CONTROLLER_H */
