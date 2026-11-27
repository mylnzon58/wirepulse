#define _GNU_SOURCE
#include "controller.h"
#include "../domain/wg_profile.h"
#include "../infrastructure/ui_prefs.h"
#include "../infrastructure/warp_api.h"
#include "../infrastructure/wg_netlink.h"

#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#define JOB_QUEUE_CAP 16

typedef enum {
    JOB_INITIAL_IP = 1,
    JOB_CONNECT_WARP,
    JOB_CONNECT_PROFILE,
    JOB_ROTATE_WARP,
    JOB_DISCONNECT,
    JOB_KILLSWITCH,
    JOB_POLL_STATS
} job_kind_t;

typedef struct {
    job_kind_t kind;
    char       profile_name[64];
    int        want_fresh_key;
    int        killswitch;
} ctrl_job_t;

struct vpn_controller {
    char            self_exe[512];
    ctrl_notify_cb  on_change;
    void           *user_data;

    pthread_mutex_t lock;
    pthread_cond_t  cond;
    pthread_t       actor_thread;
    int             actor_started;
    int             shutting_down;

    ctrl_job_t      queue[JOB_QUEUE_CAP];
    int             q_head;
    int             q_tail;
    int             q_count;

    /* Owned exclusively by the persistent actor_thread (matches PR_SET_PDEATHSIG TID!) */
    pid_t           worker_pid;
    int             worker_in_fd;
    FILE           *worker_out;

    warp_identity_t identities[FASTWARP_MAX_IDENTITIES];
    int             id_count;
    int             id_current;

    wg_profile_t    profiles[FASTWARP_MAX_PROFILES];
    int             profile_count;

    ctrl_snapshot_t state;
};

static void notify_ui(vpn_controller_t *c) {
    pthread_mutex_lock(&c->lock);
    int down = c->shutting_down;
    ctrl_notify_cb cb = c->on_change;
    void *ud = c->user_data;
    pthread_mutex_unlock(&c->lock);
    if (!down && cb) cb(ud);
}

/* ---------------- Privileged Worker IPC (runs ONLY on persistent actor_thread) ---------------- */

static void stop_worker(vpn_controller_t *c) {
    if (c->worker_in_fd >= 0) {
        const char *q = "QUIT\n";
        ssize_t unused = write(c->worker_in_fd, q, strlen(q));
        (void)unused;
        close(c->worker_in_fd);
        c->worker_in_fd = -1;
    }
    if (c->worker_out) {
        fclose(c->worker_out);
        c->worker_out = NULL;
    }
    if (c->worker_pid > 0) {
        waitpid(c->worker_pid, NULL, 0);
        c->worker_pid = -1;
    }
}

static int ensure_worker(vpn_controller_t *c, char *errbuf, size_t errlen) {
    if (c->worker_pid > 0 && c->worker_in_fd >= 0 && c->worker_out) {
        int st = 0;
        if (waitpid(c->worker_pid, &st, WNOHANG) == 0) return 0;
        stop_worker(c);
    }

    int p_in[2] = { -1, -1 };
    int p_out[2] = { -1, -1 };
    if (pipe2(p_in, O_CLOEXEC) < 0) {
        snprintf(errbuf, errlen, "Error creando canal IPC");
        return -1;
    }
    if (pipe2(p_out, O_CLOEXEC) < 0) {
        close(p_in[0]); close(p_in[1]);
        snprintf(errbuf, errlen, "Error creando canal IPC");
        return -1;
    }

    pid_t pid = fork();
    if (pid < 0) {
        close(p_in[0]); close(p_in[1]);
        close(p_out[0]); close(p_out[1]);
        snprintf(errbuf, errlen, "Error en fork()");
        return -1;
    }

    if (pid == 0) {
        /* dup2 clears O_CLOEXEC on STDIN_FILENO / STDOUT_FILENO while original FDs auto-close */
        dup2(p_in[0], STDIN_FILENO);
        dup2(p_out[1], STDOUT_FILENO);
        close(p_in[0]); close(p_in[1]);
        close(p_out[0]); close(p_out[1]);

        if (geteuid() == 0) {
            char *argv[] = { c->self_exe, "--worker", NULL };
            execv(c->self_exe, argv);
        } else {
            char *argv[] = { "/usr/bin/pkexec", c->self_exe, "--worker", NULL };
            execv("/usr/bin/pkexec", argv);
        }
        _exit(127);
    }

    close(p_in[0]);
    close(p_out[1]);

    FILE *out_f = fdopen(p_out[0], "r");
    if (!out_f) {
        close(p_in[1]);
        close(p_out[0]);
        kill(pid, SIGTERM);
        waitpid(pid, NULL, 0);
        snprintf(errbuf, errlen, "Error abriendo lectura IPC");
        return -1;
    }

    char line[256];
    if (!fgets(line, sizeof(line), out_f) || strncmp(line, "READY", 5) != 0) {
        fclose(out_f);
        close(p_in[1]);
        waitpid(pid, NULL, 0);
        snprintf(errbuf, errlen, "Autenticación cancelada");
        return -1;
    }

    c->worker_pid = pid;
    c->worker_in_fd = p_in[1];
    c->worker_out = out_f;
    return 0;
}

static int worker_cmd(vpn_controller_t *c, const char *cmd, char *reply, size_t rcap) {
    if (c->worker_in_fd < 0 || !c->worker_out) {
        snprintf(reply, rcap, "ERR Worker inactivo");
        return -1;
    }
    size_t len = strlen(cmd);
    if (write(c->worker_in_fd, cmd, len) != (ssize_t)len) {
        stop_worker(c);
        snprintf(reply, rcap, "ERR Canal IPC interrumpido");
        return -1;
    }
    if (!fgets(reply, (int)rcap, c->worker_out)) {
        stop_worker(c);
        snprintf(reply, rcap, "ERR Worker cerrado");
        return -1;
    }
    reply[strcspn(reply, "\r\n")] = '\0';
    return (strncmp(reply, "OK", 2) == 0) ? 0 : -1;
}

static void refresh_trace(vpn_controller_t *c) {
    warp_trace_t tr;
    if (warp_fetch_trace(&tr, 4) == 0) {
        pthread_mutex_lock(&c->lock);
        snprintf(c->state.public_ip, sizeof(c->state.public_ip), "%s", tr.ip);
        snprintf(c->state.colo, sizeof(c->state.colo), "%s", tr.colo);
        snprintf(c->state.loc, sizeof(c->state.loc), "%s", tr.loc);
        snprintf(c->state.warp_mode, sizeof(c->state.warp_mode), "%s", tr.warp);
        pthread_mutex_unlock(&c->lock);
    }
}

/* ---------------- Actor Job Implementations ---------------- */

static void exec_connect(vpn_controller_t *c, const ctrl_job_t *j) {
    char err[256] = {0}, reply[256] = {0}, cmd[700] = {0};
    char ep_ip[64] = {0}, chosen_profile[64] = {0};
    uint16_t ep_port = 0;
    int chosen_id = 0;
    vpn_mode_t mode = (j->kind == JOB_CONNECT_PROFILE) ? VPN_MODE_CUSTOM : VPN_MODE_WARP;

    pthread_mutex_lock(&c->lock);
    c->state.busy = 1;
    c->state.killswitch_enabled = j->killswitch ? 1 : 0;
    snprintf(c->state.status_msg, sizeof(c->state.status_msg),
             "Iniciando túnel en kernel (autenticación pkexec)...");
    pthread_mutex_unlock(&c->lock);
    notify_ui(c);

    if (mode == VPN_MODE_WARP) {
        pthread_mutex_lock(&c->lock);
        int id_cnt = c->id_count;
        pthread_mutex_unlock(&c->lock);

        if (id_cnt == 0) {
            warp_identity_t fresh;
            if (warp_register_new_identity(&fresh, err, sizeof(err)) < 0) {
                pthread_mutex_lock(&c->lock);
                c->state.busy = 0;
                snprintf(c->state.status_msg, sizeof(c->state.status_msg), "Error: %s", err);
                pthread_mutex_unlock(&c->lock);
                notify_ui(c);
                return;
            }
            pthread_mutex_lock(&c->lock);
            c->identities[0] = fresh;
            c->id_count = 1;
            c->state.id_count = 1;
            warp_save_identities(c->identities, c->id_count);
            pthread_mutex_unlock(&c->lock);
        }

        pthread_mutex_lock(&c->lock);
        chosen_id = (int)warp_rand_u32((uint32_t)c->id_count);
        warp_identity_t id = c->identities[chosen_id];
        warp_pick_random_endpoint(c->state.endpoint_ip, ep_ip, &ep_port);
        pthread_mutex_unlock(&c->lock);

        snprintf(chosen_profile, sizeof(chosen_profile), "Cloudflare WARP");
        snprintf(cmd, sizeof(cmd), "CONNECT %s %s - %s %s %u 1.1.1.1 1.0.0.1 %u 25 %d\n",
                 id.privkey_b64, id.peer_pubkey_b64, id.local_ipv4,
                 ep_ip, (unsigned)ep_port, (unsigned)FASTWARP_DEFAULT_MTU, j->killswitch ? 1 : 0);
        explicit_bzero(&id, sizeof(id));
    } else {
        wg_profile_t prof;
        int found = 0;
        pthread_mutex_lock(&c->lock);
        for (int i = 0; i < c->profile_count; i++) {
            if (strcmp(c->profiles[i].name, j->profile_name) == 0) {
                prof = c->profiles[i];
                found = 1;
                break;
            }
        }
        pthread_mutex_unlock(&c->lock);

        if (!found) {
            pthread_mutex_lock(&c->lock);
            c->state.busy = 0;
            snprintf(c->state.status_msg, sizeof(c->state.status_msg),
                     "Importa o selecciona un perfil .conf válido primero");
            pthread_mutex_unlock(&c->lock);
            notify_ui(c);
            return;
        }
        if (warp_resolve_ipv4(prof.endpoint_host, ep_ip, err, sizeof(err)) < 0) {
            explicit_bzero(&prof, sizeof(prof));
            pthread_mutex_lock(&c->lock);
            c->state.busy = 0;
            snprintf(c->state.status_msg, sizeof(c->state.status_msg), "Error: %s", err);
            pthread_mutex_unlock(&c->lock);
            notify_ui(c);
            return;
        }
        ep_port = prof.endpoint_port;
        snprintf(chosen_profile, sizeof(chosen_profile), "%s", prof.name);
        snprintf(cmd, sizeof(cmd), "CONNECT %s %s %s %s %s %u %s %s %u %u %d\n",
                 prof.privkey_b64,
                 prof.peer_pubkey_b64,
                 prof.preshared_key_b64[0] ? prof.preshared_key_b64 : "-",
                 prof.local_ipv4,
                 ep_ip,
                 (unsigned)ep_port,
                 prof.dns1[0] ? prof.dns1 : "1.1.1.1",
                 prof.dns2[0] ? prof.dns2 : "-",
                 (unsigned)prof.mtu,
                 (unsigned)prof.keepalive,
                 j->killswitch ? 1 : 0);
        explicit_bzero(&prof, sizeof(prof));
    }

    if (ensure_worker(c, err, sizeof(err)) < 0) {
        explicit_bzero(cmd, sizeof(cmd));
        pthread_mutex_lock(&c->lock);
        c->state.busy = 0;
        snprintf(c->state.status_msg, sizeof(c->state.status_msg), "Error: %s", err);
        pthread_mutex_unlock(&c->lock);
        notify_ui(c);
        return;
    }

    int ok = (worker_cmd(c, cmd, reply, sizeof(reply)) == 0);
    explicit_bzero(cmd, sizeof(cmd));

    pthread_mutex_lock(&c->lock);
    if (ok) {
        c->state.connected = 1;
        c->state.active_mode = mode;
        c->id_current = chosen_id;
        c->state.id_current = chosen_id;
        c->state.killswitch_kernel_active = j->killswitch ? 1 : 0;
        snprintf(c->state.active_profile_name, sizeof(c->state.active_profile_name), "%s", chosen_profile);
        snprintf(c->state.endpoint_ip, sizeof(c->state.endpoint_ip), "%s", ep_ip);
        c->state.endpoint_port = ep_port;
        snprintf(c->state.status_msg, sizeof(c->state.status_msg),
                 "Túnel activo en %s:%u · verificando IP...", ep_ip, (unsigned)ep_port);
    } else {
        c->state.connected = 0;
        c->state.killswitch_kernel_active = 0;
        snprintf(c->state.status_msg, sizeof(c->state.status_msg), "Error al conectar: %s", reply);
    }
    pthread_mutex_unlock(&c->lock);
    notify_ui(c);

    if (ok) {
        usleep(350000);
        refresh_trace(c);
        pthread_mutex_lock(&c->lock);
        snprintf(c->state.status_msg, sizeof(c->state.status_msg),
                 j->killswitch ? "Conectado · Kill-Switch nftables activo" : "Conectado · Túnel cifrado WireGuard");
        c->state.busy = 0;
        pthread_mutex_unlock(&c->lock);
    } else {
        pthread_mutex_lock(&c->lock);
        c->state.busy = 0;
        pthread_mutex_unlock(&c->lock);
    }
    notify_ui(c);
}

static void exec_rotate(vpn_controller_t *c, const ctrl_job_t *j) {
    char err[256] = {0}, reply[256] = {0}, cmd[700] = {0};

    pthread_mutex_lock(&c->lock);
    if (!c->state.connected || c->state.active_mode != VPN_MODE_WARP) {
        pthread_mutex_unlock(&c->lock);
        return;
    }
    c->state.busy = 1;
    snprintf(c->state.status_msg, sizeof(c->state.status_msg),
             j->want_fresh_key ? "Generando clave X25519 fresca y rotando..." : "Rotando endpoint WireGuard al azar...");
    pthread_mutex_unlock(&c->lock);
    notify_ui(c);

    warp_identity_t chosen;
    int chosen_idx = 0;
    int registered_new = 0;

    if (j->want_fresh_key) {
        warp_identity_t fresh;
        if (warp_register_new_identity(&fresh, err, sizeof(err)) == 0) {
            pthread_mutex_lock(&c->lock);
            if (c->id_count < FASTWARP_MAX_IDENTITIES) {
                chosen_idx = c->id_count;
                c->identities[c->id_count++] = fresh;
            } else {
                chosen_idx = 1 + (int)warp_rand_u32(FASTWARP_MAX_IDENTITIES - 1);
                c->identities[chosen_idx] = fresh;
            }
            c->state.id_count = c->id_count;
            warp_save_identities(c->identities, c->id_count);
            chosen = fresh;
            registered_new = 1;
            pthread_mutex_unlock(&c->lock);
        }
    }

    char ep_ip[64] = {0};
    uint16_t ep_port = 2408;

    pthread_mutex_lock(&c->lock);
    if (!registered_new) {
        if (c->id_count > 1) {
            for (int i = 0; i < 4; i++) {
                chosen_idx = (int)warp_rand_u32((uint32_t)c->id_count);
                if (chosen_idx != c->id_current) break;
            }
        }
        chosen = c->identities[chosen_idx];
    }
    warp_pick_random_endpoint(c->state.endpoint_ip, ep_ip, &ep_port);
    pthread_mutex_unlock(&c->lock);

    snprintf(cmd, sizeof(cmd), "ROTATE %s %s - %s %s %u 1.1.1.1 1.0.0.1 %u 25 %d\n",
             chosen.privkey_b64, chosen.peer_pubkey_b64, chosen.local_ipv4,
             ep_ip, (unsigned)ep_port, (unsigned)FASTWARP_DEFAULT_MTU, j->killswitch ? 1 : 0);
    explicit_bzero(&chosen, sizeof(chosen));

    int ok = (worker_cmd(c, cmd, reply, sizeof(reply)) == 0);
    explicit_bzero(cmd, sizeof(cmd));

    pthread_mutex_lock(&c->lock);
    if (ok) {
        c->id_current = chosen_idx;
        c->state.id_current = chosen_idx;
        snprintf(c->state.endpoint_ip, sizeof(c->state.endpoint_ip), "%s", ep_ip);
        c->state.endpoint_port = ep_port;
        c->state.killswitch_kernel_active = j->killswitch ? 1 : 0;
        snprintf(c->state.status_msg, sizeof(c->state.status_msg),
                 "Rotado a %s:%u%s · verificando IP...",
                 ep_ip, (unsigned)ep_port, registered_new ? " (clave nueva)" : "");
    } else {
        c->state.busy = 0;
        snprintf(c->state.status_msg, sizeof(c->state.status_msg), "Error al rotar: %s", reply);
    }
    pthread_mutex_unlock(&c->lock);
    notify_ui(c);

    if (ok) {
        usleep(350000);
        refresh_trace(c);
        pthread_mutex_lock(&c->lock);
        c->state.busy = 0;
        snprintf(c->state.status_msg, sizeof(c->state.status_msg),
                 "Rotación completada · %s:%u", c->state.endpoint_ip, (unsigned)c->state.endpoint_port);
        pthread_mutex_unlock(&c->lock);
        notify_ui(c);
    }
}

static void exec_disconnect(vpn_controller_t *c) {
    char reply[256] = {0};

    pthread_mutex_lock(&c->lock);
    c->state.busy = 1;
    snprintf(c->state.status_msg, sizeof(c->state.status_msg), "Desconectando túnel y liberando firewall...");
    pthread_mutex_unlock(&c->lock);
    notify_ui(c);

    worker_cmd(c, "DISCONNECT\n", reply, sizeof(reply));

    pthread_mutex_lock(&c->lock);
    c->state.connected = 0;
    c->state.killswitch_kernel_active = 0;
    c->state.rx_bytes = 0;
    c->state.tx_bytes = 0;
    c->state.handshake_sec = 0;
    c->state.endpoint_ip[0] = '\0';
    c->state.active_profile_name[0] = '\0';
    pthread_mutex_unlock(&c->lock);

    usleep(250000);
    refresh_trace(c);

    pthread_mutex_lock(&c->lock);
    c->state.busy = 0;
    snprintf(c->state.status_msg, sizeof(c->state.status_msg), "Desconectado · red, DNS y firewall restaurados");
    pthread_mutex_unlock(&c->lock);
    notify_ui(c);
}

static void exec_killswitch(vpn_controller_t *c, int enable) {
    char reply[256] = {0};

    pthread_mutex_lock(&c->lock);
    int connected = c->state.connected;
    if (!connected) {
        c->state.killswitch_enabled = enable ? 1 : 0;
        pthread_mutex_unlock(&c->lock);
        notify_ui(c);
        return;
    }
    pthread_mutex_unlock(&c->lock);

    char cmd[32];
    snprintf(cmd, sizeof(cmd), "KILLSWITCH %d\n", enable ? 1 : 0);
    int ok = (worker_cmd(c, cmd, reply, sizeof(reply)) == 0);

    pthread_mutex_lock(&c->lock);
    if (ok) {
        c->state.killswitch_enabled = enable ? 1 : 0;
        c->state.killswitch_kernel_active = enable ? 1 : 0;
        snprintf(c->state.status_msg, sizeof(c->state.status_msg),
                 enable ? "Kill-Switch nftables activado (0 fugas)" : "Kill-Switch nftables desactivado");
    } else {
        /* Keep UI switch synced to actual kernel state on error */
        c->state.killswitch_enabled = c->state.killswitch_kernel_active;
        snprintf(c->state.status_msg, sizeof(c->state.status_msg), "Error Kill-Switch: %s", reply);
    }
    pthread_mutex_unlock(&c->lock);
    notify_ui(c);
}

static void exec_poll_stats(vpn_controller_t *c) {
    pthread_mutex_lock(&c->lock);
    int connected = c->state.connected;
    pthread_mutex_unlock(&c->lock);
    if (!connected || c->worker_in_fd < 0) return;

    char reply[256] = {0};
    if (worker_cmd(c, "STATS\n", reply, sizeof(reply)) == 0) {
        int up = 0, ks = 0;
        unsigned long long rx = 0, tx = 0;
        long long hs = 0;
        char ep[64] = {0};
        unsigned port = 0;
        if (sscanf(reply, "OK %d %d %llu %llu %lld %63s %u", &up, &ks, &rx, &tx, &hs, ep, &port) >= 5) {
            pthread_mutex_lock(&c->lock);
            c->state.rx_bytes = rx;
            c->state.tx_bytes = tx;
            c->state.handshake_sec = hs;
            c->state.killswitch_kernel_active = ks;
            if (up == 0) c->state.connected = 0;
            pthread_mutex_unlock(&c->lock);
            notify_ui(c);
        }
    }
}

/* ---------------- Persistent Actor Thread Loop ---------------- */

static void *actor_loop(void *arg) {
    vpn_controller_t *c = (vpn_controller_t *)arg;

    for (;;) {
        pthread_mutex_lock(&c->lock);
        while (c->q_count == 0 && !c->shutting_down) {
            pthread_cond_wait(&c->cond, &c->lock);
        }
        if (c->shutting_down) {
            pthread_mutex_unlock(&c->lock);
            break;
        }
        ctrl_job_t job = c->queue[c->q_head];
        c->q_head = (c->q_head + 1) % JOB_QUEUE_CAP;
        c->q_count--;
        pthread_mutex_unlock(&c->lock);

        switch (job.kind) {
            case JOB_INITIAL_IP:
                refresh_trace(c);
                notify_ui(c);
                break;
            case JOB_CONNECT_WARP:
            case JOB_CONNECT_PROFILE:
                exec_connect(c, &job);
                break;
            case JOB_ROTATE_WARP:
                exec_rotate(c, &job);
                break;
            case JOB_DISCONNECT:
                exec_disconnect(c);
                break;
            case JOB_KILLSWITCH:
                exec_killswitch(c, job.killswitch);
                break;
            case JOB_POLL_STATS:
                exec_poll_stats(c);
                break;
        }
    }

    /* Cleanly tear down tunnel and privileged worker before actor thread exits */
    if (c->worker_in_fd >= 0) {
        char reply[128];
        worker_cmd(c, "DISCONNECT\n", reply, sizeof(reply));
    }
    stop_worker(c);
    return NULL;
}

static void enqueue_job(vpn_controller_t *c, const ctrl_job_t *job) {
    if (!c) return;
    pthread_mutex_lock(&c->lock);
    if (c->shutting_down || c->q_count >= JOB_QUEUE_CAP) {
        pthread_mutex_unlock(&c->lock);
        return;
    }
    /* Coalesce duplicate STATS polls so queue never backs up */
    if (job->kind == JOB_POLL_STATS) {
        for (int i = 0; i < c->q_count; i++) {
            int idx = (c->q_head + i) % JOB_QUEUE_CAP;
            if (c->queue[idx].kind == JOB_POLL_STATS) {
                pthread_mutex_unlock(&c->lock);
                return;
            }
        }
    }
    c->queue[c->q_tail] = *job;
    c->q_tail = (c->q_tail + 1) % JOB_QUEUE_CAP;
    c->q_count++;
    pthread_cond_signal(&c->cond);
    pthread_mutex_unlock(&c->lock);
}

/* ---------------- Public Controller API ---------------- */

vpn_controller_t *ctrl_create(const char *self_exe, ctrl_notify_cb on_change, void *user_data) {
    vpn_controller_t *c = calloc(1, sizeof(*c));
    if (!c) return NULL;
    pthread_mutex_init(&c->lock, NULL);
    pthread_cond_init(&c->cond, NULL);
    snprintf(c->self_exe, sizeof(c->self_exe), "%s", self_exe);
    c->on_change = on_change;
    c->user_data = user_data;
    c->worker_pid = -1;
    c->worker_in_fd = -1;

    c->id_count = warp_load_identities(c->identities, FASTWARP_MAX_IDENTITIES);
    c->profile_count = wg_store_list_profiles(c->profiles, FASTWARP_MAX_PROFILES);

    c->state.id_count = c->id_count;
    c->state.profile_count = c->profile_count;
    c->state.killswitch_enabled = 1;
    snprintf(c->state.status_msg, sizeof(c->state.status_msg),
             "Listo · WireGuard nativo en el kernel");

    if (pthread_create(&c->actor_thread, NULL, actor_loop, c) == 0) {
        c->actor_started = 1;
    }
    return c;
}

void ctrl_destroy(vpn_controller_t *c) {
    if (!c) return;
    pthread_mutex_lock(&c->lock);
    c->shutting_down = 1;
    c->on_change = NULL;
    pthread_cond_broadcast(&c->cond);
    pthread_mutex_unlock(&c->lock);

    if (c->actor_started) {
        pthread_join(c->actor_thread, NULL);
    }
    explicit_bzero(c->identities, sizeof(c->identities));
    explicit_bzero(c->profiles, sizeof(c->profiles));
    pthread_cond_destroy(&c->cond);
    pthread_mutex_destroy(&c->lock);
    free(c);
}

void ctrl_get_snapshot(vpn_controller_t *c, ctrl_snapshot_t *out) {
    pthread_mutex_lock(&c->lock);
    *out = c->state;
    pthread_mutex_unlock(&c->lock);
}

int ctrl_list_profiles(vpn_controller_t *c, wg_profile_t *out, int max_count) {
    pthread_mutex_lock(&c->lock);
    int n = (c->profile_count < max_count) ? c->profile_count : max_count;
    for (int i = 0; i < n; i++) out[i] = c->profiles[i];
    pthread_mutex_unlock(&c->lock);
    return n;
}

int ctrl_load_dark_mode(void) {
    return ui_prefs_load_dark_mode();
}

void ctrl_save_dark_mode(int dark) {
    ui_prefs_save_dark_mode(dark);
}

void ctrl_fetch_initial_ip_async(vpn_controller_t *c) {
    ctrl_job_t j = { .kind = JOB_INITIAL_IP };
    enqueue_job(c, &j);
}

void ctrl_connect_warp_async(vpn_controller_t *c, int killswitch) {
    ctrl_job_t j = { .kind = JOB_CONNECT_WARP, .killswitch = killswitch ? 1 : 0 };
    enqueue_job(c, &j);
}

void ctrl_connect_profile_async(vpn_controller_t *c, const char *profile_name, int killswitch) {
    ctrl_job_t j = { .kind = JOB_CONNECT_PROFILE, .killswitch = killswitch ? 1 : 0 };
    if (profile_name) snprintf(j.profile_name, sizeof(j.profile_name), "%s", profile_name);
    enqueue_job(c, &j);
}

void ctrl_rotate_warp_async(vpn_controller_t *c, int want_fresh_key, int killswitch) {
    ctrl_job_t j = {
        .kind = JOB_ROTATE_WARP,
        .want_fresh_key = want_fresh_key ? 1 : 0,
        .killswitch = killswitch ? 1 : 0
    };
    enqueue_job(c, &j);
}

void ctrl_disconnect_async(vpn_controller_t *c) {
    ctrl_job_t j = { .kind = JOB_DISCONNECT };
    enqueue_job(c, &j);
}

void ctrl_set_killswitch_async(vpn_controller_t *c, int enable) {
    ctrl_job_t j = { .kind = JOB_KILLSWITCH, .killswitch = enable ? 1 : 0 };
    enqueue_job(c, &j);
}

void ctrl_poll_stats_async(vpn_controller_t *c) {
    ctrl_job_t j = { .kind = JOB_POLL_STATS };
    enqueue_job(c, &j);
}

int ctrl_import_profile(vpn_controller_t *c, const char *filepath, char *imported_name, char *errbuf, size_t errlen) {
    wg_profile_t imported;
    if (wg_store_import_file(filepath, &imported, errbuf, errlen) < 0) return -1;

    pthread_mutex_lock(&c->lock);
    c->profile_count = wg_store_list_profiles(c->profiles, FASTWARP_MAX_PROFILES);
    c->state.profile_count = c->profile_count;
    snprintf(c->state.status_msg, sizeof(c->state.status_msg),
             "Perfil '%s' importado (%s:%u)", imported.name, imported.endpoint_host, (unsigned)imported.endpoint_port);
    pthread_mutex_unlock(&c->lock);

    if (imported_name) snprintf(imported_name, 64, "%s", imported.name);
    explicit_bzero(&imported, sizeof(imported));
    notify_ui(c);
    return 0;
}

int ctrl_delete_profile(vpn_controller_t *c, const char *profile_name) {
    if (wg_store_delete_profile(profile_name) < 0) return -1;
    pthread_mutex_lock(&c->lock);
    c->profile_count = wg_store_list_profiles(c->profiles, FASTWARP_MAX_PROFILES);
    c->state.profile_count = c->profile_count;
    snprintf(c->state.status_msg, sizeof(c->state.status_msg), "Perfil '%s' eliminado", profile_name);
    pthread_mutex_unlock(&c->lock);
    notify_ui(c);
    return 0;
}

/* ---------------- Shared Synchronous CLI Use Cases (DRY) ---------------- */

int ctrl_cli_connect_warp(int is_rotate) {
    if (geteuid() != 0) {
        fprintf(stderr, "Ejecuta con sudo.\n");
        return 1;
    }
    warp_identity_t list[FASTWARP_MAX_IDENTITIES];
    int count = warp_load_identities(list, FASTWARP_MAX_IDENTITIES);
    if (count <= 0) {
        fprintf(stderr, "No hay identidades WARP disponibles.\n");
        return 1;
    }
    warp_identity_t id = list[warp_rand_u32((uint32_t)count)];
    explicit_bzero(list, sizeof(list));

    wg_tunnel_spec_t spec;
    memset(&spec, 0, sizeof(spec));
    wg_b64_decode_key32(id.privkey_b64, spec.privkey);
    wg_b64_decode_key32(id.peer_pubkey_b64, spec.peer_pubkey);
    snprintf(spec.local_ipv4, sizeof(spec.local_ipv4), "%s", id.local_ipv4);
    explicit_bzero(&id, sizeof(id));

    warp_pick_random_endpoint(NULL, spec.endpoint_ip, &spec.endpoint_port);
    snprintf(spec.dns1, sizeof(spec.dns1), "1.1.1.1");
    snprintf(spec.dns2, sizeof(spec.dns2), "1.0.0.1");
    spec.mtu = FASTWARP_DEFAULT_MTU;
    spec.keepalive = 25;
    spec.killswitch = 1;

    char ep_ip_copy[64];
    uint16_t ep_port_copy = spec.endpoint_port;
    snprintf(ep_ip_copy, sizeof(ep_ip_copy), "%s", spec.endpoint_ip);

    char err[256] = {0};
    int rc = is_rotate ? wg_vpn_rotate(&spec, err, sizeof(err))
                       : wg_vpn_connect(&spec, err, sizeof(err));
    explicit_bzero(&spec, sizeof(spec));
    if (rc < 0) {
        fprintf(stderr, "Error: %s\n", err);
        return 1;
    }
    printf("WireGuard activo en %s:%u (Kill-Switch nftables activo)\n",
           ep_ip_copy, (unsigned)ep_port_copy);
    usleep(350000);
    warp_trace_t tr;
    if (warp_fetch_trace(&tr, 5) == 0) {
        printf("IP Pública: %s | WARP: %s | Nodo: %s (%s)\n", tr.ip, tr.warp, tr.colo, tr.loc);
    }
    return 0;
}

int ctrl_cli_connect_profile(const char *name) {
    if (geteuid() != 0) {
        fprintf(stderr, "Ejecuta con sudo.\n");
        return 1;
    }
    wg_profile_t list[FASTWARP_MAX_PROFILES];
    int count = wg_store_list_profiles(list, FASTWARP_MAX_PROFILES);
    int found = -1;
    for (int i = 0; i < count; i++) {
        if (strcmp(list[i].name, name) == 0) { found = i; break; }
    }
    if (found < 0) {
        explicit_bzero(list, sizeof(list));
        fprintf(stderr, "Perfil '%s' no encontrado.\n", name);
        return 1;
    }

    wg_tunnel_spec_t spec;
    memset(&spec, 0, sizeof(spec));
    wg_b64_decode_key32(list[found].privkey_b64, spec.privkey);
    wg_b64_decode_key32(list[found].peer_pubkey_b64, spec.peer_pubkey);
    if (list[found].preshared_key_b64[0]) {
        wg_b64_decode_key32(list[found].preshared_key_b64, spec.preshared_key);
        spec.has_psk = 1;
    }
    char err[256] = {0};
    if (warp_resolve_ipv4(list[found].endpoint_host, spec.endpoint_ip, err, sizeof(err)) < 0) {
        explicit_bzero(list, sizeof(list));
        explicit_bzero(&spec, sizeof(spec));
        fprintf(stderr, "Error: %s\n", err);
        return 1;
    }
    snprintf(spec.local_ipv4, sizeof(spec.local_ipv4), "%s", list[found].local_ipv4);
    spec.endpoint_port = list[found].endpoint_port;
    snprintf(spec.dns1, sizeof(spec.dns1), "%s", list[found].dns1);
    snprintf(spec.dns2, sizeof(spec.dns2), "%s", list[found].dns2);
    spec.mtu = list[found].mtu;
    spec.keepalive = list[found].keepalive;
    spec.killswitch = 1;
    explicit_bzero(list, sizeof(list));

    int rc = wg_vpn_connect(&spec, err, sizeof(err));
    explicit_bzero(&spec, sizeof(spec));
    if (rc < 0) {
        fprintf(stderr, "Error: %s\n", err);
        return 1;
    }
    printf("Perfil '%s' conectado (Kill-Switch nftables activo)\n", name);
    return 0;
}
