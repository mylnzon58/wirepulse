#ifndef WARP_API_H
#define WARP_API_H

#include "../domain/vpn_types.h"

/* Cryptographically secure random integer in [0, bound) */
uint32_t warp_rand_u32(uint32_t bound);

/* Pick random Cloudflare WARP endpoint IP & port, avoiding prev_ip */
void warp_pick_random_endpoint(const char *prev_ip, char out_ip[64], uint16_t *out_port);

/* Resolve IPv4 or hostname to strict IPv4 string */
int warp_resolve_ipv4(const char *host_or_ip, char out_ip[64], char *errbuf, size_t errlen);

/* Register brand-new anonymous Cloudflare WARP X25519 identity over TLS 1.3 */
int warp_register_new_identity(warp_identity_t *out, char *errbuf, size_t errlen);

/* Fetch current public IP & WARP status from cloudflare.com/cdn-cgi/trace */
int warp_fetch_trace(warp_trace_t *out, int timeout_sec);

/* WARP identity pool persistence (~/.config/fastwarp-vpn/identities.conf, mode 0600) */
int warp_load_identities(warp_identity_t *list, int max_count);
int warp_save_identities(const warp_identity_t *list, int count);

/* Custom WireGuard .conf profile store (~/.config/fastwarp-vpn/profiles, mode 0600) */
int wg_store_list_profiles(wg_profile_t *list, int max_count);
int wg_store_import_file(const char *filepath, wg_profile_t *out, char *errbuf, size_t errlen);
int wg_store_delete_profile(const char *profile_name);

#endif /* WARP_API_H */
