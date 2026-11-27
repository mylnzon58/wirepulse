#ifndef WG_NETLINK_H
#define WG_NETLINK_H

#include "../domain/vpn_types.h"

/* Create wgwarp0, configure WireGuard via kernel Netlink (incl. optional PSK), routes, DNS, and optional nftables kill-switch */
int wg_vpn_connect(const wg_tunnel_spec_t *spec, char *errbuf, size_t errlen);

/* Hot-swap WireGuard private key, peer, PSK & endpoint directly inside Linux kernel via Generic Netlink */
int wg_vpn_rotate(const wg_tunnel_spec_t *spec, char *errbuf, size_t errlen);

/* Toggle nftables strict kill-switch table atomically while connected */
int wg_vpn_set_killswitch(int enable, char *errbuf, size_t errlen);

/* Tear down kill-switch, DNS, policy routes, and delete wgwarp0 */
int wg_vpn_disconnect(char *errbuf, size_t errlen);

/* Read live peer statistics directly from kernel WireGuard module + kill-switch state */
int wg_vpn_get_stats(wg_stats_t *stats);

#endif /* WG_NETLINK_H */

