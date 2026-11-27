#ifndef VPN_TYPES_H
#define VPN_TYPES_H

#include <stdint.h>
#include <stddef.h>

#define FASTWARP_IFNAME         "wgpulse0"
#define FASTWARP_FWMARK         0xca6cU
#define FASTWARP_RT_TABLE       "51820"
#define FASTWARP_DEFAULT_MTU    1280U
#define FASTWARP_MIN_MTU        1280U
#define FASTWARP_MAX_MTU        1500U
#define FASTWARP_MAX_IDENTITIES 8
#define FASTWARP_MAX_PROFILES   32

typedef enum {
    VPN_MODE_WARP = 0,
    VPN_MODE_CUSTOM = 1
} vpn_mode_t;

typedef struct {
    char privkey_b64[64];
    char peer_pubkey_b64[64];
    char local_ipv4[32];
} warp_identity_t;

/* Parsed custom WireGuard .conf profile (Mullvad, IVPN, Proton, VPS, etc.) */
typedef struct {
    char     name[64];            /* Strict whitelist [a-zA-Z0-9._-] */
    char     privkey_b64[64];
    char     peer_pubkey_b64[64];
    char     preshared_key_b64[64]; /* Optional, empty if none */
    char     local_ipv4[32];
    char     dns1[32];            /* Optional IPv4, defaults to 1.1.1.1 */
    char     dns2[32];            /* Optional IPv4, defaults to 1.0.0.1 if dns1 empty */
    char     endpoint_host[128];  /* IPv4 or FQDN */
    uint16_t endpoint_port;
    uint32_t mtu;                 /* 1280..1500 */
    uint16_t keepalive;           /* seconds, default 25 */
} wg_profile_t;

/* Authoritative resolved tunnel specification passed into kernel layer */
typedef struct {
    uint8_t  privkey[32];
    uint8_t  peer_pubkey[32];
    uint8_t  preshared_key[32];
    int      has_psk;
    char     local_ipv4[32];
    char     endpoint_ip[64];     /* Strictly resolved IPv4 */
    uint16_t endpoint_port;
    char     dns1[32];
    char     dns2[32];
    uint32_t mtu;
    uint16_t keepalive;
    int      killswitch;          /* 1 = enforce nftables inet fastwarp_killswitch */
} wg_tunnel_spec_t;

typedef struct {
    int      up;
    int      killswitch_active;
    uint64_t rx_bytes;
    uint64_t tx_bytes;
    int64_t  last_handshake_sec;
    char     endpoint_ip[64];
    uint16_t endpoint_port;
} wg_stats_t;

typedef struct {
    char ip[64];
    char colo[32];
    char loc[16];
    char warp[16];
} warp_trace_t;

#endif /* VPN_TYPES_H */

