#ifndef WG_PROFILE_H
#define WG_PROFILE_H

#include "vpn_types.h"

/* Strict pure domain validators (zero I/O, zero side effects) */
int wg_valid_ipv4(const char *s);
int wg_valid_hostname(const char *s);
int wg_valid_profile_name(const char *s);
int wg_valid_mtu(uint32_t mtu);
int wg_b64_decode_key32(const char *b64, uint8_t out[32]);
int wg_b64_encode_key32(const uint8_t in[32], char out[64]);

/* Derive a sanitized profile name from a file path (strips dirs & .conf) */
int wg_sanitize_profile_name(const char *raw_name, char out[64]);

/* Parse & strictly validate a WireGuard INI (.conf) text buffer */
int wg_parse_conf_text(const char *text,
                       const char *profile_name,
                       wg_profile_t *out,
                       char *errbuf,
                       size_t errlen);

/* Serialize a validated profile back to strict canonical WireGuard .conf format */
int wg_format_conf_text(const wg_profile_t *p, char *buf, size_t cap);

#endif /* WG_PROFILE_H */

