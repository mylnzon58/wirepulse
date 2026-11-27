#ifndef WIREPULSE_CURVE25519_H
#define WIREPULSE_CURVE25519_H

#include <stdint.h>

/* RFC 7748 X25519 scalar multiplication: out = scalar * point */
void wp_x25519_scalarmult(uint8_t out[32], const uint8_t scalar[32], const uint8_t point[32]);

/* Derive 32-byte X25519 public key from 32-byte private key (basepoint = 9) */
void wp_x25519_public_from_private(uint8_t pub[32], const uint8_t priv[32]);

#endif /* WIREPULSE_CURVE25519_H */

