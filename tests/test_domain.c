#include "../src/domain/wg_profile.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void test_key_roundtrip(void) {
    uint8_t raw[32];
    for (int i = 0; i < 32; i++) raw[i] = (uint8_t)(i * 7 + 3);
    char b64[64];
    assert(wg_b64_encode_key32(raw, b64) == 0);
    assert(strlen(b64) == 44);

    uint8_t decoded[32];
    assert(wg_b64_decode_key32(b64, decoded) == 0);
    assert(memcmp(raw, decoded, 32) == 0);

    /* Reject malformed keys */
    assert(wg_b64_decode_key32("short", decoded) < 0);
    assert(wg_b64_decode_key32("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB=", decoded) < 0); /* invalid pad bits */
    assert(wg_b64_decode_key32("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA$A=", decoded) < 0);
    printf("  [OK] key_roundtrip & strict base64 rejection\n");
}

static void test_parse_valid_mullvad_conf(void) {
    uint8_t k1[32] = {1}, k2[32] = {2}, psk[32] = {3};
    char b1[64], b2[64], bp[64];
    wg_b64_encode_key32(k1, b1);
    wg_b64_encode_key32(k2, b2);
    wg_b64_encode_key32(psk, bp);

    char conf[1024];
    snprintf(conf, sizeof(conf),
             "# Sample Mullvad / IVPN WireGuard config\n"
             "[Interface]\n"
             "PrivateKey = %s\n"
             "Address = 10.66.12.34/32, fc00:bbbb::1/128\n"
             "DNS = 10.64.0.1, 1.1.1.1\n"
             "MTU = 1380\n\n"
             "[Peer]\n"
             "PublicKey = %s\n"
             "PresharedKey = %s\n"
             "AllowedIPs = 0.0.0.0/0, ::/0\n"
             "Endpoint = se-got-wg-001.relays.mullvad.net:51820\n"
             "PersistentKeepalive = 20\n",
             b1, b2, bp);

    wg_profile_t p;
    char err[128] = {0};
    assert(wg_parse_conf_text(conf, "mullvad-se", &p, err, sizeof(err)) == 0);
    assert(strcmp(p.name, "mullvad-se") == 0);
    assert(strcmp(p.local_ipv4, "10.66.12.34") == 0);
    assert(strcmp(p.dns1, "10.64.0.1") == 0);
    assert(strcmp(p.dns2, "1.1.1.1") == 0);
    assert(p.mtu == 1380);
    assert(strcmp(p.endpoint_host, "se-got-wg-001.relays.mullvad.net") == 0);
    assert(p.endpoint_port == 51820);
    assert(p.keepalive == 20);
    assert(strcmp(p.preshared_key_b64, bp) == 0);

    /* Canonical serialization re-parses identically */
    char out[2048];
    assert(wg_format_conf_text(&p, out, sizeof(out)) == 0);
    wg_profile_t p2;
    assert(wg_parse_conf_text(out, "mullvad-se", &p2, err, sizeof(err)) == 0);
    assert(strcmp(p2.endpoint_host, p.endpoint_host) == 0);
    assert(p2.endpoint_port == p.endpoint_port);
    printf("  [OK] valid Mullvad/IVPN .conf parse & canonical roundtrip\n");
}

static void test_security_tamper_and_traversal_rejection(void) {
    /* Path traversal & shell metacharacters must be rejected */
    assert(wg_valid_profile_name("../etc/passwd") == 0);
    assert(wg_valid_profile_name("ok;rm -rf /") == 0);
    assert(wg_valid_profile_name(".hidden") == 0);
    assert(wg_valid_profile_name("mullvad_se-01") == 1);

    char sane[64];
    assert(wg_sanitize_profile_name("/home/user/Downloads/my vpn;id.conf", sane) == 0);
    assert(strchr(sane, ';') == NULL);
    assert(strchr(sane, '/') == NULL);

    /* Reject endpoint injection & invalid port */
    uint8_t k1[32] = {9}, k2[32] = {8};
    char b1[64], b2[64];
    wg_b64_encode_key32(k1, b1);
    wg_b64_encode_key32(k2, b2);

    char bad_ep[512];
    snprintf(bad_ep, sizeof(bad_ep),
             "[Interface]\nPrivateKey=%s\nAddress=10.0.0.2/32\n"
             "[Peer]\nPublicKey=%s\nEndpoint=1.2.3.4;whoami:51820\n", b1, b2);
    wg_profile_t p;
    char err[128] = {0};
    assert(wg_parse_conf_text(bad_ep, "bad", &p, err, sizeof(err)) < 0);

    char bad_port[512];
    snprintf(bad_port, sizeof(bad_port),
             "[Interface]\nPrivateKey=%s\nAddress=10.0.0.2/32\n"
             "[Peer]\nPublicKey=%s\nEndpoint=1.2.3.4:99999\n", b1, b2);
    assert(wg_parse_conf_text(bad_port, "bad", &p, err, sizeof(err)) < 0);

    assert(wg_valid_mtu(1279) == 0);
    assert(wg_valid_mtu(1501) == 0);
    assert(wg_valid_mtu(1280) == 1);
    assert(wg_valid_mtu(1420) == 1);
    printf("  [OK] OWASP tamper, traversal & injection rejection\n");
}

int main(void) {
    printf("Running FastWarpVPN domain & security unit tests...\n");
    test_key_roundtrip();
    test_parse_valid_mullvad_conf();
    test_security_tamper_and_traversal_rejection();
    printf("ALL TESTS PASSED.\n");
    return 0;
}
