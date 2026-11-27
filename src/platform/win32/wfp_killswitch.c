#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include "wfp_killswitch.h"

#include <initguid.h>
#include <fwpmu.h>
#include <stdio.h>
#include <string.h>

#ifndef FWPM_SESSION_FLAG_DYNAMIC
#define FWPM_SESSION_FLAG_DYNAMIC 0x00000001U
#endif

/* Official immutable Windows Filtering Platform (WFP) Layer & Condition GUIDs (MSDN/Windows SDK) */
static const GUID WP_LAYER_ALE_AUTH_CONNECT_V4    = { 0xc38d57d1, 0x05a7, 0x4c33, { 0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82 } };
static const GUID WP_LAYER_ALE_AUTH_CONNECT_V6    = { 0x4a72393b, 0x319f, 0x44bc, { 0x84, 0xc3, 0xba, 0x54, 0xdc, 0xb3, 0xb6, 0xb4 } };
static const GUID WP_COND_IP_REMOTE_ADDRESS       = { 0xb235ae9a, 0x1d64, 0x49b8, { 0xa4, 0x4c, 0x5f, 0xf3, 0xd9, 0x09, 0x50, 0x45 } };
static const GUID WP_COND_IP_REMOTE_PORT          = { 0xc35a604d, 0xd22b, 0x4e1a, { 0x91, 0xb4, 0x68, 0xf6, 0x74, 0xee, 0x67, 0x4b } };
static const GUID WP_COND_IP_LOCAL_PORT           = { 0x0c1ba1af, 0x5765, 0x453f, { 0xaf, 0x22, 0xa8, 0xf7, 0x91, 0xac, 0x77, 0x5b } };
static const GUID WP_COND_IP_PROTOCOL             = { 0x3971ef2b, 0x623e, 0x4f9a, { 0x8c, 0xb1, 0x6e, 0x79, 0xb8, 0x06, 0xb9, 0xa7 } };
static const GUID WP_COND_IP_LOCAL_INTERFACE      = { 0x4cd62a49, 0x59c3, 0x4969, { 0xb7, 0xf3, 0xbd, 0xa5, 0xd3, 0x28, 0x90, 0xa4 } };

/* Dedicated GUID for WirePulse dynamic WFP sublayer */
/* {9B5184C2-7F3E-4A1D-9E27-6C48D0F1A201} */
static const GUID WIREPULSE_WFP_SUBLAYER_GUID = {
    0x9b5184c2, 0x7f3e, 0x4a1d, { 0x9e, 0x27, 0x6c, 0x48, 0xd0, 0xf1, 0xa2, 0x01 }
};

static HANDLE   g_wfp_engine = NULL;
static UINT64   g_endpoint_filter_id = 0;
static NET_LUID g_saved_luid;

static DWORD add_filter_simple(HANDLE engine,
                               const GUID *layer_key,
                               const wchar_t *name,
                               UINT8 weight_val,
                               FWP_ACTION_TYPE action,
                               const FWPM_FILTER_CONDITION0 *conds,
                               UINT32 num_conds,
                               UINT64 *out_id) {
    FWPM_FILTER0 f;
    memset(&f, 0, sizeof(f));
    f.displayData.name = (wchar_t *)name;
    f.layerKey = *layer_key;
    f.subLayerKey = WIREPULSE_WFP_SUBLAYER_GUID;
    f.weight.type = FWP_UINT8;
    f.weight.uint8 = weight_val;
    f.action.type = action;
    f.numFilterConditions = num_conds;
    f.filterCondition = (FWPM_FILTER_CONDITION0 *)conds;
    return FwpmFilterAdd0(engine, &f, NULL, out_id);
}

static DWORD add_v4_subnet_permit(HANDLE engine, const wchar_t *name, UINT32 addr, UINT32 mask) {
    FWP_V4_ADDR_AND_MASK am = { .addr = addr, .mask = mask };
    FWPM_FILTER_CONDITION0 cond;
    memset(&cond, 0, sizeof(cond));
    cond.fieldKey = WP_COND_IP_REMOTE_ADDRESS;
    cond.matchType = FWP_MATCH_EQUAL;
    cond.conditionValue.type = FWP_V4_ADDR_MASK;
    cond.conditionValue.v4AddrMask = &am;
    return add_filter_simple(engine, &WP_LAYER_ALE_AUTH_CONNECT_V4, name, 10, FWP_ACTION_PERMIT, &cond, 1, NULL);
}

static DWORD add_v6_prefix_permit(HANDLE engine, const wchar_t *name, const UINT8 prefix[16], UINT8 prefix_len) {
    FWP_V6_ADDR_AND_MASK am;
    memset(&am, 0, sizeof(am));
    memcpy(am.addr, prefix, 16);
    am.prefixLength = prefix_len;
    FWPM_FILTER_CONDITION0 cond;
    memset(&cond, 0, sizeof(cond));
    cond.fieldKey = WP_COND_IP_REMOTE_ADDRESS;
    cond.matchType = FWP_MATCH_EQUAL;
    cond.conditionValue.type = FWP_V6_ADDR_MASK;
    cond.conditionValue.v6AddrMask = &am;
    return add_filter_simple(engine, &WP_LAYER_ALE_AUTH_CONNECT_V6, name, 10, FWP_ACTION_PERMIT, &cond, 1, NULL);
}

static DWORD add_endpoint_permit(HANDLE engine, uint32_t ep_ip_host, uint16_t ep_port, UINT64 *out_id) {
    FWPM_FILTER_CONDITION0 conds[3];
    memset(conds, 0, sizeof(conds));

    conds[0].fieldKey = WP_COND_IP_REMOTE_ADDRESS;
    conds[0].matchType = FWP_MATCH_EQUAL;
    conds[0].conditionValue.type = FWP_UINT32;
    conds[0].conditionValue.uint32 = ep_ip_host;

    conds[1].fieldKey = WP_COND_IP_REMOTE_PORT;
    conds[1].matchType = FWP_MATCH_EQUAL;
    conds[1].conditionValue.type = FWP_UINT16;
    conds[1].conditionValue.uint16 = ep_port;

    conds[2].fieldKey = WP_COND_IP_PROTOCOL;
    conds[2].matchType = FWP_MATCH_EQUAL;
    conds[2].conditionValue.type = FWP_UINT8;
    conds[2].conditionValue.uint8 = IPPROTO_UDP;

    return add_filter_simple(engine, &WP_LAYER_ALE_AUTH_CONNECT_V4,
                             L"WirePulse Permit Endpoint", 12, FWP_ACTION_PERMIT, conds, 3, out_id);
}

int wfp_killswitch_enable(NET_LUID adapter_luid,
                          uint32_t endpoint_ipv4_host_order,
                          uint16_t endpoint_port,
                          char *errbuf,
                          size_t errlen) {
    wfp_killswitch_disable();

    FWPM_SESSION0 session;
    memset(&session, 0, sizeof(session));
    session.displayData.name = L"WirePulse Kill-Switch Session";
    /* Dynamic session guarantees kernel auto-cleanup if process terminates unexpectedly */
    session.flags = FWPM_SESSION_FLAG_DYNAMIC;

    HANDLE engine = NULL;
    DWORD st = FwpmEngineOpen0(NULL, RPC_C_AUTHN_DEFAULT, NULL, &session, &engine);
    if (st != ERROR_SUCCESS) {
        if (errbuf) snprintf(errbuf, errlen, "WFP FwpmEngineOpen0 falló (0x%08lx)", (unsigned long)st);
        return -1;
    }

    st = FwpmTransactionBegin0(engine, 0);
    if (st != ERROR_SUCCESS) {
        FwpmEngineClose0(engine);
        if (errbuf) snprintf(errbuf, errlen, "WFP TransactionBegin falló (0x%08lx)", (unsigned long)st);
        return -1;
    }

    FWPM_SUBLAYER0 sub;
    memset(&sub, 0, sizeof(sub));
    sub.subLayerKey = WIREPULSE_WFP_SUBLAYER_GUID;
    sub.displayData.name = L"WirePulse Kill-Switch Sublayer";
    sub.weight = 0xFFFF;
    st = FwpmSubLayerAdd0(engine, &sub, NULL);
    if (st != ERROR_SUCCESS) goto fail;

    /* 1. Permit loopback IPv4 & IPv6 */
    if ((st = add_v4_subnet_permit(engine, L"WirePulse Loopback v4", 0x7F000000U, 0xFF000000U)) != ERROR_SUCCESS) goto fail;
    {
        UINT8 lo6[16] = { 0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,1 };
        UINT8 ll6[16] = { 0xFE, 0x80 };
        UINT8 ula6[16] = { 0xFC, 0x00 };
        if ((st = add_v6_prefix_permit(engine, L"WirePulse Loopback v6", lo6, 128)) != ERROR_SUCCESS) goto fail;
        if ((st = add_v6_prefix_permit(engine, L"WirePulse LinkLocal v6", ll6, 10)) != ERROR_SUCCESS) goto fail;
        if ((st = add_v6_prefix_permit(engine, L"WirePulse ULA v6", ula6, 7)) != ERROR_SUCCESS) goto fail;
    }

    /* 2. Permit private LAN subnets & link-local IPv4 */
    if ((st = add_v4_subnet_permit(engine, L"WirePulse LAN 10/8",      0x0A000000U, 0xFF000000U)) != ERROR_SUCCESS) goto fail;
    if ((st = add_v4_subnet_permit(engine, L"WirePulse LAN 172.16/12", 0xAC100000U, 0xFFF00000U)) != ERROR_SUCCESS) goto fail;
    if ((st = add_v4_subnet_permit(engine, L"WirePulse LAN 192.168/16",0xC0A80000U, 0xFFFF0000U)) != ERROR_SUCCESS) goto fail;
    if ((st = add_v4_subnet_permit(engine, L"WirePulse LinkLocal v4",  0xA9FE0000U, 0xFFFF0000U)) != ERROR_SUCCESS) goto fail;

    /* 3. Permit DHCP client renewal (UDP 68 -> 67) */
    {
        FWPM_FILTER_CONDITION0 dhcp[3];
        memset(dhcp, 0, sizeof(dhcp));
        dhcp[0].fieldKey = WP_COND_IP_PROTOCOL;
        dhcp[0].matchType = FWP_MATCH_EQUAL;
        dhcp[0].conditionValue.type = FWP_UINT8;
        dhcp[0].conditionValue.uint8 = IPPROTO_UDP;
        dhcp[1].fieldKey = WP_COND_IP_LOCAL_PORT;
        dhcp[1].matchType = FWP_MATCH_EQUAL;
        dhcp[1].conditionValue.type = FWP_UINT16;
        dhcp[1].conditionValue.uint16 = 68;
        dhcp[2].fieldKey = WP_COND_IP_REMOTE_PORT;
        dhcp[2].matchType = FWP_MATCH_EQUAL;
        dhcp[2].conditionValue.type = FWP_UINT16;
        dhcp[2].conditionValue.uint16 = 67;
        if ((st = add_filter_simple(engine, &WP_LAYER_ALE_AUTH_CONNECT_V4,
                                    L"WirePulse DHCP", 10, FWP_ACTION_PERMIT, dhcp, 3, NULL)) != ERROR_SUCCESS) goto fail;
    }

    /* 4. Permit all traffic on WirePulse tunnel adapter */
    {
        UINT64 luid_val = adapter_luid.Value;
        FWPM_FILTER_CONDITION0 if_cond;
        memset(&if_cond, 0, sizeof(if_cond));
        if_cond.fieldKey = WP_COND_IP_LOCAL_INTERFACE;
        if_cond.matchType = FWP_MATCH_EQUAL;
        if_cond.conditionValue.type = FWP_UINT64;
        if_cond.conditionValue.uint64 = &luid_val;
        if ((st = add_filter_simple(engine, &WP_LAYER_ALE_AUTH_CONNECT_V4,
                                    L"WirePulse Tunnel v4", 12, FWP_ACTION_PERMIT, &if_cond, 1, NULL)) != ERROR_SUCCESS) goto fail;
        if ((st = add_filter_simple(engine, &WP_LAYER_ALE_AUTH_CONNECT_V6,
                                    L"WirePulse Tunnel v6", 12, FWP_ACTION_PERMIT, &if_cond, 1, NULL)) != ERROR_SUCCESS) goto fail;
    }

    /* 5. Permit WireGuard encrypted UDP endpoint */
    UINT64 ep_id = 0;
    if ((st = add_endpoint_permit(engine, endpoint_ipv4_host_order, endpoint_port, &ep_id)) != ERROR_SUCCESS) goto fail;

    /* 6. Default BLOCK all other IPv4 & IPv6 outbound connections (lowest weight = 1) */
    if ((st = add_filter_simple(engine, &WP_LAYER_ALE_AUTH_CONNECT_V4,
                                L"WirePulse Block Outbound v4", 1, FWP_ACTION_BLOCK, NULL, 0, NULL)) != ERROR_SUCCESS) goto fail;
    if ((st = add_filter_simple(engine, &WP_LAYER_ALE_AUTH_CONNECT_V6,
                                L"WirePulse Block Outbound v6", 1, FWP_ACTION_BLOCK, NULL, 0, NULL)) != ERROR_SUCCESS) goto fail;

    st = FwpmTransactionCommit0(engine);
    if (st != ERROR_SUCCESS) goto fail;

    g_wfp_engine = engine;
    g_endpoint_filter_id = ep_id;
    g_saved_luid = adapter_luid;
    return 0;

fail:
    FwpmTransactionAbort0(engine);
    FwpmEngineClose0(engine);
    if (errbuf) snprintf(errbuf, errlen, "Error configurando Kill-Switch WFP (0x%08lx)", (unsigned long)st);
    return -1;
}

int wfp_killswitch_update_endpoint(uint32_t endpoint_ipv4_host_order,
                                   uint16_t endpoint_port,
                                   char *errbuf,
                                   size_t errlen) {
    if (!g_wfp_engine) return 0;

    DWORD st = FwpmTransactionBegin0(g_wfp_engine, 0);
    if (st != ERROR_SUCCESS) {
        if (errbuf) snprintf(errbuf, errlen, "WFP update TransactionBegin falló");
        return -1;
    }

    UINT64 new_id = 0;
    st = add_endpoint_permit(g_wfp_engine, endpoint_ipv4_host_order, endpoint_port, &new_id);
    if (st != ERROR_SUCCESS) {
        FwpmTransactionAbort0(g_wfp_engine);
        if (errbuf) snprintf(errbuf, errlen, "WFP update endpoint falló (0x%08lx)", (unsigned long)st);
        return -1;
    }

    if (g_endpoint_filter_id != 0) {
        FwpmFilterDeleteById0(g_wfp_engine, g_endpoint_filter_id);
    }

    st = FwpmTransactionCommit0(g_wfp_engine);
    if (st != ERROR_SUCCESS) {
        FwpmTransactionAbort0(g_wfp_engine);
        if (errbuf) snprintf(errbuf, errlen, "WFP update commit falló");
        return -1;
    }
    g_endpoint_filter_id = new_id;
    return 0;
}

void wfp_killswitch_disable(void) {
    if (g_wfp_engine) {
        FwpmEngineClose0(g_wfp_engine);
        g_wfp_engine = NULL;
    }
    g_endpoint_filter_id = 0;
    memset(&g_saved_luid, 0, sizeof(g_saved_luid));
}

int wfp_killswitch_is_active(void) {
    return g_wfp_engine != NULL ? 1 : 0;
}

