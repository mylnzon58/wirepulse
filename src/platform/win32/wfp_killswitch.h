#ifndef WIREPULSE_WFP_KILLSWITCH_H
#define WIREPULSE_WFP_KILLSWITCH_H

#include <winsock2.h>
#include <windows.h>
#include <ifdef.h>
#include <stdint.h>
#include <stddef.h>

/* Enable strict dynamic WFP kernel kill-switch permitting only loopback, LAN, DHCP, adapterLuid, and endpoint */
int wfp_killswitch_enable(NET_LUID adapter_luid,
                          uint32_t endpoint_ipv4_host_order,
                          uint16_t endpoint_port,
                          char *errbuf,
                          size_t errlen);

/* Atomically update permitted WireGuard endpoint during hot-swap rotation */
int wfp_killswitch_update_endpoint(uint32_t endpoint_ipv4_host_order,
                                   uint16_t endpoint_port,
                                   char *errbuf,
                                   size_t errlen);

/* Close dynamic WFP session (kernel atomically drops all filters) */
void wfp_killswitch_disable(void);

/* Query whether WFP kill-switch session is currently active */
int wfp_killswitch_is_active(void);

#endif /* WIREPULSE_WFP_KILLSWITCH_H */

