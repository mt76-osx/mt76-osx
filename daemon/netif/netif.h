/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Where received Ethernet frames go and host frames come from:
 *   test  a built-in DHCP and ping client that checks the link (no privileges)
 *   feth  a macOS feth interface pair bridged with BPF (root)
 *   dext  the DriverKit Ethernet interface
 *   none  discard everything
 */
#ifndef MT76_OSX_NETIF_H
#define MT76_OSX_NETIF_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define NETIF_FRAME_MAX	1518	/* with a VLAN tag */

/* A frame from the host, to be transmitted. */
typedef void (*netif_tx_cb)(void *ctx, const uint8_t *frame, size_t len);
typedef void (*netif_log_cb)(const char *line);

struct netif;

struct netif_ops {
	void (*destroy)(struct netif *n);
	/* A descriptor that is readable when host frames wait, or -1. */
	int (*fd)(struct netif *n);
	/*
	 * Hands at most max waiting host frames to tx. Returns true if more
	 * are already waiting, which fd() may not signal again: call back
	 * once there is room for them.
	 */
	bool (*read)(struct netif *n, int max, netif_tx_cb tx, void *ctx);
	/* A received frame for the host. */
	void (*input)(struct netif *n, const uint8_t *frame, size_t len);
	void (*set_link)(struct netif *n, bool up);
	/* Optional timers; returns the next deadline in ms, or 0. */
	uint64_t (*tick)(struct netif *n, uint64_t now_ms, netif_tx_cb tx,
			 void *ctx);
	void (*status)(struct netif *n, char *buf, size_t len);
};

struct netif {
	const struct netif_ops *ops;
};

struct netif *netif_create(const char *kind, const uint8_t mac[6],
			   netif_log_cb log, char *err, size_t errlen);

/* Formats a line for a backend's log, which may be NULL. */
void netif_say(netif_log_cb log, const char *fmt, ...)
	__attribute__((format(printf, 2, 3)));

struct netif *netif_test_create(const uint8_t mac[6], netif_log_cb log);
struct netif *netif_feth_create(const uint8_t mac[6], netif_log_cb log,
				char *err, size_t errlen);
struct netif *netif_dext_create(const uint8_t mac[6], netif_log_cb log,
				char *err, size_t errlen);

#endif
