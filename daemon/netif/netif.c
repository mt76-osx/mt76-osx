/* SPDX-License-Identifier: GPL-3.0-or-later */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "netif.h"

static void none_destroy(struct netif *n) { free(n); }
static int none_fd(struct netif *n) { return -1; }
static bool none_read(struct netif *n, int max, netif_tx_cb tx, void *ctx)
{
	return false;
}
static void none_input(struct netif *n, const uint8_t *f, size_t len) {}
static void none_link(struct netif *n, bool up) {}

static void none_status(struct netif *n, char *buf, size_t len)
{
	snprintf(buf, len, "netif=none\n");
}

static const struct netif_ops none_ops = {
	.destroy = none_destroy,
	.fd = none_fd,
	.read = none_read,
	.input = none_input,
	.set_link = none_link,
	.status = none_status,
};

struct netif *netif_create(const char *kind, const uint8_t mac[6],
			   netif_log_cb log, char *err, size_t errlen)
{
	struct netif *n;

	if (!strcmp(kind, "test"))
		return netif_test_create(mac, log);
	if (!strcmp(kind, "feth"))
		return netif_feth_create(mac, log, err, errlen);
	if (!strcmp(kind, "dext"))
		return netif_dext_create(mac, log, err, errlen);
	if (!strcmp(kind, "none")) {
		n = calloc(1, sizeof(*n));
		if (n)
			n->ops = &none_ops;
		return n;
	}
	snprintf(err, errlen, "unknown network backend \"%s\"", kind);
	return NULL;
}
