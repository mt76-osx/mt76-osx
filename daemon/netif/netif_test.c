/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Proves the data path without root: once the link is up it gets a DHCP lease,
 * resolves the router with ARP and pings it, then reports the result. The lease
 * is never configured on a host interface.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "netif.h"

#define PINGS		20
#define PING_INTERVAL	200
#define RETRY_MS	1000
#define MAX_TRIES	10

enum phase { OFF, DISCOVER, REQUEST, ARP, PING, DONE, FAILED };

struct netif_test {
	struct netif n;
	netif_log_cb log;
	uint8_t mac[6], gw_mac[6];
	uint32_t ip, gateway, server, netmask, xid;
	enum phase phase;
	int tries, sent, received;
	uint64_t next, last_now;
	uint64_t sent_at[PINGS];
	double rtt_sum, rtt_max;
	struct {		/* waits for tick() */
		uint8_t frame[NETIF_FRAME_MAX];
		size_t len;
	} reply;
};

static uint16_t rd16(const uint8_t *p) { return p[0] << 8 | p[1]; }
static uint32_t rd32(const uint8_t *p)
{
	return (uint32_t)p[0] << 24 | p[1] << 16 | p[2] << 8 | p[3];
}
static void wr16(uint8_t *p, uint16_t v) { p[0] = v >> 8; p[1] = v; }
static void wr32(uint8_t *p, uint32_t v) { wr16(p, v >> 16); wr16(p + 2, v); }

#define IPFMT		"%u.%u.%u.%u"
#define IPARG(a)	(a) >> 24, ((a) >> 16) & 255, ((a) >> 8) & 255, \
			(a) & 255

static uint16_t checksum(const uint8_t *p, size_t len)
{
	uint32_t sum = 0;

	for (size_t i = 0; i + 1 < len; i += 2)
		sum += rd16(p + i);
	if (len & 1)
		sum += p[len - 1] << 8;
	while (sum >> 16)
		sum = (sum & 0xffff) + (sum >> 16);
	return ~sum;
}

static size_t eth_hdr(struct netif_test *t, uint8_t *f, const uint8_t *dst,
		      uint16_t type)
{
	memcpy(f, dst, 6);
	memcpy(f + 6, t->mac, 6);
	wr16(f + 12, type);
	return 14;
}

static void ip_hdr(uint8_t *p, uint8_t proto, uint32_t src, uint32_t dst,
		   size_t payload)
{
	memset(p, 0, 20);
	p[0] = 0x45;
	wr16(p + 2, 20 + payload);
	p[8] = 64;
	p[9] = proto;
	wr32(p + 12, src);
	wr32(p + 16, dst);
	wr16(p + 10, checksum(p, 20));
}

static void send_dhcp(struct netif_test *t, int type, netif_tx_cb tx,
		      void *ctx)
{
	static const uint8_t broadcast[6] = { 255, 255, 255, 255, 255, 255 };
	uint8_t f[14 + 20 + 8 + 300] = {};
	uint8_t *ip = f + eth_hdr(t, f, broadcast, 0x0800);
	uint8_t *udp = ip + 20, *b = udp + 8, *o = b + 240;

	b[0] = 1;		/* BOOTREQUEST */
	b[1] = 1;
	b[2] = 6;
	wr32(b + 4, t->xid);
	wr16(b + 10, 0x8000);	/* answer by broadcast */
	memcpy(b + 28, t->mac, 6);
	wr32(b + 236, 0x63825363);
	*o++ = 53; *o++ = 1; *o++ = type;
	if (type == 3) {
		*o++ = 50; *o++ = 4; wr32(o, t->ip); o += 4;
		*o++ = 54; *o++ = 4; wr32(o, t->server); o += 4;
	}
	*o++ = 55; *o++ = 3; *o++ = 1; *o++ = 3; *o++ = 6;
	*o++ = 12; *o++ = 10; memcpy(o, "mt76-probe", 10); o += 10;
	*o++ = 255;

	wr16(udp, 68);
	wr16(udp + 2, 67);
	wr16(udp + 4, 8 + 300);	/* checksum 0 is allowed over IPv4 */
	ip_hdr(ip, 17, 0, 0xffffffff, 8 + 300);
	tx(ctx, f, sizeof(f));
}

static void send_arp(struct netif_test *t, uint16_t op, const uint8_t *dst,
		     const uint8_t *tha, uint32_t tpa, netif_tx_cb tx,
		     void *ctx)
{
	uint8_t f[42];
	uint8_t *a = f + eth_hdr(t, f, dst, 0x0806);

	wr16(a, 1);
	wr16(a + 2, 0x0800);
	a[4] = 6;
	a[5] = 4;
	wr16(a + 6, op);
	memcpy(a + 8, t->mac, 6);
	wr32(a + 14, t->ip);
	memcpy(a + 18, tha, 6);
	wr32(a + 24, tpa);
	tx(ctx, f, sizeof(f));
}

static void send_ping(struct netif_test *t, netif_tx_cb tx, void *ctx,
		      uint64_t now)
{
	uint8_t f[14 + 20 + 8 + 56] = {};
	uint8_t *ip = f + eth_hdr(t, f, t->gw_mac, 0x0800);
	uint8_t *icmp = ip + 20;

	icmp[0] = 8;
	wr16(icmp + 4, 0x4d54);
	wr16(icmp + 6, t->sent);
	for (int i = 0; i < 56; i++)
		icmp[8 + i] = i;
	wr16(icmp + 2, checksum(icmp, 64));
	ip_hdr(ip, 1, t->ip, t->gateway, 64);
	t->sent_at[t->sent++] = now;
	tx(ctx, f, sizeof(f));
}

/*
 * Replies are sent from tick(), so input() only records what has to happen
 * next; a pending ARP or echo request from the network is answered there too.
 */
static void handle_dhcp(struct netif_test *t, const uint8_t *b, size_t len)
{
	uint32_t yiaddr, router = 0, server = 0, mask = 0;
	int type = 0;

	if (len < 240 || b[0] != 2 || rd32(b + 4) != t->xid ||
	    memcmp(b + 28, t->mac, 6) || rd32(b + 236) != 0x63825363)
		return;
	yiaddr = rd32(b + 16);
	for (size_t i = 240; i < len && b[i] != 255;) {
		uint8_t code = b[i], n;

		if (!code) {
			i++;
			continue;
		}
		if (i + 2 > len || i + 2 + b[i + 1] > len)
			break;
		n = b[i + 1];
		if (code == 53 && n == 1)
			type = b[i + 2];
		else if (code == 3 && n >= 4)
			router = rd32(b + i + 2);
		else if (code == 54 && n == 4)
			server = rd32(b + i + 2);
		else if (code == 1 && n == 4)
			mask = rd32(b + i + 2);
		i += 2 + n;
	}

	if (type == 2 && t->phase == DISCOVER) {
		t->ip = yiaddr;
		t->server = server;
		t->gateway = router ? router : server;
		t->netmask = mask;
		t->phase = REQUEST;
		t->tries = 0;
		t->next = 0;
		netif_say(t->log, "DHCP offer " IPFMT, IPARG(yiaddr));
	} else if (type == 5 && t->phase == REQUEST) {
		t->ip = yiaddr;
		if (router)
			t->gateway = router;
		t->phase = ARP;
		t->tries = 0;
		t->next = 0;
		netif_say(t->log,
			  "DHCP lease " IPFMT " mask " IPFMT " router " IPFMT,
			  IPARG(t->ip), IPARG(t->netmask), IPARG(t->gateway));
	} else if (type == 6 && t->phase == REQUEST) {
		t->phase = DISCOVER;
		t->next = 0;
	}
}

static void test_input(struct netif *n, const uint8_t *f, size_t len)
{
	struct netif_test *t = (struct netif_test *)n;
	uint16_t type;

	if (len < 42 || t->phase == OFF)
		return;
	type = rd16(f + 12);

	if (type == 0x0806) {
		const uint8_t *a = f + 14;

		if (t->phase == ARP && rd16(a + 6) == 2 &&
		    rd32(a + 14) == t->gateway) {
			memcpy(t->gw_mac, a + 8, 6);
			t->phase = PING;
			t->next = 0;
		} else if (t->ip && rd16(a + 6) == 1 && rd32(a + 24) == t->ip &&
			   t->phase >= ARP) {
			uint8_t *r = t->reply.frame;

			memcpy(r, a + 8, 6);
			memcpy(r + 6, t->mac, 6);
			wr16(r + 12, 0x0806);
			memcpy(r + 14, a, 6);
			wr16(r + 20, 2);
			memcpy(r + 22, t->mac, 6);
			wr32(r + 28, t->ip);
			memcpy(r + 32, a + 8, 10);
			t->reply.len = 42;
		}
		return;
	}
	if (type != 0x0800 || (f[14] >> 4) != 4)
		return;
	{
		const uint8_t *ip = f + 14;
		size_t ihl = (ip[0] & 15) * 4;
		size_t total = rd16(ip + 2);

		if (ihl < 20 || total < ihl + 8 || total > len - 14)
			return;
		if (ip[9] == 17 && rd16(ip + ihl) == 67 &&
		    rd16(ip + ihl + 2) == 68) {
			handle_dhcp(t, ip + ihl + 8, total - ihl - 8);
		} else if (ip[9] == 1 && ip[ihl] == 0 && t->phase == PING &&
			   rd32(ip + 12) == t->gateway &&
			   rd16(ip + ihl + 4) == 0x4d54) {
			int seq = rd16(ip + ihl + 6);

			if (seq < t->sent && t->sent_at[seq]) {
				double rtt = t->last_now - t->sent_at[seq];

				t->sent_at[seq] = 0;
				t->received++;
				t->rtt_sum += rtt;
				if (rtt > t->rtt_max)
					t->rtt_max = rtt;
			}
		}
	}
}

static uint64_t test_tick(struct netif *n, uint64_t now, netif_tx_cb tx,
			  void *ctx)
{
	static const uint8_t broadcast[6] = { 255, 255, 255, 255, 255, 255 };
	static const uint8_t zero[6];
	struct netif_test *t = (struct netif_test *)n;

	t->last_now = now;
	if (t->reply.len) {
		size_t len = t->reply.len;

		t->reply.len = 0;
		tx(ctx, t->reply.frame, len);
	}
	if (t->phase == OFF || t->phase >= DONE)
		return 0;
	if (now < t->next)
		return now + 20;

	switch (t->phase) {
	case DISCOVER:
	case REQUEST:
	case ARP:
		if (++t->tries > MAX_TRIES) {
			netif_say(t->log, "link test FAILED: no %s answer",
				  t->phase == ARP ? "ARP" : "DHCP");
			t->phase = FAILED;
			return 0;
		}
		if (t->phase == ARP)
			send_arp(t, 1, broadcast, zero, t->gateway, tx, ctx);
		else
			send_dhcp(t, t->phase == DISCOVER ? 1 : 3, tx, ctx);
		t->next = now + RETRY_MS;
		break;
	case PING:
		if (t->sent < PINGS) {
			send_ping(t, tx, ctx, now);
			t->next = now + (t->sent < PINGS ? PING_INTERVAL :
							   RETRY_MS);
		} else {
			netif_say(t->log, "link test %s: ping " IPFMT
				  " %d/%d replies, rtt avg %.0f ms max %.0f ms",
				  t->received ? "PASSED" : "FAILED",
			    IPARG(t->gateway), t->received, PINGS,
			    t->received ? t->rtt_sum / t->received : 0,
			    t->rtt_max);
			t->phase = t->received ? DONE : FAILED;
		}
		break;
	default:
		break;
	}
	return now + 20;
}

static void test_set_link(struct netif *n, bool up)
{
	struct netif_test *t = (struct netif_test *)n;

	if (up && t->phase == OFF) {
		t->phase = DISCOVER;
		t->xid = arc4random();
		t->ip = 0;
		t->tries = t->sent = t->received = 0;
		t->rtt_sum = t->rtt_max = 0;
		t->next = 0;
	} else if (!up) {
		t->phase = OFF;
	}
}

static int test_fd(struct netif *n) { return -1; }
static bool test_read(struct netif *n, int max, netif_tx_cb tx, void *ctx)
{
	return false;
}
static void test_destroy(struct netif *n) { free(n); }

static void test_status(struct netif *n, char *buf, size_t len)
{
	static const char *const phases[] = {
		"link down", "dhcp discover", "dhcp request", "arp", "ping",
		"passed", "failed"
	};
	struct netif_test *t = (struct netif_test *)n;

	snprintf(buf, len,
		 "netif=test\ntest_phase=%s\ntest_ip=" IPFMT
		 "\ntest_router=" IPFMT "\ntest_ping=%d/%d\n",
		 phases[t->phase], IPARG(t->ip), IPARG(t->gateway),
		 t->received, t->sent);
}

static const struct netif_ops test_ops = {
	.destroy = test_destroy,
	.fd = test_fd,
	.read = test_read,
	.input = test_input,
	.set_link = test_set_link,
	.tick = test_tick,
	.status = test_status,
};

struct netif *netif_test_create(const uint8_t mac[6], netif_log_cb log)
{
	struct netif_test *t = calloc(1, sizeof(*t));

	if (!t)
		return NULL;
	t->n.ops = &test_ops;
	t->log = log;
	memcpy(t->mac, mac, 6);
	return &t->n;
}
