/*
 * wpa_supplicant l2_packet for the mt76 driver: EAPOL goes straight to the
 * in-process 802.11 layer instead of through a host network interface
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include "includes.h"

#include "common.h"
#include "l2_packet.h"
#include "mt76_daemon.h"

struct l2_packet_data {
	void (*rx_callback)(void *ctx, const u8 *src_addr,
			    const u8 *buf, size_t len);
	void *rx_callback_ctx;
	int l2_hdr;
	u8 own_addr[ETH_ALEN];
};

static struct l2_packet_data *eapol_l2;

void mt76_l2_rx_eapol(const u8 *src, const u8 *data, size_t len)
{
	struct l2_packet_data *l2 = eapol_l2;
	u8 *frame;

	if (!l2 || !l2->rx_callback)
		return;
	if (!l2->l2_hdr) {
		l2->rx_callback(l2->rx_callback_ctx, src, data, len);
		return;
	}
	frame = os_malloc(sizeof(struct l2_ethhdr) + len);
	if (!frame)
		return;
	os_memcpy(frame, l2->own_addr, ETH_ALEN);
	os_memcpy(frame + ETH_ALEN, src, ETH_ALEN);
	WPA_PUT_BE16(frame + 2 * ETH_ALEN, ETH_P_EAPOL);
	os_memcpy(frame + sizeof(struct l2_ethhdr), data, len);
	l2->rx_callback(l2->rx_callback_ctx, src, frame,
			sizeof(struct l2_ethhdr) + len);
	os_free(frame);
}

struct l2_packet_data * l2_packet_init(
	const char *ifname, const u8 *own_addr, unsigned short protocol,
	void (*rx_callback)(void *ctx, const u8 *src_addr,
			    const u8 *buf, size_t len),
	void *rx_callback_ctx, int l2_hdr)
{
	struct l2_packet_data *l2 = os_zalloc(sizeof(*l2));
	const u8 *mac = mt76_drv_mac();

	if (!l2)
		return NULL;
	l2->rx_callback = rx_callback;
	l2->rx_callback_ctx = rx_callback_ctx;
	l2->l2_hdr = l2_hdr;
	if (own_addr)
		os_memcpy(l2->own_addr, own_addr, ETH_ALEN);
	else if (mac)
		os_memcpy(l2->own_addr, mac, ETH_ALEN);
	if (protocol == ETH_P_EAPOL)
		eapol_l2 = l2;
	return l2;
}

struct l2_packet_data * l2_packet_init_bridge(
	const char *br_ifname, const char *ifname, const u8 *own_addr,
	unsigned short protocol,
	void (*rx_callback)(void *ctx, const u8 *src_addr,
			    const u8 *buf, size_t len),
	void *rx_callback_ctx, int l2_hdr)
{
	return NULL;
}

void l2_packet_deinit(struct l2_packet_data *l2)
{
	if (eapol_l2 == l2)
		eapol_l2 = NULL;
	os_free(l2);
}

int l2_packet_get_own_addr(struct l2_packet_data *l2, u8 *addr)
{
	os_memcpy(addr, l2->own_addr, ETH_ALEN);
	return 0;
}

int l2_packet_send(struct l2_packet_data *l2, const u8 *dst_addr, u16 proto,
		   const u8 *buf, size_t len)
{
	if (!l2)
		return -1;
	if (l2->l2_hdr) {
		const struct l2_ethhdr *eth = (const struct l2_ethhdr *) buf;

		if (len < sizeof(*eth) || be_to_host16(eth->h_proto) !=
		    ETH_P_EAPOL)
			return -1;
		return mt76_drv_send_eapol(eth->h_dest, buf + sizeof(*eth),
					   len - sizeof(*eth));
	}
	if (proto != ETH_P_EAPOL)
		return -1;
	return mt76_drv_send_eapol(dst_addr, buf, len);
}

int l2_packet_get_ip_addr(struct l2_packet_data *l2, char *buf, size_t len)
{
	return -1;
}

void l2_packet_notify_auth_start(struct l2_packet_data *l2)
{
}

int l2_packet_set_packet_filter(struct l2_packet_data *l2,
				enum l2_packet_filter_type type)
{
	return -1;
}
