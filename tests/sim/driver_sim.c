/*
 * hostapd driver for the simulated radio in sim_radio.c, with a very small
 * router (DHCP, ARP, ping) behind the access point
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * It does what the kernel does for a real AP driver: CCMP for data, protected
 * management frames and BIP. Test results are the lines starting "sim-ap:".
 */

#include "includes.h"
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/un.h>

#include "common.h"
#include "eloop.h"
#include "common/ieee802_11_defs.h"
#include "driver.h"

#include "crypto.h"	/* the station's CCMP and BIP, from daemon/wlan */

#define SIM_FREQ	2412
#define ROUTER_IP	0xc0000201U	/* 192.0.2.1 */
#define LEASE_IP	0xc0000232U	/* 192.0.2.50 */

static const u8 sim_bssid[ETH_ALEN] = { 0x02, 0, 0, 0, 0x51, 0 };

struct sim_ap {
	struct hostapd_data *hapd;
	int sock;
	struct sockaddr_un sta_path;
	u8 *beacon;
	size_t beacon_len;
	u16 seq;

	bool sta_mfp, leased;
	bool have_ptk;
	u8 ptk[16];
	u64 ptk_tx_pn, ptk_rx_pn;
	u8 gtk[4][16];
	bool have_gtk[4];
	int gtk_idx;
	u64 gtk_tx_pn;
	u8 igtk[16];
	int igtk_idx;
	bool have_igtk;
	u64 igtk_pn;

	unsigned long up_protected;
	int gtk_replies_by_idx[4];
};

static void air_send(struct sim_ap *ap, const u8 *frame, size_t len)
{
	if (sendto(ap->sock, frame, len, 0, (struct sockaddr *) &ap->sta_path,
		   sizeof(ap->sta_path)) < 0) {
		/* the station is not running yet */
	}
}

static void set_seq(struct sim_ap *ap, u8 *frame)
{
	ap->seq = (ap->seq + 1) & 0xfff;
	WPA_PUT_LE16(frame + 22, ap->seq << 4);
}

static void beacon_timer(void *eloop_ctx, void *timeout_ctx)
{
	struct sim_ap *ap = eloop_ctx;

	if (ap->beacon) {
		set_seq(ap, ap->beacon);
		air_send(ap, ap->beacon, ap->beacon_len);
	}
	eloop_register_timeout(0, 102400, beacon_timer, ap, NULL);
}

/* Sends an LLC payload to the station, or to everyone. */
static void send_data(struct sim_ap *ap, const u8 *da, const u8 *sa,
		      u16 ethertype, const u8 *payload, size_t len,
		      bool encrypt)
{
	u8 frame[2000], out[2048];
	static const u8 snap[6] = { 0xaa, 0xaa, 0x03, 0, 0, 0 };
	size_t n = 24, m;
	bool group = da[0] & 1;

	if (len > sizeof(frame) - 32)
		return;
	os_memset(frame, 0, 24);
	frame[0] = 0x08;
	frame[1] = 0x02;	/* from the distribution system */
	os_memcpy(frame + 4, da, ETH_ALEN);
	os_memcpy(frame + 10, sim_bssid, ETH_ALEN);
	os_memcpy(frame + 16, sa, ETH_ALEN);
	set_seq(ap, frame);
	os_memcpy(frame + n, snap, sizeof(snap));
	WPA_PUT_BE16(frame + n + 6, ethertype);
	os_memcpy(frame + n + 8, payload, len);
	n += 8 + len;

	if (encrypt && group && ap->have_gtk[ap->gtk_idx]) {
		m = ccmp_protect(ap->gtk[ap->gtk_idx], ++ap->gtk_tx_pn,
				 ap->gtk_idx, frame, n, 24, out);
	} else if (encrypt && !group && ap->have_ptk) {
		m = ccmp_protect(ap->ptk, ++ap->ptk_tx_pn, 0, frame, n, 24,
				 out);
	} else {
		air_send(ap, frame, n);
		return;
	}
	if (m)
		air_send(ap, out, m);
}

/* The network behind the access point */

static const u8 router_mac[ETH_ALEN] = { 0x02, 0, 0, 0, 0x51, 0xfe };

static u16 ip_checksum(const u8 *p, size_t len)
{
	u32 sum = 0;
	size_t i;

	for (i = 0; i + 1 < len; i += 2)
		sum += WPA_GET_BE16(p + i);
	if (len & 1)
		sum += p[len - 1] << 8;
	while (sum >> 16)
		sum = (sum & 0xffff) + (sum >> 16);
	return ~sum;
}

static void router_encrypted_send(struct sim_ap *ap, const u8 *da, u16 type,
				  const u8 *p, size_t len)
{
	send_data(ap, da, router_mac, type, p, len, ap->have_ptk);
}

/* A broadcast ARP request: only a station with the group key can answer. */
static void gtk_probe_timer(void *eloop_ctx, void *timeout_ctx)
{
	struct sim_ap *ap = eloop_ctx;
	static const u8 broadcast[ETH_ALEN] =
		{ 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };
	u8 arp[28] = { 0, 1, 8, 0, 6, 4, 0, 1 };

	if (ap->leased) {
		os_memcpy(arp + 8, router_mac, ETH_ALEN);
		WPA_PUT_BE32(arp + 14, ROUTER_IP);
		WPA_PUT_BE32(arp + 24, LEASE_IP);
		send_data(ap, broadcast, router_mac, 0x0806, arp, sizeof(arp),
			  ap->have_ptk);
	}
	eloop_register_timeout(0, 500000, gtk_probe_timer, ap, NULL);
}

static void router_arp(struct sim_ap *ap, const u8 *p, size_t len)
{
	u8 r[28] = { 0, 1, 8, 0, 6, 4, 0, 2 };

	if (len < 28)
		return;
	if (WPA_GET_BE16(p + 6) == 2) {
		if (WPA_GET_BE32(p + 14) == LEASE_IP) {
			if (ap->gtk_replies_by_idx[ap->gtk_idx]++ == 0)
				printf("sim-ap: station answered a broadcast under GTK %d\n",
				       ap->gtk_idx);
		}
		return;
	}
	if (WPA_GET_BE32(p + 24) != ROUTER_IP)
		return;
	os_memcpy(r + 8, router_mac, ETH_ALEN);
	WPA_PUT_BE32(r + 14, ROUTER_IP);
	os_memcpy(r + 18, p + 8, 10);
	router_encrypted_send(ap, p + 8, 0x0806, r, sizeof(r));
}

static void router_udp_reply(struct sim_ap *ap, const u8 *da, const u8 *dhcp,
			     size_t dhcp_len)
{
	u8 p[600];
	size_t total = 28 + dhcp_len;

	os_memset(p, 0, 28);
	p[0] = 0x45;
	WPA_PUT_BE16(p + 2, total);
	p[8] = 64;
	p[9] = 17;
	WPA_PUT_BE32(p + 12, ROUTER_IP);
	WPA_PUT_BE32(p + 16, 0xffffffff);
	WPA_PUT_BE16(p + 10, ip_checksum(p, 20));
	WPA_PUT_BE16(p + 20, 67);
	WPA_PUT_BE16(p + 22, 68);
	WPA_PUT_BE16(p + 24, 8 + dhcp_len);
	os_memcpy(p + 28, dhcp, dhcp_len);
	router_encrypted_send(ap, da, 0x0800, p, total);
}

static void router_dhcp(struct sim_ap *ap, const u8 *sa, const u8 *d,
			size_t len)
{
	u8 r[300];
	u8 type = 0;
	size_t i, n;

	if (len < 244 || d[0] != 1)
		return;
	for (i = 240; i + 1 < len && d[i] != 255; ) {
		if (d[i] == 0) {
			i++;
			continue;
		}
		if (d[i] == 53 && d[i + 1] == 1 && i + 2 < len)
			type = d[i + 2];
		i += 2 + d[i + 1];
	}
	if (type != 1 && type != 3)
		return;
	os_memset(r, 0, sizeof(r));
	r[0] = 2;
	os_memcpy(r + 1, d + 1, 7);		/* htype, hlen, hops, xid */
	WPA_PUT_BE32(r + 16, LEASE_IP);
	os_memcpy(r + 28, d + 28, 16);		/* client hardware address */
	os_memcpy(r + 236, d + 236, 4);		/* magic cookie */
	n = 240;
	r[n++] = 53; r[n++] = 1; r[n++] = type == 1 ? 2 : 5;
	r[n++] = 54; r[n++] = 4; WPA_PUT_BE32(r + n, ROUTER_IP); n += 4;
	r[n++] = 1; r[n++] = 4; WPA_PUT_BE32(r + n, 0xffffff00); n += 4;
	r[n++] = 3; r[n++] = 4; WPA_PUT_BE32(r + n, ROUTER_IP); n += 4;
	r[n++] = 51; r[n++] = 4; WPA_PUT_BE32(r + n, 600); n += 4;
	r[n++] = 255;
	router_udp_reply(ap, sa, r, sizeof(r));
	if (type == 3) {
		ap->leased = true;
		printf("sim-ap: DHCP lease given\n");
	}
}

static void router_ipv4(struct sim_ap *ap, const u8 *sa, const u8 *p,
			size_t len)
{
	size_t ihl, total;
	u8 r[1600];

	if (len < 20 || (p[0] >> 4) != 4)
		return;
	ihl = (p[0] & 0x0f) * 4;
	total = WPA_GET_BE16(p + 2);
	if (ihl < 20 || total > len || total < ihl + 8 || total > sizeof(r))
		return;
	if (p[9] == 17 && WPA_GET_BE16(p + ihl + 2) == 67) {
		router_dhcp(ap, sa, p + ihl + 8, total - ihl - 8);
		return;
	}
	if (p[9] != 1 || p[ihl] != 8 || WPA_GET_BE32(p + 16) != ROUTER_IP)
		return;
	os_memcpy(r, p, total);
	os_memcpy(r + 12, p + 16, 4);
	os_memcpy(r + 16, p + 12, 4);
	WPA_PUT_BE16(r + 10, 0);
	WPA_PUT_BE16(r + 10, ip_checksum(r, ihl));
	r[ihl] = 0;
	WPA_PUT_BE16(r + ihl + 2, 0);
	WPA_PUT_BE16(r + ihl + 2, ip_checksum(r + ihl, total - ihl));
	router_encrypted_send(ap, sa, 0x0800, r, total);
}

/* Receive from the station */

static void rx_data(struct sim_ap *ap, u8 *f, size_t len)
{
	size_t hdrlen = 24;
	bool protected = f[1] & 0x40;
	const u8 *sa = f + 10, *llc;
	u16 type;

	if ((f[1] & 0x03) != 0x01 || !ether_addr_equal(f + 4, sim_bssid))
		return;
	if (f[0] & 0x80)
		hdrlen += 2;	/* QoS control */
	if (f[0] & 0x40)
		return;		/* null frames carry no data */
	if (protected) {
		u64 pn = 0;
		size_t n = 0;

		if (ap->have_ptk)
			n = ccmp_unprotect(ap->ptk, f, len, hdrlen, &pn);
		if (!n) {
			printf("sim-ap: ERROR cannot decrypt data from the station\n");
			return;
		}
		if (pn <= ap->ptk_rx_pn) {
			printf("sim-ap: ERROR the station reused packet number %llu\n",
			       (unsigned long long) pn);
			return;
		}
		ap->ptk_rx_pn = pn;
		len = n;
		if (ap->up_protected++ == 0)
			printf("sim-ap: first protected data frame decrypted\n");
	}
	if (len < hdrlen + 8)
		return;
	llc = f + hdrlen;
	type = WPA_GET_BE16(llc + 6);
	if (type == ETH_P_EAPOL) {
		drv_event_eapol_rx2(ap->hapd, sa, llc + 8, len - hdrlen - 8,
				    protected ? FRAME_ENCRYPTED :
				    FRAME_NOT_ENCRYPTED, -1);
		return;
	}
	if (ap->have_ptk && !protected) {
		printf("sim-ap: ERROR unprotected data (type 0x%04x) after the key was installed\n",
		       type);
		return;
	}
	if (type == 0x0806)
		router_arp(ap, llc + 8, len - hdrlen - 8);
	else if (type == 0x0800)
		router_ipv4(ap, sa, llc + 8, len - hdrlen - 8);
}

static void rx_mgmt(struct sim_ap *ap, u8 *f, size_t len)
{
	union wpa_event_data event;

	if (f[1] & 0x40) {
		u64 pn;
		size_t n = 0;

		if (ap->have_ptk)
			n = ccmp_unprotect(ap->ptk, f, len, 24, &pn);
		if (!n) {
			printf("sim-ap: ERROR cannot decrypt a management frame\n");
			return;
		}
		printf("sim-ap: protected management frame decrypted (subtype %u)\n",
		       f[0] >> 4);
		len = n;
	}
	os_memset(&event, 0, sizeof(event));
	event.rx_mgmt.frame = f;
	event.rx_mgmt.frame_len = len;
	event.rx_mgmt.freq = SIM_FREQ;
	event.rx_mgmt.ssi_signal = -40;
	wpa_supplicant_event(ap->hapd, EVENT_RX_MGMT, &event);
}

static void air_receive(int sock, void *eloop_ctx, void *sock_ctx)
{
	struct sim_ap *ap = eloop_ctx;
	u8 f[4096];
	ssize_t n = recv(sock, f, sizeof(f), 0);

	if (n < 24)
		return;
	if ((f[0] & 0x0c) == 0x00)
		rx_mgmt(ap, f, n);
	else if ((f[0] & 0x0c) == 0x08)
		rx_data(ap, f, n);
}

/* Transmit status, which hostapd needs to move a station along */

struct tx_report {
	size_t len;
	u8 frame[];
};

static void tx_status_timer(void *eloop_ctx, void *timeout_ctx)
{
	struct sim_ap *ap = eloop_ctx;
	struct tx_report *r = timeout_ctx;
	union wpa_event_data event;

	os_memset(&event, 0, sizeof(event));
	event.tx_status.type = WLAN_FC_TYPE_MGMT;
	event.tx_status.stype = r->frame[0] >> 4;
	event.tx_status.dst = r->frame + 4;
	event.tx_status.data = r->frame;
	event.tx_status.data_len = r->len;
	event.tx_status.ack = 1;
	event.tx_status.link_id = -1;
	wpa_supplicant_event(ap->hapd, EVENT_TX_STATUS, &event);
	os_free(r);
}

static void tx_mgmt(struct sim_ap *ap, const u8 *data, size_t len,
		    int no_encrypt)
{
	u8 plain[2000], out[2048];
	struct tx_report *r;
	unsigned int stype;
	bool group, robust;
	size_t n;

	if (len < 24 || len > sizeof(plain) - BIP_MMIE_LEN)
		return;
	os_memcpy(plain, data, len);
	set_seq(ap, plain);
	stype = plain[0] >> 4;
	group = plain[4] & 1;
	robust = stype == WLAN_FC_STYPE_DEAUTH ||
		stype == WLAN_FC_STYPE_DISASSOC ||
		(stype == WLAN_FC_STYPE_ACTION && len > 24 &&
		 plain[24] != WLAN_ACTION_PUBLIC);

	if (robust && group && ap->have_igtk) {
		n = bip_protect(ap->igtk, ap->igtk_idx, ++ap->igtk_pn, plain,
				len);
		air_send(ap, plain, n);
	} else if (robust && !group && !no_encrypt && ap->have_ptk &&
		   ap->sta_mfp) {
		n = ccmp_protect(ap->ptk, ++ap->ptk_tx_pn, 0, plain, len, 24,
				 out);
		printf("sim-ap: sending protected management (subtype %u)\n",
		       stype);
		if (n)
			air_send(ap, out, n);
	} else {
		air_send(ap, plain, len);
	}

	if (group)
		return;
	r = os_malloc(sizeof(*r) + len);
	if (!r)
		return;
	r->len = len;
	os_memcpy(r->frame, plain, len);
	eloop_register_timeout(0, 1000, tx_status_timer, ap, r);
}

/* Driver operations */

static void * sim_hapd_init(struct hostapd_data *hapd,
			    struct wpa_init_params *params)
{
	struct sim_ap *ap = os_zalloc(sizeof(*ap));
	const char *dir = getenv("MT76_SIM_DIR");
	struct sockaddr_un own;
	int size = 1 << 20;

	if (!ap || !dir)
		return NULL;
	setvbuf(stdout, NULL, _IOLBF, 0);
	ap->hapd = hapd;
	os_memset(&own, 0, sizeof(own));
	own.sun_family = AF_UNIX;
	os_snprintf(own.sun_path, sizeof(own.sun_path), "%s/ap.sock", dir);
	ap->sta_path = own;
	os_snprintf(ap->sta_path.sun_path, sizeof(ap->sta_path.sun_path),
		    "%s/sta.sock", dir);
	unlink(own.sun_path);
	ap->sock = socket(AF_UNIX, SOCK_DGRAM, 0);
	if (ap->sock < 0 ||
	    bind(ap->sock, (struct sockaddr *) &own, sizeof(own))) {
		perror("sim-ap: bind");
		os_free(ap);
		return NULL;
	}
	setsockopt(ap->sock, SOL_SOCKET, SO_RCVBUF, &size, sizeof(size));
	setsockopt(ap->sock, SOL_SOCKET, SO_SNDBUF, &size, sizeof(size));
	os_memcpy(params->own_addr, sim_bssid, ETH_ALEN);
	eloop_register_read_sock(ap->sock, air_receive, ap, NULL);
	eloop_register_timeout(0, 100000, beacon_timer, ap, NULL);
	eloop_register_timeout(0, 500000, gtk_probe_timer, ap, NULL);
	return ap;
}

static void sim_hapd_deinit(void *priv)
{
	struct sim_ap *ap = priv;

	eloop_cancel_timeout(beacon_timer, ap, NULL);
	eloop_cancel_timeout(gtk_probe_timer, ap, NULL);
	eloop_cancel_timeout(tx_status_timer, ap, ELOOP_ALL_CTX);
	eloop_unregister_read_sock(ap->sock);
	close(ap->sock);
	os_free(ap->beacon);
	os_free(ap);
}

static int sim_set_ap(void *priv, struct wpa_driver_ap_params *params)
{
	struct sim_ap *ap = priv;
	static const u8 tim[] = { WLAN_EID_TIM, 4, 0, 1, 0, 0 };
	size_t len = params->head_len + sizeof(tim) + params->tail_len;
	u8 *b = os_malloc(len);

	if (!b)
		return -1;
	os_memcpy(b, params->head, params->head_len);
	os_memcpy(b + params->head_len, tim, sizeof(tim));
	if (params->tail_len)
		os_memcpy(b + params->head_len + sizeof(tim), params->tail,
			  params->tail_len);
	os_free(ap->beacon);
	ap->beacon = b;
	ap->beacon_len = len;
	return 0;
}

static int sim_send_mlme(void *priv, const u8 *data, size_t data_len,
			 int noack, unsigned int freq, const u16 *csa_offs,
			 size_t csa_offs_len, int no_encrypt,
			 unsigned int wait, int link_id)
{
	tx_mgmt(priv, data, data_len, no_encrypt);
	return 0;
}

static int sim_send_eapol(void *priv, const u8 *addr, const u8 *data,
			  size_t data_len, int encrypt, const u8 *own_addr,
			  u32 flags, int link_id)
{
	send_data(priv, addr, sim_bssid, ETH_P_EAPOL, data, data_len,
		  encrypt);
	return 0;
}

static int sim_set_key(void *priv, struct wpa_driver_set_key_params *params)
{
	struct sim_ap *ap = priv;
	int idx = params->key_idx;
	bool pairwise = params->addr && !is_broadcast_ether_addr(params->addr);

	/* A key offered ahead of its use; like most drivers, decline. */
	if (params->key_flag & KEY_FLAG_NEXT)
		return -1;
	if (params->alg == WPA_ALG_NONE) {
		if (pairwise && ap->have_ptk)
			printf("sim-ap: pairwise key removed\n");
		if (pairwise)
			ap->have_ptk = false;
		else if (idx >= 0 && idx < 4)
			ap->have_gtk[idx] = false;
		return 0;
	}
	if (params->key_len < 16)
		return -1;
	if (params->alg == WPA_ALG_BIP_CMAC_128) {
		os_memcpy(ap->igtk, params->key, 16);
		ap->igtk_idx = idx;
		ap->have_igtk = true;
		ap->igtk_pn = 0;
		return 0;
	}
	if (params->alg != WPA_ALG_CCMP)
		return -1;
	if (pairwise) {
		os_memcpy(ap->ptk, params->key, 16);
		ap->have_ptk = true;
		ap->ptk_tx_pn = ap->ptk_rx_pn = 0;
		printf("sim-ap: pairwise key installed\n");
	} else if (idx >= 0 && idx < 4) {
		os_memcpy(ap->gtk[idx], params->key, 16);
		ap->have_gtk[idx] = true;
		ap->gtk_idx = idx;
		ap->gtk_replies_by_idx[idx] = 0;
		ap->gtk_tx_pn = 0;
		printf("sim-ap: group key %d installed\n", idx);
	}
	return 0;
}

static int sim_get_seqnum(const char *ifname, void *priv, const u8 *addr,
			  int idx, int link_id, u8 *seq)
{
	struct sim_ap *ap = priv;
	u64 pn = idx >= 4 ? ap->igtk_pn : ap->gtk_tx_pn;
	int i;

	for (i = 0; i < 6; i++)
		seq[i] = pn >> (8 * i);
	return 0;
}

static int sim_sta_add(void *priv, struct hostapd_sta_add_params *params)
{
	struct sim_ap *ap = priv;

	ap->sta_mfp = !!(params->flags & WPA_STA_MFP);
	return 0;
}

static int sim_sta_set_flags(void *priv, const u8 *addr,
			     unsigned int total_flags, unsigned int flags_or,
			     unsigned int flags_and)
{
	struct sim_ap *ap = priv;

	ap->sta_mfp = !!(total_flags & WPA_STA_MFP);
	return 0;
}

static int sim_sta_remove(void *priv, const u8 *addr)
{
	struct sim_ap *ap = priv;

	ap->have_ptk = false;
	ap->leased = false;
	return 0;
}

static int sim_sta_leave(struct sim_ap *ap, const u8 *own_addr,
			 const u8 *addr, u16 reason, u8 fc0)
{
	u8 f[26];

	os_memset(f, 0, sizeof(f));
	f[0] = fc0;
	os_memcpy(f + 4, addr, ETH_ALEN);
	os_memcpy(f + 10, own_addr, ETH_ALEN);
	os_memcpy(f + 16, own_addr, ETH_ALEN);
	WPA_PUT_LE16(f + 24, reason);
	tx_mgmt(ap, f, sizeof(f), 0);
	return 0;
}

static int sim_sta_deauth(void *priv, const u8 *own_addr, const u8 *addr,
			  u16 reason, int link_id)
{
	return sim_sta_leave(priv, own_addr, addr, reason, 0xc0);
}

static int sim_sta_disassoc(void *priv, const u8 *own_addr, const u8 *addr,
			    u16 reason, int link_id)
{
	return sim_sta_leave(priv, own_addr, addr, reason, 0xa0);
}

static int sim_get_capa(void *priv, struct wpa_driver_capa *capa)
{
	os_memset(capa, 0, sizeof(*capa));
	capa->key_mgmt = WPA_DRIVER_CAPA_KEY_MGMT_WPA2_PSK |
		WPA_DRIVER_CAPA_KEY_MGMT_PSK_SHA256 |
		WPA_DRIVER_CAPA_KEY_MGMT_SAE;
	capa->enc = WPA_DRIVER_CAPA_ENC_CCMP | WPA_DRIVER_CAPA_ENC_BIP;
	capa->auth = WPA_DRIVER_AUTH_OPEN;
	return 0;
}

const struct wpa_driver_ops wpa_driver_sim_ops = {
	.name = "sim",
	.desc = "simulated radio",
	.hapd_init = sim_hapd_init,
	.hapd_deinit = sim_hapd_deinit,
	.set_ap = sim_set_ap,
	.send_mlme = sim_send_mlme,
	.hapd_send_eapol = sim_send_eapol,
	.set_key = sim_set_key,
	.get_seqnum = sim_get_seqnum,
	.sta_add = sim_sta_add,
	.sta_set_flags = sim_sta_set_flags,
	.sta_remove = sim_sta_remove,
	.sta_deauth = sim_sta_deauth,
	.sta_disassoc = sim_sta_disassoc,
	.get_capa = sim_get_capa,
};
