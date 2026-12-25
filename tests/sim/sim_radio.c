/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Stands in for the USB and hardware layers so that the whole daemon can run
 * against hostapd. The "air" is a pair of datagram sockets in $MT76_SIM_DIR,
 * one 802.11 frame per datagram. Like the chip, this radio encrypts and
 * decrypts CCMP with whatever keys it is given.
 */
#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include "mt_usb.h"
#include "mt_dev.h"
#include "crypto.h"
#include "frames.h"

#define SIM_FREQ	2412	/* where the access point lives */
#define SIM_TXS		256

struct sim_key {
	bool set;
	enum mt_cipher cipher;
	uint8_t key[32];
};

struct mt_usb {
	int unused;
};

struct mt_dev {
	uint8_t mac[6];
	int sock;
	struct sockaddr_un ap;
	pthread_t thread;
	mt_dev_rx_cb rx_cb;
	void *ctx;
	volatile bool stopping;
	int freq;
	uint16_t seq;
	struct sim_key pair, group[4];
	uint64_t tx_pn;
	struct mt_tx_status txs[SIM_TXS];
	unsigned int txs_head, txs_tail;
};

static struct mt_usb sim_usb;

int mt_usb_open(mt_usb **out, char *err, size_t errlen)
{
	if (!getenv("MT76_SIM_DIR")) {
		snprintf(err, errlen, "MT76_SIM_DIR is not set");
		return -ENODEV;
	}
	*out = &sim_usb;
	return 0;
}

void mt_usb_close(mt_usb *u) {}
bool mt_usb_gone(const mt_usb *u) { return false; }
const char *mt_usb_description(const mt_usb *u) { return "simulated radio"; }
int mt_usb_speed_mbps(const mt_usb *u) { return 0; }
int mt_usb_tx_inflight(mt_usb *u) { return 0; }

void mt_dev_set_log_sink(void (*sink)(int level, const char *line)) {}

static void *rx_thread(void *arg)
{
	struct mt_dev *d = arg;
	uint8_t buf[4096];

	while (!d->stopping) {
		ssize_t n = recv(d->sock, buf, sizeof(buf), 0);

		if (n > 0 && !d->stopping)
			d->rx_cb(d->ctx, buf, n);
	}
	return NULL;
}

static void sim_addr(struct sockaddr_un *a, const char *name)
{
	memset(a, 0, sizeof(*a));
	a->sun_family = AF_UNIX;
	snprintf(a->sun_path, sizeof(a->sun_path), "%s/%s",
		 getenv("MT76_SIM_DIR"), name);
}

int mt_dev_open(mt_dev **out, struct mt_usb *usb, const char *firmware_dir,
		mt_dev_rx_cb rx_cb, void *ctx, char *err, size_t errlen)
{
	static const uint8_t mac[6] = { 0x02, 0x00, 0x00, 0x00, 0x51, 0x01 };
	struct mt_dev *d = calloc(1, sizeof(*d));
	struct timeval tv = { .tv_usec = 100000 };
	struct sockaddr_un own;
	int size = 1 << 20;

	memcpy(d->mac, mac, 6);
	d->rx_cb = rx_cb;
	d->ctx = ctx;
	d->freq = SIM_FREQ;
	sim_addr(&own, "sta.sock");
	sim_addr(&d->ap, "ap.sock");
	unlink(own.sun_path);
	d->sock = socket(AF_UNIX, SOCK_DGRAM, 0);
	if (d->sock < 0 || bind(d->sock, (struct sockaddr *)&own, sizeof(own))) {
		snprintf(err, errlen, "cannot bind %s: %s", own.sun_path,
			 strerror(errno));
		free(d);
		return -errno;
	}
	setsockopt(d->sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	setsockopt(d->sock, SOL_SOCKET, SO_RCVBUF, &size, sizeof(size));
	setsockopt(d->sock, SOL_SOCKET, SO_SNDBUF, &size, sizeof(size));
	pthread_create(&d->thread, NULL, rx_thread, d);
	*out = d;
	return 0;
}

void mt_dev_close(mt_dev *d)
{
	if (!d)
		return;
	d->stopping = true;
	pthread_join(d->thread, NULL);
	close(d->sock);
	free(d);
}

bool mt_dev_gone(const mt_dev *d) { return false; }
void mt_dev_macaddr(const mt_dev *d, uint8_t out[6]) { memcpy(out, d->mac, 6); }
bool mt_dev_has_vht(const mt_dev *d) { return true; }
const char *mt_dev_fw_version(const mt_dev *d) { return "simulated"; }

int mt_dev_channel_count(const mt_dev *d) { return 3; }

void mt_dev_channel_info(const mt_dev *d, int i, struct mt_chan_info *c)
{
	memset(c, 0, sizeof(*c));
	c->number = 1 + 5 * i;
	c->freq = 2412 + 25 * i;
}

int mt_dev_find_channel(const mt_dev *d, int freq)
{
	for (int i = 0; i < 3; i++)
		if (freq == 2412 + 25 * i)
			return i;
	return -1;
}

int mt_dev_start(mt_dev *d) { return 0; }

int mt_dev_set_channel(mt_dev *d, int freq, enum mt_width width, int center,
		       bool scanning)
{
	d->freq = freq;
	return 0;
}

void mt_dev_set_gain(mt_dev *d, int rssi) {}
void mt_dev_scan_done(mt_dev *d) {}
void mt_dev_calibrate(mt_dev *d, int rssi) {}
void mt_dev_mac_check(mt_dev *d) {}
void mt_dev_set_bssid(mt_dev *d, const uint8_t *bssid) {}
void mt_dev_set_bss_params(mt_dev *d, bool a, bool b, bool c, uint16_t m) {}
void mt_dev_set_edca(mt_dev *d, enum mt_ac ac, int a, int b, int c, int t) {}
void mt_dev_sta_add(mt_dev *d, const uint8_t addr[6]) {}
void mt_dev_set_rx_ba(mt_dev *d, int tid, bool on) {}

void mt_dev_sta_remove(mt_dev *d)
{
	memset(&d->pair, 0, sizeof(d->pair));
	memset(d->group, 0, sizeof(d->group));
}

int mt_dev_set_key(mt_dev *d, bool pairwise, int idx, enum mt_cipher cipher,
		   const uint8_t *key, size_t len, uint64_t tx_pn)
{
	struct sim_key *k = pairwise ? &d->pair : &d->group[idx & 3];

	if (len > sizeof(k->key))
		return -EINVAL;
	k->set = true;
	k->cipher = cipher;
	memcpy(k->key, key, len);
	if (pairwise)
		d->tx_pn = tx_pn;
	fprintf(stderr, "sim: %s key %d installed\n",
		pairwise ? "pairwise" : "group", idx);
	return 0;
}

void mt_dev_del_key(mt_dev *d, bool pairwise, int idx)
{
	struct sim_key *k = pairwise ? &d->pair : &d->group[idx & 3];

	memset(k, 0, sizeof(*k));
}

int mt_dev_tx(mt_dev *d, const uint8_t *frame, size_t len,
	      const struct mt_tx_params *p)
{
	uint8_t plain[2400], air[2432];
	const uint8_t *out = plain;
	size_t out_len = len;

	if (len < 24 || len > sizeof(plain))
		return -EINVAL;
	if (p->hw_encrypt && (!d->pair.set || d->pair.cipher != MT_CIPHER_CCMP))
		return -EACCES;
	memcpy(plain, frame, len);
	if (p->assign_seq) {
		d->seq = (d->seq + 1) & 0xfff;
		plain[22] = (d->seq << 4) & 0xff;
		plain[23] = d->seq >> 4;
	}
	if (p->hw_encrypt) {
		out_len = ccmp_protect(d->pair.key, ++d->tx_pn, 0, plain, len,
				       frame_hdrlen(plain, len), air);
		if (!out_len)
			return -EINVAL;
		out = air;
	}
	if (d->freq == SIM_FREQ)
		sendto(d->sock, out, out_len, 0, (struct sockaddr *)&d->ap,
		       sizeof(d->ap));

	if (!(frame[4] & 1) && d->txs_tail - d->txs_head < SIM_TXS) {
		struct mt_tx_status *st = &d->txs[d->txs_tail++ % SIM_TXS];

		memset(st, 0, sizeof(*st));
		st->wcid = p->station ? MT_WCID_AP : 0xff;
		st->success = true;
		st->ack_required = !p->no_ack;
		st->rate = p->rate;
		st->queued = mt_rate_index(&p->rate);
	}
	return 0;
}

void mt_dev_tx_flush(mt_dev *d, int timeout_ms) {}

bool mt_dev_read_tx_status(mt_dev *d, struct mt_tx_status *out)
{
	if (d->txs_head == d->txs_tail)
		return false;
	*out = d->txs[d->txs_head++ % SIM_TXS];
	return true;
}

int mt_dev_parse_rx(mt_dev *d, uint8_t *buf, size_t len, struct mt_rx_info *out)
{
	const struct sim_key *k;
	size_t hdrlen, n;
	uint64_t pn;
	int type, idx;

	memset(out, 0, sizeof(*out));
	if (d->freq != SIM_FREQ || len < 24)
		return -EAGAIN;
	out->frame = buf;
	out->len = len;
	out->signal = -40;
	out->rate.phy = MT_PHY_OFDM;

	/* Like the chip, decrypt protected data; management is left alone. */
	type = (buf[0] >> 2) & 3;
	if (type != 2 || !(buf[1] & 0x40))
		return 0;
	hdrlen = frame_hdrlen(buf, len);
	if (!hdrlen || len < hdrlen + CCMP_HDR_LEN + CCMP_MIC_LEN)
		return -EINVAL;
	idx = buf[hdrlen + 3] >> 6;
	k = (buf[4] & 1) ? &d->group[idx] : &d->pair;
	if (!k->set || k->cipher != MT_CIPHER_CCMP) {
		/* A broadcast on its way while the station connects or leaves
		 * is nothing odd. There is no pairwise key then either. */
		if ((buf[4] & 1) && !d->pair.set)
			return 0;
		fprintf(stderr, "sim: protected frame, no key %d (%s, seq %u)\n", idx,
			(buf[4] & 1) ? "group" : "pairwise",
			(unsigned)((buf[22] | buf[23] << 8) >> 4));
		return 0;
	}
	n = ccmp_unprotect(k->key, buf, len, hdrlen, &pn);
	if (!n) {
		fprintf(stderr, "sim: CCMP failure, key %d\n", idx);
		out->bad_crypto = true;
		return 0;
	}
	out->len = n;
	out->decrypted = true;
	out->has_pn = true;
	out->pn = pn;
	out->key_idx = idx;
	return 0;
}
