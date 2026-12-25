/* SPDX-License-Identifier: GPL-3.0-or-later */
#include <errno.h>
#include <string.h>

#include "fake_dev.h"

static const int freqs[] = { 2412, 2437, 2462, 2472, 5180, 5200, 5220, 5240,
			     5260, 5745 };
#define NFREQ ((int)(sizeof(freqs) / sizeof(freqs[0])))

void fake_dev_init(mt_dev *d)
{
	static const uint8_t mac[6] = { 0x02, 0x11, 0x22, 0x33, 0x44, 0x55 };

	memset(d, 0, sizeof(*d));
	memcpy(d->mac, mac, 6);
}

struct fake_tx *fake_dev_pop(mt_dev *d)
{
	if (d->tx_head == d->tx_tail)
		return NULL;
	return &d->txq[d->tx_head++ % FAKE_TXQ];
}

bool mt_dev_gone(const mt_dev *d) { return false; }
void mt_dev_macaddr(const mt_dev *d, uint8_t out[6]) { memcpy(out, d->mac, 6); }
bool mt_dev_has_vht(const mt_dev *d) { return !d->no_vht; }
int mt_dev_channel_count(const mt_dev *d) { return NFREQ; }

void mt_dev_channel_info(const mt_dev *d, int i, struct mt_chan_info *c)
{
	memset(c, 0, sizeof(*c));
	c->freq = freqs[i];
	c->number = c->freq < 3000 ? (c->freq - 2407) / 5 :
				     (c->freq - 5000) / 5;
	c->radar = c->freq == 5260;
	c->no_ir = c->radar || c->freq == 2472;
}

int mt_dev_find_channel(const mt_dev *d, int freq)
{
	for (int i = 0; i < NFREQ; i++)
		if (freqs[i] == freq)
			return i;
	return -1;
}

int mt_dev_set_channel(mt_dev *d, int freq, enum mt_width width, int center,
		       bool scanning)
{
	/* While scanning, the calibration that takes so long is left out. */
	if (d->clock)
		*d->clock += scanning ? d->scan_tune_ms : d->tune_ms;
	d->calibrated += !scanning;
	if (d->fail_tunes) {
		d->fail_tunes--;
		return -ETIMEDOUT;
	}
	d->freq = freq;
	d->width = width;
	d->center = center;
	d->gain_set = false;
	return 0;
}

void mt_dev_set_gain(mt_dev *d, int rssi) { d->gain_set = true; }

void mt_dev_scan_done(mt_dev *d) {}
void mt_dev_calibrate(mt_dev *d, int rssi) { d->calibrations++; }
void mt_dev_mac_check(mt_dev *d) {}

void mt_dev_set_bssid(mt_dev *d, const uint8_t *bssid) {}
void mt_dev_set_bss_params(mt_dev *d, bool a, bool b, bool c, uint16_t m) {}
void mt_dev_set_edca(mt_dev *d, enum mt_ac ac, int a, int b, int c, int t) {}

void mt_dev_sta_add(mt_dev *d, const uint8_t addr[6])
{
	d->sta = true;
}

void mt_dev_sta_remove(mt_dev *d)
{
	d->sta = false;
	d->pair_key = false;
	memset(d->group_key, 0, sizeof(d->group_key));
}

void mt_dev_set_rx_ba(mt_dev *d, int tid, bool on) { d->rx_ba[tid] = on; }

int mt_dev_set_key(mt_dev *d, bool pairwise, int idx, enum mt_cipher cipher,
		   const uint8_t *key, size_t len, uint64_t pn)
{
	if (pairwise) {
		d->pair_key = true;
		d->pair_installs++;
	} else {
		d->group_key[idx] = true;
		d->group_installs++;
	}
	return 0;
}

void mt_dev_del_key(mt_dev *d, bool pairwise, int idx)
{
	if (pairwise)
		d->pair_key = false;
	else
		d->group_key[idx] = false;
}

int mt_dev_tx(mt_dev *d, const uint8_t *frame, size_t len,
	      const struct mt_tx_params *p)
{
	struct fake_tx *t = &d->txq[d->tx_tail % FAKE_TXQ];

	if (len > sizeof(t->frame))
		return -EINVAL;
	if (p->hw_encrypt && !d->pair_key)
		return -EACCES;
	/* As measured: at 80 MHz, the chip holds frames until then. */
	if (d->width == MT_WIDTH_80 && !d->gain_set)
		d->stuck++;
	memcpy(t->frame, frame, len);
	t->len = len;
	t->p = *p;
	t->freq = d->freq;
	d->tx_tail++;
	if (d->tx_tail - d->tx_head > FAKE_TXQ)
		d->tx_head = d->tx_tail - FAKE_TXQ;
	return 0;
}

void mt_dev_tx_flush(mt_dev *d, int timeout_ms) {}

int mt_dev_parse_rx(mt_dev *d, uint8_t *buf, size_t len, struct mt_rx_info *out)
{
	struct fake_rx_hdr h;

	if (len < sizeof(h))
		return -EINVAL;
	memcpy(&h, buf, sizeof(h));
	memset(out, 0, sizeof(*out));
	out->frame = buf + sizeof(h);
	out->len = len - sizeof(h);
	out->signal = h.signal;
	out->decrypted = h.decrypted;
	out->has_pn = h.has_pn;
	out->bad_crypto = h.bad_crypto;
	out->key_idx = h.key_idx;
	out->pn = h.pn;
	return 0;
}

bool mt_dev_read_tx_status(mt_dev *d, struct mt_tx_status *out)
{
	return false;
}
