/* SPDX-License-Identifier: GPL-3.0-or-later AND BSD-3-Clause-Clear */
/*
 * Device bring-up and MAC programming for MT76x2U.
 *
 * Power-on, firmware load, PHY, calibration and EEPROM handling are the
 * unmodified upstream files in third_party/mt76. The functions here replace
 * the parts of mt76x02_mac.c, mt76x02_util.c and mt76x2/usb_main.c that are
 * tied to mac80211. They are ported from those files (BSD-3-Clause-Clear,
 * Copyright (C) Felix Fietkau, Lorenzo Bianconi, Stanislaw Gruszka).
 */
#include "mt76x2u.h"
#include "mt76x02_dma.h"
#include "mt76x02_phy.h"
#include "mt76x02_usb.h"

#include "mt_bus.h"
#include "mt_dev.h"
#include "mt_frame.h"
#include "../usb/mt_usb.h"

/* Hardware BSS index of a station interface, see mt76x02_add_interface(). */
#define STA_VIF_IDX	8
#define GROUP_WCID	MT_VIF_WCID(STA_VIF_IDX)

#define RX_URBS		32
#define RX_URB_SIZE	16384

/* How long a channel change waits for queued frames, as in Linux. */
#define TUNE_FLUSH_MS	200

static const u8 chan_2g[] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13 };
static const u8 chan_5g[] = {
	36, 40, 44, 48, 52, 56, 60, 64,
	100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 144,
	149, 153, 157, 161, 165,
};

#define N_2G	((int)ARRAY_SIZE(chan_2g))
#define N_5G	((int)ARRAY_SIZE(chan_5g))

struct mt_dev {
	struct mt76x02_dev x; /* must be first */
	struct ieee80211_hw hw;
	struct wiphy wiphy;
	struct device device;
	struct ieee80211_channel channels[N_2G + N_5G];
	u8 mcu_resp[MCU_RESP_URB_SIZE];
	int avg_rssi;
	bool vht;
	u8 tx_hw_key_idx;	/* pairwise key slot, 0xff when none */
	/* Installed ciphers; they decide how a received IV is laid out. */
	enum mt_cipher pair_cipher;
	enum mt_cipher group_cipher[4];
};

static mt_dev *to_mt_dev(struct mt76x02_dev *x)
{
	return container_of(x, struct mt_dev, x);
}

/* Hooks called from the vendored usb_init.c */

int mt76x02_init_device(struct mt76x02_dev *dev)
{
	mt_dev *d = to_mt_dev(dev);

	dev->slottime = 9;
	dev->mphy.chainmask = 0x202;
	dev->mphy.antenna_mask = 3;
	dev->mphy.sband_2g.sband.channels = d->channels;
	dev->mphy.sband_2g.sband.n_channels = N_2G;
	dev->mphy.sband_5g.sband.channels = d->channels + N_2G;
	dev->mphy.sband_5g.sband.n_channels = N_5G;
	return 0;
}

int mt76u_alloc_queues(struct mt76_dev *dev)
{
	(void)dev;
	return 0;
}

void mt76u_queues_deinit(struct mt76_dev *dev)
{
	(void)dev;
}

int mt76_register_device(struct mt76_dev *dev, bool vht,
			 struct ieee80211_rate *rates, int n_rates)
{
	to_mt_dev(container_of(dev, struct mt76x02_dev, mt76))->vht = vht;
	(void)rates;
	(void)n_rates;
	return 0;
}

void mt76x02_init_debugfs(struct mt76x02_dev *dev)
{
	(void)dev;
}

/* A station never sends beacons. */
void mt76x02u_init_beacon_config(struct mt76x02_dev *dev)
{
	(void)dev;
}

/* Only the mt76x2u_ops table in usb_main.c needs the rate table. */
struct ieee80211_rate mt76x02_rates[12];

/* Only mt76x2_phy_update_channel_gain() asks. */
int mt76_get_min_avg_rssi(struct mt76_dev *dev, u8 phy_idx)
{
	mt_dev *d = to_mt_dev(container_of(dev, struct mt76x02_dev, mt76));
	const struct cfg80211_chan_def *def = &d->x.mphy.chandef;

	(void)phy_idx;
	/*
	 * What it sets up for strong signals leaves the chip deaf on 5 GHz
	 * unless the channel is 80 MHz wide, so report a weaker one there.
	 */
	if (def->chan && def->chan->band == NL80211_BAND_5GHZ &&
	    def->width != NL80211_CHAN_WIDTH_80)
		return min(d->avg_rssi, mt76x02_get_rssi_gain_thresh(&d->x));
	return d->avg_rssi;
}

/* Radar detection is for access points. */
void mt76x02_phy_dfs_adjust_agc(struct mt76x02_dev *dev)
{
	(void)dev;
}

/* MAC tables */

void mt76x02_mac_set_bssid(struct mt76x02_dev *dev, u8 idx, const u8 *addr)
{
	idx &= 7;
	mt76_wr(dev, MT_MAC_APC_BSSID_L(idx), get_unaligned_le32(addr));
	mt76_rmw_field(dev, MT_MAC_APC_BSSID_H(idx), MT_MAC_APC_BSSID_H_ADDR,
		       get_unaligned_le16(addr + 4));
}

void mt76x02_mac_setaddr(struct mt76x02_dev *dev, const u8 *addr)
{
	static const u8 zero[ETH_ALEN] = {};
	int i;

	memcpy(dev->mphy.macaddr, addr, ETH_ALEN);

	if ((dev->mphy.macaddr[0] & 1) ||
	    !memcmp(dev->mphy.macaddr, zero, ETH_ALEN)) {
		arc4random_buf(dev->mphy.macaddr, ETH_ALEN);
		dev->mphy.macaddr[0] &= 0xfe;
		dev->mphy.macaddr[0] |= 0x02;
		mt_log(MT_LOG_WARN, "invalid MAC in EEPROM, using a random one");
	}

	mt76_wr(dev, MT_MAC_ADDR_DW0, get_unaligned_le32(dev->mphy.macaddr));
	mt76_wr(dev, MT_MAC_ADDR_DW1,
		get_unaligned_le16(dev->mphy.macaddr + 4) |
		FIELD_PREP(MT_MAC_ADDR_DW1_U2ME_MASK, 0xff));

	mt76_wr(dev, MT_MAC_BSSID_DW0,
		get_unaligned_le32(dev->mphy.macaddr));
	mt76_wr(dev, MT_MAC_BSSID_DW1,
		get_unaligned_le16(dev->mphy.macaddr + 4) |
		FIELD_PREP(MT_MAC_BSSID_DW1_MBSS_MODE, 3) |
		MT_MAC_BSSID_DW1_MBSS_LOCAL_BIT);
	mt76_rmw_field(dev, MT_MAC_BSSID_DW1, MT_MAC_BSSID_DW1_MBEACON_N, 7);

	for (i = 0; i < 16; i++)
		mt76x02_mac_set_bssid(dev, i, zero);
}

void mt76x02_mac_wcid_setup(struct mt76x02_dev *dev, u8 idx, u8 vif_idx,
			    u8 *mac)
{
	u8 addr[8] = {};
	u32 attr;

	attr = FIELD_PREP(MT_WCID_ATTR_BSS_IDX, vif_idx & 7) |
	       FIELD_PREP(MT_WCID_ATTR_BSS_IDX_EXT, !!(vif_idx & 8));

	mt76_wr(dev, MT_WCID_ATTR(idx), attr);

	if (idx >= 128)
		return;

	if (mac)
		memcpy(addr, mac, ETH_ALEN);

	mt76_wr_copy(dev, MT_WCID_ADDR(idx), addr, sizeof(addr));
}

static void shared_key_write(struct mt76x02_dev *dev, u8 vif_idx, u8 key_idx,
			     u32 cipher, const u8 key_data[32])
{
	u32 val;

	val = mt76_rr(dev, MT_SKEY_MODE(vif_idx));
	val &= ~(MT_SKEY_MODE_MASK << MT_SKEY_MODE_SHIFT(vif_idx, key_idx));
	val |= cipher << MT_SKEY_MODE_SHIFT(vif_idx, key_idx);
	mt76_wr(dev, MT_SKEY_MODE(vif_idx), val);

	mt76_wr_copy(dev, MT_SKEY(vif_idx, key_idx), key_data, 32);
}

/* usb_init.c calls this with a NULL key to clear the table. */
int mt76x02_mac_shared_key_setup(struct mt76x02_dev *dev, u8 vif_idx,
				 u8 key_idx, struct ieee80211_key_conf *key)
{
	static const u8 zero[32] = {};

	(void)key;
	shared_key_write(dev, vif_idx, key_idx, MT76X02_CIPHER_NONE, zero);
	return 0;
}

static u32 hw_cipher(enum mt_cipher c)
{
	switch (c) {
	case MT_CIPHER_TKIP:
		return MT76X02_CIPHER_TKIP;
	case MT_CIPHER_CCMP:
		return MT76X02_CIPHER_AES_CCMP;
	default:
		return MT76X02_CIPHER_NONE;
	}
}

static void wcid_key_write(struct mt76x02_dev *dev, u8 wcid, bool pairwise,
			   int key_idx, u32 cipher, const u8 key_data[32],
			   u64 pn)
{
	u8 iv_data[8] = {};

	mt76_wr_copy(dev, MT_WCID_KEY(wcid), key_data, 32);
	mt76_rmw_field(dev, MT_WCID_ATTR(wcid), MT_WCID_ATTR_PKEY_MODE, cipher);

	if (cipher != MT76X02_CIPHER_NONE) {
		mt76_rmw_field(dev, MT_WCID_ATTR(wcid), MT_WCID_ATTR_PAIRWISE,
			       pairwise);

		iv_data[3] = key_idx << 6;
		iv_data[3] |= 0x20; /* extended IV */
		put_unaligned_le32(pn >> 16, &iv_data[4]);

		if (cipher == MT76X02_CIPHER_TKIP) {
			iv_data[0] = (pn >> 8) & 0xff;
			iv_data[1] = (iv_data[0] | 0x20) & 0x7f;
			iv_data[2] = pn & 0xff;
		} else {
			put_unaligned_le16(pn & 0xffff, &iv_data[0]);
		}
	}

	mt76_wr_copy(dev, MT_WCID_IV(wcid), iv_data, sizeof(iv_data));
}

/* The chip throws away frames for the access point, also those it holds. */
static void set_tx_drop(struct mt76x02_dev *dev, bool drop)
{
	mt76_rmw(dev, MT_WCID_DROP(MT_WCID_AP), MT_WCID_DROP_MASK(MT_WCID_AP),
		 drop ? MT_WCID_DROP_MASK(MT_WCID_AP) : 0);
}

int mt_dev_set_key(mt_dev *d, bool pairwise, int key_idx, enum mt_cipher cipher,
		   const uint8_t *key, size_t key_len, uint64_t tx_pn)
{
	struct mt76x02_dev *dev = &d->x;
	u8 key_data[32] = {};

	if (cipher == MT_CIPHER_NONE || key_len > sizeof(key_data) ||
	    key_idx < 0 || key_idx > 3)
		return -EOPNOTSUPP;
	if ((cipher == MT_CIPHER_CCMP && key_len != 16) ||
	    (cipher == MT_CIPHER_TKIP && key_len != 32))
		return -EINVAL;

	memcpy(key_data, key, key_len);

	if (pairwise) {
		wcid_key_write(dev, MT_WCID_AP, true, key_idx,
			       hw_cipher(cipher), key_data, tx_pn);
		d->tx_hw_key_idx = key_idx;
		d->pair_cipher = cipher;
		set_tx_drop(dev, false);
	} else {
		d->group_cipher[key_idx] = cipher;
		wcid_key_write(dev, GROUP_WCID, false, key_idx,
			       hw_cipher(cipher), key_data, tx_pn);
		shared_key_write(dev, STA_VIF_IDX, key_idx, hw_cipher(cipher),
				 key_data);
	}
	memset_s(key_data, sizeof(key_data), 0, sizeof(key_data));
	/* Let frames decrypted with the previous key arrive over USB. */
	msleep(2);
	return 0;
}

void mt_dev_del_key(mt_dev *d, bool pairwise, int key_idx)
{
	static const u8 zero[32] = {};
	struct mt76x02_dev *dev = &d->x;

	if (key_idx < 0 || key_idx > 3)
		return;
	if (pairwise) {
		if (d->tx_hw_key_idx != key_idx)
			return;
		/*
		 * Without the key, the chip would send the encrypted frames it
		 * still holds in the clear, as in CVE-2019-15126. They go
		 * first, and none follow until there is a new key or station.
		 */
		set_tx_drop(dev, true);
		mt_dev_tx_flush(d, 50);
		wcid_key_write(dev, MT_WCID_AP, true, 0, MT76X02_CIPHER_NONE,
			       zero, 0);
		d->tx_hw_key_idx = 0xff;
		d->pair_cipher = MT_CIPHER_NONE;
	} else {
		d->group_cipher[key_idx] = MT_CIPHER_NONE;
		shared_key_write(dev, STA_VIF_IDX, key_idx,
				 MT76X02_CIPHER_NONE, zero);
	}
}

void mt_dev_sta_add(mt_dev *d, const uint8_t addr[6])
{
	struct mt76x02_dev *dev = &d->x;
	u8 mac[6];

	memcpy(mac, addr, 6);
	mt76x02_mac_wcid_setup(dev, MT_WCID_AP, STA_VIF_IDX, mac);
	set_tx_drop(dev, false);
	d->tx_hw_key_idx = 0xff;
}

void mt_dev_sta_remove(mt_dev *d)
{
	struct mt76x02_dev *dev = &d->x;
	int i;

	mt_dev_del_key(d, true, d->tx_hw_key_idx == 0xff ? 0 : d->tx_hw_key_idx);
	for (i = 0; i < 4; i++)
		mt_dev_del_key(d, false, i);
	mt76x02_mac_wcid_setup(dev, MT_WCID_AP, 0, NULL);
	/* clear the block-ack session bits */
	mt76_wr(dev, MT_WCID_ADDR(MT_WCID_AP) + 4, 0);
}

void mt_dev_set_rx_ba(mt_dev *d, int tid, bool on)
{
	struct mt76x02_dev *dev = &d->x;

	if (tid < 0 || tid > 15)
		return;
	if (on)
		mt76_set(dev, MT_WCID_ADDR(MT_WCID_AP) + 4, BIT(16 + tid));
	else
		mt76_clear(dev, MT_WCID_ADDR(MT_WCID_AP) + 4, BIT(16 + tid));
}

void mt_dev_set_bssid(mt_dev *d, const uint8_t *bssid)
{
	static const u8 zero[ETH_ALEN] = {};

	mt76x02_mac_set_bssid(&d->x, STA_VIF_IDX, bssid ? bssid : zero);
}

static void set_tx_protection(struct mt76x02_dev *dev, bool legacy_prot,
			      int ht_mode)
{
	int mode = ht_mode & 0x3;
	bool non_gf = !!(ht_mode & 0x4);
	u32 prot[6];
	u32 vht_prot[3];
	int i;
	u16 rts_thr;

	for (i = 0; i < (int)ARRAY_SIZE(prot); i++) {
		prot[i] = mt76_rr(dev, MT_CCK_PROT_CFG + i * 4);
		prot[i] &= ~MT_PROT_CFG_CTRL;
		if (i >= 2)
			prot[i] &= ~MT_PROT_CFG_RATE;
	}

	for (i = 0; i < (int)ARRAY_SIZE(vht_prot); i++) {
		vht_prot[i] = mt76_rr(dev, MT_TX_PROT_CFG6 + i * 4);
		vht_prot[i] &= ~(MT_PROT_CFG_CTRL | MT_PROT_CFG_RATE);
	}

	rts_thr = mt76_get_field(dev, MT_TX_RTS_CFG, MT_TX_RTS_CFG_THRESH);

	if (rts_thr != 0xffff)
		prot[0] |= MT_PROT_CTRL_RTS_CTS;

	if (legacy_prot) {
		prot[1] |= MT_PROT_CTRL_CTS2SELF;

		prot[2] |= MT_PROT_RATE_CCK_11;
		prot[3] |= MT_PROT_RATE_CCK_11;
		prot[4] |= MT_PROT_RATE_CCK_11;
		prot[5] |= MT_PROT_RATE_CCK_11;

		vht_prot[0] |= MT_PROT_RATE_CCK_11;
		vht_prot[1] |= MT_PROT_RATE_CCK_11;
		vht_prot[2] |= MT_PROT_RATE_CCK_11;
	} else {
		if (rts_thr != 0xffff)
			prot[1] |= MT_PROT_CTRL_RTS_CTS;

		prot[2] |= MT_PROT_RATE_OFDM_24;
		prot[3] |= MT_PROT_RATE_DUP_OFDM_24;
		prot[4] |= MT_PROT_RATE_OFDM_24;
		prot[5] |= MT_PROT_RATE_DUP_OFDM_24;

		vht_prot[0] |= MT_PROT_RATE_OFDM_24;
		vht_prot[1] |= MT_PROT_RATE_DUP_OFDM_24;
		vht_prot[2] |= MT_PROT_RATE_SGI_OFDM_24;
	}

	switch (mode) {
	case 1: /* non-member protection */
	case 3: /* non-HT mixed */
		prot[2] |= MT_PROT_CTRL_RTS_CTS;
		prot[3] |= MT_PROT_CTRL_RTS_CTS;
		prot[4] |= MT_PROT_CTRL_RTS_CTS;
		prot[5] |= MT_PROT_CTRL_RTS_CTS;
		vht_prot[0] |= MT_PROT_CTRL_RTS_CTS;
		vht_prot[1] |= MT_PROT_CTRL_RTS_CTS;
		vht_prot[2] |= MT_PROT_CTRL_RTS_CTS;
		break;
	case 2: /* 20 MHz protection */
		prot[3] |= MT_PROT_CTRL_RTS_CTS;
		prot[5] |= MT_PROT_CTRL_RTS_CTS;
		vht_prot[1] |= MT_PROT_CTRL_RTS_CTS;
		vht_prot[2] |= MT_PROT_CTRL_RTS_CTS;
		break;
	}

	if (non_gf) {
		prot[4] |= MT_PROT_CTRL_RTS_CTS;
		prot[5] |= MT_PROT_CTRL_RTS_CTS;
	}

	for (i = 0; i < (int)ARRAY_SIZE(prot); i++)
		mt76_wr(dev, MT_CCK_PROT_CFG + i * 4, prot[i]);

	for (i = 0; i < (int)ARRAY_SIZE(vht_prot); i++)
		mt76_wr(dev, MT_TX_PROT_CFG6 + i * 4, vht_prot[i]);
}

void mt_dev_set_bss_params(mt_dev *d, bool short_slot, bool short_preamble,
			   bool cts_protection, uint16_t ht_op_mode)
{
	struct mt76x02_dev *dev = &d->x;
	u8 sifs, ackto;

	set_tx_protection(dev, cts_protection, ht_op_mode);

	if (short_preamble)
		mt76_set(dev, MT_AUTO_RSP_CFG, MT_AUTO_RSP_PREAMB_SHORT);
	else
		mt76_clear(dev, MT_AUTO_RSP_CFG, MT_AUTO_RSP_PREAMB_SHORT);

	dev->slottime = short_slot ? 9 : 20;
	mt76_rmw_field(dev, MT_BKOFF_SLOT_CFG, MT_BKOFF_SLOT_CFG_SLOTTIME,
		       dev->slottime);
	sifs = mt76_get_field(dev, MT_XIFS_TIME_CFG,
			      MT_XIFS_TIME_CFG_OFDM_SIFS);
	ackto = dev->slottime + sifs;
	mt76_rmw_field(dev, MT_TX_TIMEOUT_CFG, MT_TX_TIMEOUT_CFG_ACKTO, ackto);
}

void mt_dev_set_edca(mt_dev *d, enum mt_ac ac, int aifsn, int cwmin_exp,
		     int cwmax_exp, int txop_32us)
{
	struct mt76x02_dev *dev = &d->x;
	u8 qid = ac;
	u32 val;

	val = FIELD_PREP(MT_EDCA_CFG_TXOP, txop_32us) |
	      FIELD_PREP(MT_EDCA_CFG_AIFSN, aifsn) |
	      FIELD_PREP(MT_EDCA_CFG_CWMIN, cwmin_exp) |
	      FIELD_PREP(MT_EDCA_CFG_CWMAX, cwmax_exp);
	mt76_wr(dev, MT_EDCA_CFG_AC(qid), val);

	val = mt76_rr(dev, MT_WMM_TXOP(qid));
	val &= ~(MT_WMM_TXOP_MASK << MT_WMM_TXOP_SHIFT(qid));
	val |= (u32)txop_32us << MT_WMM_TXOP_SHIFT(qid);
	mt76_wr(dev, MT_WMM_TXOP(qid), val);

	val = mt76_rr(dev, MT_WMM_AIFSN);
	val &= ~(MT_WMM_AIFSN_MASK << MT_WMM_AIFSN_SHIFT(qid));
	val |= (u32)aifsn << MT_WMM_AIFSN_SHIFT(qid);
	mt76_wr(dev, MT_WMM_AIFSN, val);

	val = mt76_rr(dev, MT_WMM_CWMIN);
	val &= ~(MT_WMM_CWMIN_MASK << MT_WMM_CWMIN_SHIFT(qid));
	val |= (u32)cwmin_exp << MT_WMM_CWMIN_SHIFT(qid);
	mt76_wr(dev, MT_WMM_CWMIN, val);

	val = mt76_rr(dev, MT_WMM_CWMAX);
	val &= ~(MT_WMM_CWMAX_MASK << MT_WMM_CWMAX_SHIFT(qid));
	val |= (u32)cwmax_exp << MT_WMM_CWMAX_SHIFT(qid);
	mt76_wr(dev, MT_WMM_CWMAX, val);
}

static void mac_reset_counters(struct mt76x02_dev *dev)
{
	int i;

	mt76_rr(dev, MT_RX_STAT_0);
	mt76_rr(dev, MT_RX_STAT_1);
	mt76_rr(dev, MT_RX_STAT_2);
	mt76_rr(dev, MT_TX_STA_0);
	mt76_rr(dev, MT_TX_STA_1);
	mt76_rr(dev, MT_TX_STA_2);

	for (i = 0; i < 16; i++)
		mt76_rr(dev, MT_TX_AGG_CNT(i));

	for (i = 0; i < 16; i++)
		mt76_rr(dev, MT_TX_STAT_FIFO);
}

static void mac_cc_reset(struct mt76x02_dev *dev)
{
	mt76_wr(dev, MT_CH_TIME_CFG,
		MT_CH_TIME_CFG_TIMER_EN |
		MT_CH_TIME_CFG_TX_AS_BUSY |
		MT_CH_TIME_CFG_RX_AS_BUSY |
		MT_CH_TIME_CFG_NAV_AS_BUSY |
		MT_CH_TIME_CFG_EIFS_AS_BUSY |
		MT_CH_CCA_RC_EN |
		FIELD_PREP(MT_CH_TIME_CFG_CH_TIMER_CLR, 1));

	mt76_rr(dev, MT_CH_BUSY);
	mt76_rr(dev, MT_CH_IDLE);
}

/*
 * Called by usb_phy.c after calibration. This port does not run the adaptive
 * energy-detect monitor, so only the static setup of mt76x02_edcca_init().
 */
void mt76x02_edcca_init(struct mt76x02_dev *dev)
{
	u32 data;

	mt76_set(dev, MT_TX_LINK_CFG, MT_TX_CFACK_EN);
	mt76_clear(dev, MT_TXOP_CTRL_CFG, MT_TXOP_ED_CCA_EN);
	mt76_wr(dev, MT_BBP(AGC, 2), 0x00007070);
	mt76_set(dev, MT_TXOP_HLDR_ET, MT_TXOP_HLDR_TX40M_BLK_EN);

	mt76_set(dev, MT_MAC_SYS_CTRL, MT_MAC_SYS_CTRL_ENABLE_TX);
	mt76_set(dev, MT_AUTO_RSP_CFG, MT_AUTO_RSP_EN);
	data = mt76_rr(dev, MT_TX_PIN_CFG);
	data |= MT_TX_PIN_CFG_TXANT | MT_TX_PIN_CFG_RXANT |
		MT_TX_PIN_RFTR_EN | MT_TX_PIN_TRSW_EN;
	mt76_wr(dev, MT_TX_PIN_CFG, data);
}

/* Lifecycle */

static void init_channels(mt_dev *d)
{
	int i;

	for (i = 0; i < N_2G + N_5G; i++) {
		struct ieee80211_channel *c = &d->channels[i];

		if (i < N_2G) {
			c->band = NL80211_BAND_2GHZ;
			c->hw_value = chan_2g[i];
			c->center_freq = 2407 + 5 * c->hw_value;
			if (c->hw_value >= 12)
				c->flags |= IEEE80211_CHAN_NO_IR;
		} else {
			c->band = NL80211_BAND_5GHZ;
			c->hw_value = chan_5g[i - N_2G];
			c->center_freq = 5000 + 5 * c->hw_value;
			if (c->hw_value >= 52 && c->hw_value <= 144)
				c->flags |= IEEE80211_CHAN_RADAR |
					    IEEE80211_CHAN_NO_IR;
		}
		c->dfs_state = NL80211_DFS_USABLE;
		c->max_reg_power = MT_MAX_TX_POWER_DBM;
		c->max_power = MT_MAX_TX_POWER_DBM;
	}
}

static void (*user_log_sink)(int level, const char *line);

static void forward_log(enum mt_log_level level, const char *line)
{
	user_log_sink(level, line);
}

void mt_dev_set_log_sink(void (*sink)(int level, const char *line))
{
	user_log_sink = sink;
	mt_log_set_sink(sink ? forward_log : NULL);
	/* The sink has its own idea of what to show. */
	if (sink)
		mt_log_set_level(MT_LOG_DEBUG);
}

int mt_dev_open(mt_dev **out, struct mt_usb *usb, const char *firmware_dir,
		mt_dev_rx_cb rx_cb, void *ctx, char *err, size_t errlen)
{
	mt_dev *d = calloc(1, sizeof(*d));
	struct mt76x02_dev *dev;
	u32 rev;
	int ret;

	if (!d)
		return -ENOMEM;
	dev = &d->x;
	mt_set_firmware_dir(firmware_dir);
	init_channels(d);
	d->tx_hw_key_idx = 0xff;

	d->hw.wiphy = &d->wiphy;
	d->hw.priv = dev;
	dev->mt76.hw = &d->hw;
	dev->mt76.dev = &d->device;
	dev->mt76.phy.dev = &dev->mt76;
	dev->mt76.bus = &mt_usb_bus_ops;
	dev->mt76.transport = usb;
	dev->mt76.usb.data_len = sizeof(dev->mt76.usb.data);
	dev->mt76.usb.mcu.data = d->mcu_resp;
	mt76x02u_init_mcu(&dev->mt76);

	rev = mt76_rr(dev, MT_ASIC_VERSION);
	if (rev == ~0u || rev == 0) {
		snprintf(err, errlen, "cannot read the ASIC version register");
		free(d);
		return -EIO;
	}
	dev->mt76.rev = rev;
	mt_log(MT_LOG_INFO, "ASIC revision %08x", rev);
	if (!is_mt76x2(dev)) {
		snprintf(err, errlen, "chip %04x is not an MT76x2", rev >> 16);
		free(d);
		return -ENODEV;
	}

	ret = mt_usb_rx_start(usb, MT_EP_IN_PKT_RX, RX_URBS, RX_URB_SIZE,
			      rx_cb, ctx);
	if (ret) {
		snprintf(err, errlen, "cannot start USB receive: %s",
			 strerror(-ret));
		free(d);
		return ret;
	}

	/* On failure this already runs mt76x2u_cleanup(). */
	ret = mt76x2u_register_device(dev);
	if (ret < 0) {
		snprintf(err, errlen, "hardware initialisation failed: %s",
			 strerror(-ret));
		mt_usb_rx_stop(usb);
		free(d);
		return ret;
	}
	set_bit(MT76_STATE_INITIALIZED, &dev->mphy.state);
	mt76x2_init_txpower(dev, &dev->mphy.sband_2g.sband);
	mt76x2_init_txpower(dev, &dev->mphy.sband_5g.sband);

	*out = d;
	return 0;
}

void mt_dev_close(mt_dev *d)
{
	if (!d)
		return;
	if (!mt_dev_gone(d)) {
		clear_bit(MT76_STATE_RUNNING, &d->x.mphy.state);
		mt76x2u_cleanup(&d->x);
	}
	mt_usb_rx_stop(d->x.mt76.transport);
	free(d);
}

bool mt_dev_gone(const mt_dev *d)
{
	return test_bit(MT76_REMOVED, &d->x.mphy.state) ||
	       mt_usb_gone(d->x.mt76.transport);
}

void mt_dev_macaddr(const mt_dev *d, uint8_t out[6])
{
	memcpy(out, d->x.mphy.macaddr, 6);
}

bool mt_dev_has_vht(const mt_dev *d)
{
	return d->vht;
}

uint32_t mt_dev_asic_rev(const mt_dev *d)
{
	return d->x.mt76.rev;
}

const char *mt_dev_fw_version(const mt_dev *d)
{
	return d->wiphy.fw_version;
}

int mt_dev_channel_count(const mt_dev *d)
{
	(void)d;
	return N_2G + N_5G;
}

void mt_dev_channel_info(const mt_dev *d, int i, struct mt_chan_info *out)
{
	const struct ieee80211_channel *c = &d->channels[i];

	out->number = c->hw_value;
	out->freq = c->center_freq;
	out->radar = c->flags & IEEE80211_CHAN_RADAR;
	out->no_ir = c->flags & IEEE80211_CHAN_NO_IR;
}

int mt_dev_find_channel(const mt_dev *d, int freq)
{
	int i;

	for (i = 0; i < N_2G + N_5G; i++)
		if (d->channels[i].center_freq == freq)
			return i;
	return -1;
}

int mt_dev_set_channel(mt_dev *d, int freq, enum mt_width width,
		       int center_freq1, bool scanning)
{
	struct mt76x02_dev *dev = &d->x;
	struct cfg80211_chan_def def = {};
	int i = mt_dev_find_channel(d, freq);
	int err;

	if (i < 0)
		return -EINVAL;

	def.chan = &d->channels[i];
	def.width = width == MT_WIDTH_80 ? NL80211_CHAN_WIDTH_80 :
		    width == MT_WIDTH_40 ? NL80211_CHAN_WIDTH_40 :
		    NL80211_CHAN_WIDTH_20;
	def.center_freq1 = center_freq1 ? center_freq1 : freq;

	if (scanning)
		set_bit(MT76_SCANNING, &dev->mphy.state);
	else
		clear_bit(MT76_SCANNING, &dev->mphy.state);

	/*
	 * Like mt76_set_channel(). Calibrating with frames still in the chip
	 * leaves it deaf until some later channel change.
	 */
	mt_dev_tx_flush(d, TUNE_FLUSH_MS);

	/* Half the combined power on each of the two chains, in 0.5 dBm. */
	dev->txpower_conf = def.chan->max_power * 2 - 6;

	mt76x2_mac_stop(dev, false);
	dev->mphy.chandef = def;
	err = mt76x2u_phy_set_channel(dev, &dev->mphy.chandef);
	mac_cc_reset(dev);
	mt76x2_mac_resume(dev);

	return err;
}

void mt_dev_set_gain(mt_dev *d, int avg_rssi)
{
	d->avg_rssi = avg_rssi;
	if (!d->x.cal.gain_init_done)
		return;
	/* The channel change undid the last one, so do not compare with it. */
	d->x.cal.low_gain = -1;
	mt76x2_phy_update_channel_gain(&d->x);
}

void mt_dev_scan_done(mt_dev *d)
{
	clear_bit(MT76_SCANNING, &d->x.mphy.state);
	if (d->x.cal.gain_init_done)
		d->x.cal.low_gain = -1;
}

int mt_dev_start(mt_dev *d)
{
	struct mt76x02_dev *dev = &d->x;

	/*
	 * mac80211 would run configure_filter() for a station: pass beacons
	 * from every BSS, drop control frames and PS-Poll.
	 */
	dev->mt76.rxfilter &= ~MT_RX_FILTR_CFG_OTHER_BSS;
	dev->mt76.rxfilter |= MT_RX_FILTR_CFG_PSPOLL;

	mac_reset_counters(dev);
	mt76_wr(dev, MT_MAC_SYS_CTRL, MT_MAC_SYS_CTRL_ENABLE_TX);
	if (!mt76x02_wait_for_wpdma(&dev->mt76, 200000))
		return -ETIMEDOUT;
	mt76_wr(dev, MT_RX_FILTR_CFG, dev->mt76.rxfilter);
	mt76_wr(dev, MT_MAC_SYS_CTRL,
		MT_MAC_SYS_CTRL_ENABLE_TX | MT_MAC_SYS_CTRL_ENABLE_RX);

	set_bit(MT76_STATE_RUNNING, &dev->mphy.state);
	return 0;
}

void mt_dev_calibrate(mt_dev *d, int avg_rssi)
{
	d->avg_rssi = avg_rssi;
	if (d->x.cal.gain_init_done)
		mt76x2u_phy_calibrate(&d->x.cal_work.work);
}

void mt_dev_mac_check(mt_dev *d)
{
	struct mt76x02_dev *dev = &d->x;
	u32 val = mt76_rr(dev, 0x10f4);

	if (val == ~0u || !(val & BIT(29)) || !(val & (BIT(7) | BIT(5))))
		return;

	mt_log(MT_LOG_WARN, "MAC error detected, resetting the MAC");
	mt76_wr(dev, MT_MAC_SYS_CTRL, 0);
	if (mt76x02_wait_for_txrx_idle(&dev->mt76)) {
		mt76_set(dev, MT_MAC_SYS_CTRL, MT_MAC_SYS_CTRL_RESET_CSR);
		udelay(10);
	}
	mt76_wr(dev, MT_MAC_SYS_CTRL,
		MT_MAC_SYS_CTRL_ENABLE_TX | MT_MAC_SYS_CTRL_ENABLE_RX);
}

/* Data path */

static struct mt_frame_ctx frame_ctx(mt_dev *d)
{
	struct mt76x02_dev *dev = &d->x;
	struct mt_frame_ctx c = {
		.rev = mt76_rev(&dev->mt76),
		.nstreams = dev->mphy.chainmask & 0xf,
		.pair_key = d->tx_hw_key_idx != 0xff,
		.pair_cipher = d->pair_cipher,
		.rssi_offset = { dev->cal.rx.rssi_offset[0],
				 dev->cal.rx.rssi_offset[1] },
		.lna_gain = dev->cal.rx.lna_gain,
	};

	memcpy(c.group_cipher, d->group_cipher, sizeof(c.group_cipher));
	return c;
}

int mt_dev_tx(mt_dev *d, const uint8_t *frame, size_t len,
	      const struct mt_tx_params *p)
{
	struct mt_frame_ctx c = frame_ctx(d);
	u8 buf[MT_FRAME_BUF_LEN];
	int n = mt_frame_encode(&c, frame, len, p, buf);

	if (n > 0)
		n = mt_usb_bulk_out_async(d->x.mt76.transport,
					  MT_EP_OUT_AC_BE + p->ac, buf, n);
	return n < 0 ? n : 0;
}

/* The chip's own transmit queues, looked at as in mt76x2u_mac_stop(). */
static bool chip_tx_queued(struct mt76x02_dev *dev)
{
	return mt76_rr(dev, 0x0438) || (mt76_rr(dev, 0x0a30) & 0x000000ff) ||
	       (mt76_rr(dev, 0x0a34) & 0xff00ff00);
}

void mt_dev_tx_flush(mt_dev *d, int timeout_ms)
{
	struct mt76x02_dev *dev = &d->x;

	for (int i = 0; i < timeout_ms; i++) {
		if (mt_dev_gone(d) ||
		    (!mt_usb_tx_inflight(dev->mt76.transport) &&
		     !chip_tx_queued(dev)))
			break;
		msleep(1);
	}
	/* The last one is still on the air. */
	msleep(2);
}

int mt_dev_parse_rx(mt_dev *d, uint8_t *buf, size_t n, struct mt_rx_info *out)
{
	struct mt_frame_ctx c = frame_ctx(d);

	return mt_frame_decode(&c, buf, n, out);
}

bool mt_dev_read_tx_status(mt_dev *d, struct mt_tx_status *out)
{
	struct mt76x02_dev *dev = &d->x;
	u32 stat1, stat2;
	u8 pktid;

	stat2 = mt76_rr(dev, MT_TX_STAT_FIFO_EXT);
	stat1 = mt76_rr(dev, MT_TX_STAT_FIFO);
	if (stat1 == ~0u || !(stat1 & MT_TX_STAT_FIFO_VALID))
		return false;

	out->success = stat1 & MT_TX_STAT_FIFO_SUCCESS;
	out->ack_required = stat1 & MT_TX_STAT_FIFO_ACKREQ;
	out->wcid = FIELD_GET(MT_TX_STAT_FIFO_WCID, stat1);
	mt_frame_rate(FIELD_GET(MT_TX_STAT_FIFO_RATE, stat1), &out->rate);
	out->retries = FIELD_GET(MT_TX_STAT_FIFO_EXT_RETRY, stat2);
	pktid = FIELD_GET(MT_TX_STAT_FIFO_EXT_PKTID, stat2);
	out->queued = pktid & MT_FRAME_PKTID_HAS_RATE ?
		      pktid & MT_PKTID_RATE : mt_rate_index(&out->rate);
	return true;
}
