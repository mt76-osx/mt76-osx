/* SPDX-License-Identifier: GPL-3.0-or-later AND BSD-3-Clause-Clear */
/*
 * Replacement for the upstream mt76 core header. It declares the parts of
 * struct mt76_dev and the register accessors that the vendored mt76x2u
 * hardware files use; the mac80211-facing half of mt76 is not here.
 *
 * Constants and enums in this file are copied from upstream mt76.h and dma.h
 * (BSD-3-Clause-Clear, Copyright (C) Felix Fietkau and others).
 */
#ifndef MT76_OSX_MT76_H
#define MT76_OSX_MT76_H

#include "linux_compat.h"
#include "net_compat.h"

#define MT_DMA_HDR_LEN		4
#define MT_FCE_INFO_LEN		4

#define MT_VEND_TYPE_EEPROM	BIT(31)
#define MT_VEND_TYPE_CFG	BIT(30)
#define MT_VEND_TYPE_MASK	(MT_VEND_TYPE_EEPROM | MT_VEND_TYPE_CFG)
#define MT_VEND_ADDR(type, n)	(MT_VEND_TYPE_##type | (n))

enum mt_vendor_req {
	MT_VEND_DEV_MODE =	0x1,
	MT_VEND_WRITE =		0x2,
	MT_VEND_POWER_ON =	0x4,
	MT_VEND_MULTI_WRITE =	0x6,
	MT_VEND_MULTI_READ =	0x7,
	MT_VEND_READ_EEPROM =	0x9,
	MT_VEND_WRITE_FCE =	0x42,
	MT_VEND_WRITE_CFG =	0x46,
	MT_VEND_READ_CFG =	0x47,
	MT_VEND_READ_EXT =	0x63,
	MT_VEND_WRITE_EXT =	0x66,
	MT_VEND_FEATURE_SET =	0x91,
};

#define USB_DIR_OUT		0x00
#define USB_DIR_IN		0x80
#define USB_TYPE_CLASS		(0x01 << 5)
#define USB_TYPE_VENDOR		(0x02 << 5)

enum mt76u_in_ep {
	MT_EP_IN_PKT_RX,
	MT_EP_IN_CMD_RESP,
	__MT_EP_IN_MAX,
};

enum mt76u_out_ep {
	MT_EP_OUT_INBAND_CMD,
	MT_EP_OUT_AC_BE,
	MT_EP_OUT_AC_BK,
	MT_EP_OUT_AC_VI,
	MT_EP_OUT_AC_VO,
	MT_EP_OUT_HCCA,
	__MT_EP_OUT_MAX,
};

enum {
	MT_QSEL_MGMT,
	MT_QSEL_HCCA,
	MT_QSEL_EDCA,
	MT_QSEL_EDCA_2,
};

enum mt76_phy_type {
	MT_PHY_TYPE_CCK,
	MT_PHY_TYPE_OFDM,
	MT_PHY_TYPE_HT,
	MT_PHY_TYPE_HT_GF,
	MT_PHY_TYPE_VHT,
};

enum {
	MT76_STATE_INITIALIZED,
	MT76_STATE_REGISTERED,
	MT76_STATE_RUNNING,
	MT76_STATE_MCU_RUNNING,
	MT76_SCANNING,
	MT76_HW_SCANNING,
	MT76_HW_SCHED_SCANNING,
	MT76_RESTART,
	MT76_RESET,
	MT76_MCU_RESET,
	MT76_REMOVED,
	MT76_READING_STATS,
};

enum mt76_mcu_evt_type {
	EVT_CMD_DONE,
	EVT_CMD_ERROR,
	EVT_CMD_RETRY,
};

enum mt76_mcuq_id {
	MT_MCUQ_WM,
};

#define MCU_RESP_URB_SIZE	1024
#define MT_TX_SG_MAX_SIZE	8

struct mt76_dev;
struct mt76_phy;
struct mt76x02_dev;

struct mt76_reg_pair {
	u32 reg;
	u32 value;
};

struct mt76_bus_ops {
	u32 (*rr)(struct mt76_dev *dev, u32 offset);
	void (*wr)(struct mt76_dev *dev, u32 offset, u32 val);
	u32 (*rmw)(struct mt76_dev *dev, u32 offset, u32 mask, u32 val);
	void (*write_copy)(struct mt76_dev *dev, u32 offset, const void *data,
			   int len);
	int (*wr_rp)(struct mt76_dev *dev, u32 base,
		     const struct mt76_reg_pair *rp, int len);
};

struct mt76_mcu_ops {
	u32 headroom;
	u32 tailroom;
	int (*mcu_send_msg)(struct mt76_dev *dev, int cmd, const void *data,
			    int len, bool wait_resp);
	int (*mcu_parse_response)(struct mt76_dev *dev, int cmd,
				  struct sk_buff *skb, int seq);
	int (*mcu_wr_rp)(struct mt76_dev *dev, u32 base,
			 const struct mt76_reg_pair *rp, int len);
	int (*mcu_rd_rp)(struct mt76_dev *dev, u32 base,
			 struct mt76_reg_pair *rp, int len);
};

struct mt76_wcid {
	u8 idx;
	u8 sta:1;
	u32 tx_info;
};

struct mt76_sband {
	struct ieee80211_supported_band sband;
};

struct mt76_queue {
	int hw_idx;
};

enum mt76_txq_id {
	MT_TXQ_VO,
	MT_TXQ_VI,
	MT_TXQ_BE,
	MT_TXQ_BK,
	MT_TXQ_PSD,
};

enum mt76_rxq_id {
	MT_RXQ_MAIN,
	MT_RXQ_MCU,
};

struct mt76_phy {
	struct mt76_dev *dev;
	unsigned long state;
	struct cfg80211_chan_def chandef;
	struct delayed_work mac_work;
	u8 macaddr[ETH_ALEN];
	u16 chainmask;
	u8 antenna_mask;
	struct {
		bool has_2ghz;
		bool has_5ghz;
	} cap;
	int txpower_cur;
	struct mt76_sband sband_2g;
	struct mt76_sband sband_5g;
};

struct mt76_mcu {
	struct mutex mutex;
	u32 msg_seq;
	struct sk_buff_head res_q;
};

struct mt76_usb {
	u8 data[512];
	u16 data_len;
	struct {
		u8 *data;
		struct mt76_reg_pair *rp;
		int rp_len;
		u32 base;
	} mcu;
	bool sg_en;
};

struct mt76_hw_cap_blob {
	u8 *data;
	int size;
};

struct mt76_dev {
	/* must be first: struct mt76x02_dev overlays mphy on this */
	struct mt76_phy phy;

	struct ieee80211_hw *hw;
	struct device *dev;
	const struct mt76_bus_ops *bus;
	const struct mt76_mcu_ops *mcu_ops;
	struct mutex mutex;

	struct mt76_hw_cap_blob eeprom;
	struct mt76_hw_cap_blob otp;

	u32 rev;
	u32 rxfilter;

	struct mt76_mcu mcu;
	struct mt76_usb usb;
	struct mt76_queue *q_mcu[1];

	struct mt76_wcid *wcid[256];

	/* USB transport owned by the daemon. */
	void *transport;
};

/* Register access. As upstream, these take any struct with an mt76 member. */
#define __mt76_rr(dev, offset)		((dev)->bus->rr((dev), (offset)))

#define mt76_rr(dev, offset)	((dev)->mt76.bus->rr(&(dev)->mt76, (offset)))
#define mt76_wr(dev, offset, val) \
	((dev)->mt76.bus->wr(&(dev)->mt76, (offset), (val)))
#define mt76_rmw(dev, offset, mask, val) \
	((dev)->mt76.bus->rmw(&(dev)->mt76, (offset), (mask), (val)))
#define mt76_set(dev, offset, val)	((void)mt76_rmw(dev, offset, 0, val))
#define mt76_clear(dev, offset, val)	((void)mt76_rmw(dev, offset, val, 0))
#define mt76_wr_copy(dev, offset, data, len) \
	((dev)->mt76.bus->write_copy(&(dev)->mt76, (offset), (data), (len)))
#define mt76_wr_rp(dev, base, rp, len) \
	((dev)->mt76.bus->wr_rp(&(dev)->mt76, (base), (rp), (len)))

#define mt76_get_field(_dev, _reg, _field) \
	FIELD_GET(_field, mt76_rr(_dev, _reg))
#define mt76_rmw_field(_dev, _reg, _field, _val) \
	mt76_rmw(_dev, _reg, _field, FIELD_PREP(_field, _val))

bool __mt76_poll(struct mt76_dev *dev, u32 offset, u32 mask, u32 val,
		 int timeout_us);
bool __mt76_poll_msec(struct mt76_dev *dev, u32 offset, u32 mask, u32 val,
		      int timeout_ms);
#define mt76_poll(dev, ...)		__mt76_poll(&(dev)->mt76, __VA_ARGS__)
#define mt76_poll_msec(dev, ...)	__mt76_poll_msec(&(dev)->mt76, __VA_ARGS__)

static inline u16 mt76_chip(struct mt76_dev *dev)
{
	return dev->rev >> 16;
}

static inline u16 mt76_rev(struct mt76_dev *dev)
{
	return dev->rev & 0xffff;
}

#define mt76xx_rev(dev)		mt76_rev(&((dev)->mt76))
#define MT76XX_REV_E3		0x22
#define MT76XX_REV_E4		0x33

#define mt76_is_mmio(dev)	((void)(dev), false)
#define mt76_hw(dev)		((dev)->mt76.hw)

#define mt76_mcu_send_msg(dev, cmd, data, len, wait) \
	((dev)->mcu_ops->mcu_send_msg((dev), (cmd), (data), (len), (wait)))

static inline struct sk_buff *
mt76_mcu_msg_alloc(struct mt76_dev *dev, const void *data, int data_len)
{
	int headroom = dev->mcu_ops->headroom;
	struct sk_buff *skb = alloc_skb(headroom + data_len +
					dev->mcu_ops->tailroom, GFP_KERNEL);

	if (!skb)
		return NULL;
	skb_reserve(skb, headroom);
	if (data && data_len)
		memcpy(skb_put(skb, data_len), data, data_len);
	return skb;
}

/* USB transport, implemented in daemon/hw/mt_bus.c */
int mt76u_vendor_request(struct mt76_dev *dev, u8 req, u8 req_type, u16 val,
			 u16 offset, void *buf, size_t len);
void mt76u_single_wr(struct mt76_dev *dev, const u8 req, const u16 offset,
		     const u32 val);
int mt76u_bulk_msg(struct mt76_dev *dev, void *data, int len, int *actual_len,
		   int timeout, int ep);

/* Parts of the mt76 core that the daemon replaces or does not need. */
int mt76u_alloc_queues(struct mt76_dev *dev);
void mt76u_queues_deinit(struct mt76_dev *dev);
int mt76_register_device(struct mt76_dev *dev, bool vht,
			 struct ieee80211_rate *rates, int n_rates);
int mt76_get_min_avg_rssi(struct mt76_dev *dev, u8 phy_idx);

static inline int mt76_eeprom_init(struct mt76_dev *dev, int len)
{
	(void)dev;
	(void)len;
	return 0;
}

static inline int mt76_eeprom_override(struct mt76_phy *phy)
{
	(void)phy;
	return 0;
}

static inline int mt76_init_sar_power(struct ieee80211_hw *hw,
				      const struct cfg80211_sar_specs *sar)
{
	(void)hw;
	(void)sar;
	return 0;
}

static inline int mt76_get_sar_power(struct mt76_phy *phy,
				     struct ieee80211_channel *chan, int power)
{
	(void)phy;
	(void)chan;
	return power;
}

static inline struct mt76_wcid *__mt76_wcid_ptr(struct mt76_dev *dev, int idx)
{
	return idx >= 0 && idx < 256 ? dev->wcid[idx] : NULL;
}

/* PCIe only. */
static inline void mt76_set_irq_mask(struct mt76_dev *dev, u32 addr,
				     u32 clear, u32 set)
{
	(void)dev;
	(void)addr;
	(void)clear;
	(void)set;
}

/* Only the PCIe MCU path of mt76x02_mcu.c references these. */
static inline int mt76_tx_queue_skb_raw(void *dev, struct mt76_queue *q,
					struct sk_buff *skb, u32 tx_info)
{
	(void)dev;
	(void)q;
	(void)tx_info;
	consume_skb(skb);
	return -EOPNOTSUPP;
}

static inline struct sk_buff *mt76_mcu_get_response(struct mt76_dev *dev,
						    unsigned long expires)
{
	(void)dev;
	(void)expires;
	return NULL;
}

#endif
