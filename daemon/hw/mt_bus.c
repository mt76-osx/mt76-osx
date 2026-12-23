/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Register access, MCU bulk transport, firmware loading and the few runtime
 * helpers the vendored mt76 files expect. The register access rules follow
 * upstream mt76/usb.c.
 */
#include <stdarg.h>
#include <sys/stat.h>

#include "mt76.h"
#include "mt_bus.h"
#include "../usb/mt_usb.h"

#define MT_VEND_REQ_MAX_RETRY	10
#define MT_VEND_REQ_TOUT_MS	300
#define MT_COPY_CHUNK		64

static char firmware_dir[1024] = "firmware";
static enum mt_log_level log_level = MT_LOG_INFO;
static void (*log_sink)(enum mt_log_level level, const char *line);

void mt_log_set_level(enum mt_log_level level)
{
	log_level = level;
}

void mt_log_set_sink(void (*sink)(enum mt_log_level, const char *))
{
	log_sink = sink;
}

void mt_log(enum mt_log_level level, const char *fmt, ...)
{
	static const char *const tag[] = { "error: ", "warning: ", "", "debug: " };
	char line[1024];
	va_list ap;
	size_t n;

	if (level > log_level)
		return;

	va_start(ap, fmt);
	vsnprintf(line, sizeof(line), fmt, ap);
	va_end(ap);
	n = strlen(line);
	while (n && line[n - 1] == '\n')
		line[--n] = 0;

	if (log_sink) {
		log_sink(level, line);
		return;
	}

	struct timespec ts;
	struct tm tm;
	char stamp[16];

	clock_gettime(CLOCK_REALTIME, &ts);
	localtime_r(&ts.tv_sec, &tm);
	strftime(stamp, sizeof(stamp), "%H:%M:%S", &tm);
	fprintf(stderr, "%s.%03ld %s%s\n", stamp, ts.tv_nsec / 1000000,
		tag[level], line);
}

unsigned long mt_jiffies(void)
{
	return (unsigned long)(clock_gettime_nsec_np(CLOCK_MONOTONIC) / 1000000);
}

void mt_set_firmware_dir(const char *dir)
{
	snprintf(firmware_dir, sizeof(firmware_dir), "%s", dir);
}

int request_firmware(const struct firmware **out, const char *name,
		     struct device *dev)
{
	char path[1200];
	struct firmware *fw;
	struct stat st;
	u8 *data;
	FILE *f;

	(void)dev;
	snprintf(path, sizeof(path), "%s/%s", firmware_dir, name);
	f = fopen(path, "rb");
	if (!f || fstat(fileno(f), &st) || !S_ISREG(st.st_mode) ||
	    st.st_size <= 0 || st.st_size > 4 * 1024 * 1024) {
		mt_log(MT_LOG_ERR, "cannot read firmware file %s", path);
		if (f)
			fclose(f);
		return -ENOENT;
	}

	fw = calloc(1, sizeof(*fw));
	data = malloc(st.st_size);
	if (!fw || !data || fread(data, 1, st.st_size, f) != (size_t)st.st_size) {
		free(fw);
		free(data);
		fclose(f);
		return -EIO;
	}
	fclose(f);
	fw->data = data;
	fw->size = st.st_size;
	*out = fw;
	return 0;
}

void release_firmware(const struct firmware *fw)
{
	if (!fw)
		return;
	free((void *)fw->data);
	free((void *)fw);
}

int mt76u_vendor_request(struct mt76_dev *dev, u8 req, u8 req_type, u16 val,
			 u16 offset, void *buf, size_t len)
{
	int i, ret = -EIO;

	for (i = 0; i < MT_VEND_REQ_MAX_RETRY; i++) {
		if (test_bit(MT76_REMOVED, &dev->phy.state))
			return -EIO;

		ret = mt_usb_control(dev->transport, req_type, req, val, offset,
				     buf, (u16)len, MT_VEND_REQ_TOUT_MS);
		if (ret == -ENODEV)
			set_bit(MT76_REMOVED, &dev->phy.state);
		if (ret >= 0 || ret == -ENODEV)
			return ret;
		usleep_range(5000, 10000);
	}

	mt_log(MT_LOG_ERR, "vendor request req:%02x off:%04x failed: %d",
	       req, offset, ret);
	return ret;
}

static u32 mt76u_rr(struct mt76_dev *dev, u32 addr)
{
	u32 data = ~0u;
	u32 reg = addr & ~MT_VEND_TYPE_MASK;
	u8 req;

	switch (addr & MT_VEND_TYPE_MASK) {
	case MT_VEND_TYPE_EEPROM:
		req = MT_VEND_READ_EEPROM;
		break;
	case MT_VEND_TYPE_CFG:
		req = MT_VEND_READ_CFG;
		break;
	default:
		req = MT_VEND_MULTI_READ;
		break;
	}

	if (mt76u_vendor_request(dev, req, USB_DIR_IN | USB_TYPE_VENDOR,
				 reg >> 16, reg, &data, 4) != 4)
		return ~0u;
	return data;
}

static void mt76u_wr(struct mt76_dev *dev, u32 addr, u32 val)
{
	u32 reg = addr & ~MT_VEND_TYPE_MASK;
	u8 req = (addr & MT_VEND_TYPE_MASK) == MT_VEND_TYPE_CFG ?
		 MT_VEND_WRITE_CFG : MT_VEND_MULTI_WRITE;

	mt76u_vendor_request(dev, req, USB_DIR_OUT | USB_TYPE_VENDOR,
			     reg >> 16, reg, &val, 4);
}

static u32 mt76u_rmw(struct mt76_dev *dev, u32 addr, u32 mask, u32 val)
{
	val |= mt76u_rr(dev, addr) & ~mask;
	mt76u_wr(dev, addr, val);
	return val;
}

static void mt76u_write_copy(struct mt76_dev *dev, u32 offset,
			     const void *data, int len)
{
	const u8 *src = data;
	int aligned = round_up(len, 4);
	u8 chunk[MT_COPY_CHUNK];
	int i, n, copy;

	for (i = 0; i < aligned; i += n) {
		n = min(MT_COPY_CHUNK, aligned - i);
		copy = min(n, len - i);
		memset(chunk, 0, sizeof(chunk));
		memcpy(chunk, src + i, copy);
		if (mt76u_vendor_request(dev, MT_VEND_MULTI_WRITE,
					 USB_DIR_OUT | USB_TYPE_VENDOR, 0,
					 offset + i, chunk, n) < 0)
			break;
	}
}

static int mt76u_wr_rp(struct mt76_dev *dev, u32 base,
		       const struct mt76_reg_pair *rp, int len)
{
	for (int i = 0; i < len; i++)
		mt76u_wr(dev, base + rp[i].reg, rp[i].value);
	return 0;
}

const struct mt76_bus_ops mt_usb_bus_ops = {
	.rr = mt76u_rr,
	.wr = mt76u_wr,
	.rmw = mt76u_rmw,
	.write_copy = mt76u_write_copy,
	.wr_rp = mt76u_wr_rp,
};

void mt76u_single_wr(struct mt76_dev *dev, const u8 req, const u16 offset,
		     const u32 val)
{
	mt76u_vendor_request(dev, req, USB_DIR_OUT | USB_TYPE_VENDOR,
			     val & 0xffff, offset, NULL, 0);
	mt76u_vendor_request(dev, req, USB_DIR_OUT | USB_TYPE_VENDOR,
			     val >> 16, offset + 2, NULL, 0);
}

/* As upstream, a non-NULL actual_len selects the IN endpoint table. */
int mt76u_bulk_msg(struct mt76_dev *dev, void *data, int len, int *actual_len,
		   int timeout, int ep)
{
	int ret;

	if (actual_len) {
		memset(data, 0, 4);
		ret = mt_usb_bulk_in(dev->transport, ep, data, len, timeout);
		*actual_len = ret < 0 ? 0 : ret;
	} else {
		ret = mt_usb_bulk_out(dev->transport, ep, data, len, timeout);
	}
	if (ret == -ENODEV)
		set_bit(MT76_REMOVED, &dev->phy.state);
	if (len < 256) {
		u32 w = get_unaligned_le32(data);

		mt_log(MT_LOG_DEBUG, "bulk %s ep%d len %d ret %d word %08x (cmd %u seq %u)",
		       actual_len ? "in " : "out", ep, len, ret, w,
		       (w >> 20) & 0x7f, (w >> 16) & 0xf);
	}
	return ret < 0 ? ret : 0;
}

bool __mt76_poll(struct mt76_dev *dev, u32 offset, u32 mask, u32 val,
		 int timeout_us)
{
	int tries = timeout_us / 10;

	do {
		if ((__mt76_rr(dev, offset) & mask) == val)
			return true;
		if (test_bit(MT76_REMOVED, &dev->phy.state))
			return false;
		udelay(10);
	} while (tries-- > 0);

	return false;
}

bool __mt76_poll_msec(struct mt76_dev *dev, u32 offset, u32 mask, u32 val,
		      int timeout_ms)
{
	int tries = timeout_ms / 10;

	do {
		if ((__mt76_rr(dev, offset) & mask) == val)
			return true;
		if (test_bit(MT76_REMOVED, &dev->phy.state))
			return false;
		msleep(10);
	} while (tries-- > 0);

	return false;
}

/*
 * Framing for a bulk OUT transfer: 4-byte TXINFO, payload, zero padding to a
 * 4-byte boundary and 4 zero bytes. Used by the vendored MCU code.
 */
#include "mt76x02_dma.h"

int mt76x02u_skb_dma_info(struct sk_buff *skb, int port, u32 flags)
{
	u32 info, pad;

	info = FIELD_PREP(MT_TXD_INFO_LEN, round_up(skb->len, 4)) |
	       FIELD_PREP(MT_TXD_INFO_DPORT, port) | flags;
	put_unaligned_le32(info, skb_push(skb, sizeof(info)));

	pad = round_up(skb->len, 4) + 4 - skb->len;
	if ((size_t)(skb->data - skb->head) + skb->len + pad > skb->size)
		return -ENOMEM;
	memset(skb_put(skb, pad), 0, pad);
	return 0;
}
