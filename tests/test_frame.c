/* SPDX-License-Identifier: GPL-3.0-or-later */
/* The descriptors around frames, and a fuzz pass over received transfers. */
#include "mt76x02.h"
#include "mt76x02_dma.h"
#include "mt76x02_mac.h"

#include "mt_frame.h"
#include "test.h"

int test_checks, test_failures;

#define RXWI_LEN	((int)sizeof(struct mt76x02_rxwi))

static struct mt_frame_ctx ctx = {
	.rev = MT76XX_REV_E4, .nstreams = 2, .rssi_offset = { 1, 2 },
	.lna_gain = 3,
};

/* A QoS data frame of len bytes from (or to) the access point. */
static void data_frame(uint8_t *f, size_t len, bool group)
{
	for (size_t i = 0; i < len; i++)
		f[i] = i;
	f[0] = 0x88;
	f[1] = 0x42;
	f[4] = group ? 0xff : 0x02;
}

static struct mt76x02_txwi txwi_of(const uint8_t *buf)
{
	struct mt76x02_txwi t;

	memcpy(&t, buf + MT_DMA_HDR_LEN, sizeof(t));
	return t;
}

static void test_encode(void)
{
	struct mt_tx_params p = {
		.ac = MT_AC_VI, .station = true,
		.rate = { .phy = MT_PHY_VHT, .mcs = 9, .nss = 2,
			  .bw = MT_WIDTH_80, .sgi = true },
	};
	uint8_t f[MT_FRAME_MAX_MPDU + 1], buf[MT_FRAME_BUF_LEN];
	const uint8_t *body = buf + MT_DMA_HDR_LEN + sizeof(struct mt76x02_txwi);
	struct mt76x02_txwi t;
	struct mt_rate r;
	int n;

	/* a 26-byte header is padded to a multiple of four */
	data_frame(f, sizeof(f), false);
	n = mt_frame_encode(&ctx, f, 101, &p, buf);
	CHECK(n == MT_DMA_HDR_LEN + round_up((int)sizeof(t) + 101 + 2, 4) + 4);
	CHECK((get_unaligned_le32(buf) & 0xffff) == (u32)n - 8);
	CHECK(get_unaligned_le32(buf) & MT_TXD_INFO_WIV);
	CHECK(!memcmp(body, f, 26) && !memcmp(body + 28, f + 26, 75));
	t = txwi_of(buf);
	CHECK(t.wcid == MT_WCID_AP && le16_to_cpu(t.len_ctl) == 101);
	CHECK(t.ack_ctl == MT_TXWI_ACK_CTL_REQ && t.txstream == 0x13);
	mt_frame_rate(le16_to_cpu(t.rate), &r);
	CHECK(r.phy == MT_PHY_VHT && r.mcs == 9 && r.nss == 2 &&
	      r.bw == MT_WIDTH_80 && r.sgi);
	/* The send report repeats this, for rate control. */
	CHECK((t.pktid & ~MT_PKTID_AC) ==
	      (MT_FRAME_PKTID_HAS_RATE | mt_rate_index(&p.rate)));

	/* Never in the clear if encryption was asked for. */
	p.hw_encrypt = true;
	CHECK(mt_frame_encode(&ctx, f, 101, &p, buf) == -EACCES);
	ctx.pair_key = true;
	p.station = false;
	CHECK(mt_frame_encode(&ctx, f, 101, &p, buf) == -EACCES);
	p.station = true;
	CHECK(mt_frame_encode(&ctx, f, 101, &p, buf) > 0);
	CHECK(!(get_unaligned_le32(buf) & MT_TXD_INFO_WIV));
	CHECK(txwi_of(buf).wcid == MT_WCID_AP);
	/* And a clear frame stays away from the entry with the key. */
	p.hw_encrypt = false;
	CHECK(mt_frame_encode(&ctx, f, 101, &p, buf) > 0);
	CHECK(txwi_of(buf).wcid == 0xff);
	ctx.pair_key = false;

	p.no_ack = true;
	CHECK(mt_frame_encode(&ctx, f, MT_FRAME_MAX_MPDU, &p, buf) > 0);
	CHECK(txwi_of(buf).ack_ctl == 0 && txwi_of(buf).pktid == 0);
	CHECK(mt_frame_encode(&ctx, f, MT_FRAME_MAX_MPDU + 1, &p, buf) < 0);
	CHECK(mt_frame_encode(&ctx, f, 25, &p, buf) < 0);
	CHECK(mt_frame_encode(&ctx, f, 0, &p, buf) < 0);
}

/*
 * Builds a bulk IN transfer. body is what the chip puts after the descriptor;
 * mpdu_len is the length it reports.
 */
static size_t transfer(uint8_t *buf, u32 rxinfo, int mpdu_len,
		       const uint8_t *body, size_t len)
{
	struct mt76x02_rxwi w = {
		.rxinfo = cpu_to_le32(rxinfo),
		.ctl = cpu_to_le32(FIELD_PREP(MT_RXWI_CTL_MPDU_LEN, mpdu_len)),
		.rssi = { -50, -60 },
	};
	size_t dma = round_up(RXWI_LEN + len, 4);

	memset(buf, 0, MT_DMA_HDR_LEN + dma + MT_FCE_INFO_LEN);
	buf[0] = dma;
	buf[1] = dma >> 8;
	memcpy(buf + MT_DMA_HDR_LEN, &w, sizeof(w));
	memcpy(buf + MT_DMA_HDR_LEN + sizeof(w), body, len);
	return MT_DMA_HDR_LEN + dma + MT_FCE_INFO_LEN;
}

static void test_decode(void)
{
	static const uint8_t iv[8] = { 0x11, 0x22, 0x33, 0x60, 0x44, 0x55,
				       0x66, 0x77 };
	uint8_t f[128], body[160], buf[512];
	struct mt_rx_info rx;
	size_t n;

	data_frame(f, sizeof(f), false);

	/* plain, with the padding after the 26-byte header */
	memcpy(body, f, 26);
	memset(body + 26, 0xee, 2);
	memcpy(body + 28, f + 26, 74);
	n = transfer(buf, MT_RXINFO_L2PAD, 100, body, 102);
	CHECK(!mt_frame_decode(&ctx, buf, n, &rx));
	CHECK(rx.len == 100 && !memcmp(rx.frame, f, 100));
	CHECK(!rx.decrypted && !rx.has_pn && !rx.bad_crypto);
	CHECK(rx.signal == -50 + 1 - 3);

	/* decrypted: the IV goes, and its packet number is reported */
	memcpy(body + 28, iv, 8);
	memcpy(body + 36, f + 26, 74);
	n = transfer(buf, MT_RXINFO_L2PAD | MT_RXINFO_DECRYPT |
		     FIELD_PREP(MT_RXINFO_PN_LEN, 2), 108, body, 110);
	ctx.pair_cipher = MT_CIPHER_CCMP;
	CHECK(!mt_frame_decode(&ctx, buf, n, &rx));
	CHECK(rx.decrypted && rx.has_pn && !rx.iv_present && rx.key_idx == 1);
	CHECK(rx.pn == 0x776655442211ull);
	CHECK(rx.len == 100 && !memcmp(rx.frame, f, 100));

	/* a group frame under TKIP, whose IV is laid out differently */
	body[4] = f[4] = 0xff;
	ctx.group_cipher[1] = MT_CIPHER_TKIP;
	n = transfer(buf, MT_RXINFO_L2PAD | MT_RXINFO_DECRYPT |
		     FIELD_PREP(MT_RXINFO_PN_LEN, 2), 108, body, 110);
	CHECK(!mt_frame_decode(&ctx, buf, n, &rx));
	CHECK(rx.pn == 0x776655441133ull && rx.len == 100);

	n = transfer(buf, MT_RXINFO_ICVERR, 100, f, 100);
	CHECK(!mt_frame_decode(&ctx, buf, n, &rx) && rx.bad_crypto);
	n = transfer(buf, MT_RXINFO_CRCERR, 100, f, 100);
	CHECK(mt_frame_decode(&ctx, buf, n, &rx) == -EBADMSG);

	/* lengths that do not add up */
	n = transfer(buf, 0, 104, f, 100);
	CHECK(mt_frame_decode(&ctx, buf, n, &rx) < 0);
	n = transfer(buf, 0, 20, f, 100);
	CHECK(mt_frame_decode(&ctx, buf, n, &rx) < 0);
	n = transfer(buf, 0, 100, f, 100);
	CHECK(mt_frame_decode(&ctx, buf, n - MT_FCE_INFO_LEN - 1, &rx) < 0);
	CHECK(mt_frame_decode(&ctx, buf, 3, &rx) < 0);
}

/*
 * Random transfers in buffers of exactly their size, so that the sanitizer
 * sees any access outside them.
 */
static void test_fuzz(void)
{
	int accepted = 0;

	srandom(4321);
	for (int i = 0; i < 300000; i++) {
		size_t len = random() % 160, n;
		uint8_t body[160], tmp[512], *buf;
		struct mt_rx_info rx;
		uint32_t sum = 0;

		for (size_t k = 0; k < len; k++)
			body[k] = random();
		if (random() % 4)
			body[0] = (random() % 2 ? 0x08 : 0x80) | (body[0] & 0x80);
		n = transfer(tmp, random() & (random() % 2 ? ~0u :
						~(u32)MT_RXINFO_CRCERR),
			     random() % 4 ? (int)len - (int)(random() % 12) :
					    (int)(random() % 4096), body, len);
		if (!(random() % 8))
			n = random() % (n + 1);
		if (!(random() % 8) && n > 1)
			tmp[random() % 2] = random();
		buf = malloc(n ? n : 1);
		memcpy(buf, tmp, n);
		if (!mt_frame_decode(&ctx, buf, n, &rx)) {
			accepted++;
			if (rx.frame < buf || rx.frame + rx.len > buf + n)
				CHECK(!"the frame lies outside its transfer");
			for (size_t k = 0; k < rx.len; k++)
				sum += rx.frame[k];
		}
		free(buf);
		__asm__ volatile("" : : "r"(sum));
	}
	CHECK(accepted > 20000);
}

int main(void)
{
	test_encode();
	test_decode();
	test_fuzz();
	printf("frames: %d checks, %d failures\n", test_checks, test_failures);
	return test_failures != 0;
}
