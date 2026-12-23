/* SPDX-License-Identifier: GPL-3.0-or-later */
#include <CommonCrypto/CommonCryptor.h>
#include <stdlib.h>

#include "crypto.h"

struct aes {
	CCCryptorRef ref;
};

static bool aes_init(struct aes *a, const uint8_t key[16])
{
	return CCCryptorCreate(kCCEncrypt, kCCAlgorithmAES128, kCCOptionECBMode,
			       key, 16, NULL, &a->ref) == kCCSuccess;
}

static void aes_block(struct aes *a, const uint8_t in[16], uint8_t out[16])
{
	uint8_t tmp[16];
	size_t n = 0;

	if (CCCryptorUpdate(a->ref, in, 16, tmp, 16, &n) != kCCSuccess ||
	    n != 16)
		abort(); /* never continue with an unencrypted block */
	memcpy(out, tmp, 16);
}

static void aes_done(struct aes *a)
{
	CCCryptorRelease(a->ref);
}

static void cbc_mac_add(struct aes *a, uint8_t x[16], size_t *fill,
			const uint8_t *p, size_t n)
{
	while (n--) {
		x[(*fill)++] ^= *p++;
		if (*fill == 16) {
			aes_block(a, x, x);
			*fill = 0;
		}
	}
}

static void cbc_mac_pad(struct aes *a, uint8_t x[16], size_t *fill)
{
	if (*fill) {
		aes_block(a, x, x);
		*fill = 0;
	}
}

static void ccm_mac(struct aes *a, const uint8_t nonce[13], const uint8_t *aad,
		    size_t aad_len, const uint8_t *data, size_t len,
		    uint8_t mac[16])
{
	uint8_t b0[16], alen[2];
	size_t fill = 0;

	/* flags: Adata, M = 8, L = 2 */
	b0[0] = (aad_len ? 0x40 : 0) | (((8 - 2) / 2) << 3) | 1;
	memcpy(b0 + 1, nonce, 13);
	b0[14] = len >> 8;
	b0[15] = len;
	aes_block(a, b0, mac);
	if (aad_len) {
		alen[0] = aad_len >> 8;
		alen[1] = aad_len;
		cbc_mac_add(a, mac, &fill, alen, 2);
		cbc_mac_add(a, mac, &fill, aad, aad_len);
		cbc_mac_pad(a, mac, &fill);
	}
	cbc_mac_add(a, mac, &fill, data, len);
	cbc_mac_pad(a, mac, &fill);
}

static void ccm_ctr(struct aes *a, const uint8_t nonce[13], uint8_t *data,
		    size_t len, uint8_t tag[8])
{
	uint8_t ctr[16], s[16];

	ctr[0] = 1;
	memcpy(ctr + 1, nonce, 13);
	ctr[14] = ctr[15] = 0;
	aes_block(a, ctr, s);
	for (int i = 0; i < 8; i++)
		tag[i] ^= s[i];

	for (size_t off = 0, block = 1; off < len; off += 16, block++) {
		ctr[14] = block >> 8;
		ctr[15] = block;
		aes_block(a, ctr, s);
		for (size_t i = 0; i < 16 && off + i < len; i++)
			data[off + i] ^= s[i];
	}
}

static void aes_ccm_encrypt(const uint8_t key[16], const uint8_t nonce[13],
			    const uint8_t *aad, size_t aad_len, uint8_t *data,
			    size_t len, uint8_t tag[8])
{
	struct aes a;
	uint8_t mac[16];

	if (!aes_init(&a, key))
		abort();
	ccm_mac(&a, nonce, aad, aad_len, data, len, mac);
	memcpy(tag, mac, 8);
	ccm_ctr(&a, nonce, data, len, tag);
	aes_done(&a);
}

static bool aes_ccm_decrypt(const uint8_t key[16], const uint8_t nonce[13],
			    const uint8_t *aad, size_t aad_len, uint8_t *data,
			    size_t len, const uint8_t tag[8])
{
	struct aes a;
	uint8_t mac[16], want[8], diff = 0;

	if (!aes_init(&a, key))
		return false;
	memcpy(want, tag, 8);
	ccm_ctr(&a, nonce, data, len, want);
	ccm_mac(&a, nonce, aad, aad_len, data, len, mac);
	aes_done(&a);
	for (int i = 0; i < 8; i++)
		diff |= mac[i] ^ want[i];
	if (diff)
		memset(data, 0, len);
	return !diff;
}

static void cmac_shift(uint8_t k[16])
{
	uint8_t carry = k[0] >> 7;

	for (int i = 0; i < 15; i++)
		k[i] = (k[i] << 1) | (k[i + 1] >> 7);
	k[15] <<= 1;
	if (carry)
		k[15] ^= 0x87;
}

void aes_cmac(const uint8_t key[16], const uint8_t *msg, size_t len,
	      uint8_t out[16])
{
	struct aes a;
	uint8_t k[16] = {}, x[16] = {}, last[16] = {};
	size_t blocks = len ? (len + 15) / 16 : 1;
	size_t tail = len - (blocks - 1) * 16;

	if (!aes_init(&a, key))
		abort();
	aes_block(&a, k, k);
	cmac_shift(k); /* K1 */

	if (tail)
		memcpy(last, msg + (blocks - 1) * 16, tail);
	if (tail != 16) {
		last[tail] = 0x80;
		cmac_shift(k); /* K2 */
	}
	for (int i = 0; i < 16; i++)
		last[i] ^= k[i];

	for (size_t b = 0; b + 1 < blocks; b++) {
		for (int i = 0; i < 16; i++)
			x[i] ^= msg[b * 16 + i];
		aes_block(&a, x, x);
	}
	for (int i = 0; i < 16; i++)
		x[i] ^= last[i];
	aes_block(&a, x, out);
	aes_done(&a);
}

/* Builds the CCM nonce and additional data of IEEE 802.11 12.5.3.3. */
static size_t ccmp_aad(const uint8_t *frame, uint64_t pn,
		       uint8_t nonce[13], uint8_t aad[32])
{
	bool data = (frame[0] & FC0_TYPE_MASK) == FC0_TYPE_DATA;
	bool a4 = data && (frame[1] & (FC1_TODS | FC1_FROMDS)) ==
		  (FC1_TODS | FC1_FROMDS);
	bool qos = data && (frame[0] & FC0_DATA_QOS);
	size_t qos_off = 24 + (a4 ? 6 : 0);
	uint8_t tid = 0;
	size_t n = 0;

	if (qos)
		tid = frame[qos_off] & QOS_TID_MASK;

	nonce[0] = tid;
	if ((frame[0] & FC0_TYPE_MASK) == FC0_TYPE_MGMT)
		nonce[0] |= 0x10;
	memcpy(nonce + 1, frame + 10, 6);
	for (int i = 0; i < 6; i++)
		nonce[7 + i] = pn >> (8 * (5 - i));

	aad[n++] = data ? (frame[0] & ~0x70) : frame[0];
	aad[n] = frame[1] & ~(FC1_RETRY | FC1_PWRMGT | FC1_MOREDATA);
	if (qos)
		aad[n] &= ~FC1_ORDER;
	aad[n++] |= FC1_PROTECTED;
	memcpy(aad + n, frame + 4, 18); /* A1, A2, A3 */
	n += 18;
	aad[n++] = frame[22] & 0x0f; /* fragment number only */
	aad[n++] = 0;
	if (a4) {
		memcpy(aad + n, frame + 24, 6);
		n += 6;
	}
	if (qos) {
		aad[n++] = tid;
		aad[n++] = 0;
	}
	return n;
}

static uint64_t ccmp_hdr_pn(const uint8_t *h)
{
	return (uint64_t)h[0] | (uint64_t)h[1] << 8 | (uint64_t)h[4] << 16 |
	       (uint64_t)h[5] << 24 | (uint64_t)h[6] << 32 |
	       (uint64_t)h[7] << 40;
}

size_t ccmp_protect(const uint8_t key[16], uint64_t pn, int key_idx,
		    const uint8_t *frame, size_t len, size_t hdrlen,
		    uint8_t *out)
{
	uint8_t nonce[13], aad[32];
	uint8_t *h, *body;
	size_t aad_len, body_len;

	if (hdrlen < 24 || len < hdrlen)
		return 0;
	body_len = len - hdrlen;
	memcpy(out, frame, hdrlen);
	out[1] |= FC1_PROTECTED;

	h = out + hdrlen;
	h[0] = pn;
	h[1] = pn >> 8;
	h[2] = 0;
	h[3] = 0x20 | (key_idx << 6);
	h[4] = pn >> 16;
	h[5] = pn >> 24;
	h[6] = pn >> 32;
	h[7] = pn >> 40;

	body = h + CCMP_HDR_LEN;
	memcpy(body, frame + hdrlen, body_len);
	aad_len = ccmp_aad(out, pn, nonce, aad);
	aes_ccm_encrypt(key, nonce, aad, aad_len, body, body_len,
			body + body_len);
	return len + CCMP_HDR_LEN + CCMP_MIC_LEN;
}

size_t ccmp_unprotect(const uint8_t key[16], uint8_t *frame, size_t len,
		      size_t hdrlen, uint64_t *pn_out)
{
	uint8_t nonce[13], aad[32];
	size_t aad_len, body_len;
	uint8_t *body;
	uint64_t pn;

	if (hdrlen < 24 || len < hdrlen + CCMP_HDR_LEN + CCMP_MIC_LEN)
		return 0;
	if (!(frame[hdrlen + 3] & 0x20))
		return 0;
	pn = ccmp_hdr_pn(frame + hdrlen);
	body = frame + hdrlen + CCMP_HDR_LEN;
	body_len = len - hdrlen - CCMP_HDR_LEN - CCMP_MIC_LEN;
	aad_len = ccmp_aad(frame, pn, nonce, aad);
	if (!aes_ccm_decrypt(key, nonce, aad, aad_len, body, body_len,
			     body + body_len))
		return 0;
	memmove(frame + hdrlen, body, body_len);
	if (pn_out)
		*pn_out = pn;
	return hdrlen + body_len;
}

/* CMAC over FC, the three addresses and the body with the MIC zeroed. */
static bool bip_mic(const uint8_t key[16], const uint8_t *frame, size_t len,
		    uint8_t mic[8])
{
	uint8_t buf[20 + WLAN_MAX_MPDU];
	uint8_t full[16];
	size_t body = len - WLAN_HDR_LEN;

	if (len < WLAN_HDR_LEN + BIP_MMIE_LEN || body > WLAN_MAX_MPDU)
		return false;
	buf[0] = frame[0];
	buf[1] = frame[1] & ~(FC1_RETRY | FC1_PWRMGT | FC1_MOREDATA);
	memcpy(buf + 2, frame + 4, 18);
	memcpy(buf + 20, frame + WLAN_HDR_LEN, body);
	memset(buf + 20 + body - 8, 0, 8);
	aes_cmac(key, buf, 20 + body, full);
	memcpy(mic, full, 8);
	return true;
}

bool bip_verify(const uint8_t key[16], const uint8_t *frame, size_t len,
		uint16_t *key_id, uint64_t *ipn)
{
	const uint8_t *e;
	uint8_t mic[8], diff = 0;
	uint64_t n = 0;

	if (len < WLAN_HDR_LEN + BIP_MMIE_LEN)
		return false;
	e = frame + len - BIP_MMIE_LEN;
	if (e[0] != EID_MMIE || e[1] != 16)
		return false;
	if (!bip_mic(key, frame, len, mic))
		return false;
	for (int i = 0; i < 8; i++)
		diff |= mic[i] ^ e[10 + i];
	if (diff)
		return false;
	for (int i = 5; i >= 0; i--)
		n = n << 8 | e[4 + i];
	if (key_id)
		*key_id = get_le16(e + 2);
	if (ipn)
		*ipn = n;
	return true;
}

size_t bip_protect(const uint8_t key[16], uint16_t key_id, uint64_t ipn,
		   uint8_t *frame, size_t len)
{
	uint8_t *e = frame + len;
	uint8_t mic[8];

	e[0] = EID_MMIE;
	e[1] = 16;
	put_le16_(e + 2, key_id);
	for (int i = 0; i < 6; i++)
		e[4 + i] = ipn >> (8 * i);
	memset(e + 10, 0, 8);
	if (!bip_mic(key, frame, len + BIP_MMIE_LEN, mic))
		return 0;
	memcpy(e + 10, mic, 8);
	return len + BIP_MMIE_LEN;
}
