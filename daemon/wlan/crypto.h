/* SPDX-License-Identifier: GPL-3.0-or-later */
/* CCMP-128 and BIP-CMAC-128 for the frames the hardware does not handle. */
#ifndef MT76_OSX_CRYPTO_H
#define MT76_OSX_CRYPTO_H

#include "ieee80211.h"

#define CCMP_HDR_LEN	8
#define CCMP_MIC_LEN	8
#define BIP_MMIE_LEN	18	/* element header, key id, IPN and MIC */

void aes_cmac(const uint8_t key[16], const uint8_t *msg, size_t len,
	      uint8_t out[16]);

/*
 * frame holds a complete MPDU (header + plaintext body). Writes the protected
 * MPDU to out, which needs len + 16 bytes. Returns the new length or 0.
 */
size_t ccmp_protect(const uint8_t key[16], uint64_t pn, int key_idx,
		    const uint8_t *frame, size_t len, size_t hdrlen,
		    uint8_t *out);
/*
 * Decrypts a protected MPDU in place and removes the CCMP header and MIC.
 * Returns the new length, or 0 if the frame does not authenticate.
 */
size_t ccmp_unprotect(const uint8_t key[16], uint8_t *frame, size_t len,
		      size_t hdrlen, uint64_t *pn);

/*
 * Checks the management MIC element at the end of a group-addressed robust
 * management frame. On success returns true with the key id and IPN.
 */
bool bip_verify(const uint8_t key[16], const uint8_t *frame, size_t len,
		uint16_t *key_id, uint64_t *ipn);
/* Appends an MMIE; the buffer needs len + BIP_MMIE_LEN bytes. */
size_t bip_protect(const uint8_t key[16], uint16_t key_id, uint64_t ipn,
		   uint8_t *frame, size_t len);

#endif
