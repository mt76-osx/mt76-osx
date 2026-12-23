/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * The length of an 802.11 header. The adapter pads after it and the station
 * layer decrypts after it, so both must agree on where it ends.
 */
#ifndef MT76_OSX_HDRLEN_H
#define MT76_OSX_HDRLEN_H

#include <stddef.h>
#include <stdint.h>

/* 0 if the frame is shorter than its header, or of a reserved type. */
static inline size_t mt_hdrlen(const uint8_t *f, size_t len)
{
	size_t n = 24;

	if (len < 2)
		return 0;
	switch (f[0] & 0x0c) {
	case 0x00: /* management, with an HT control field if "order" is set */
		if (f[1] & 0x80)
			n += 4;
		break;
	case 0x04: /* control: CTS and ACK have one address */
		n = (f[0] & 0xf0) == 0xc0 || (f[0] & 0xf0) == 0xd0 ? 10 : 16;
		break;
	case 0x08: /* data */
		if ((f[1] & 0x03) == 0x03)
			n += 6;
		if (f[0] & 0x80) {
			n += 2;
			if (f[1] & 0x80)
				n += 4;
		}
		break;
	default:
		return 0;
	}
	return n <= len ? n : 0;
}

#endif
