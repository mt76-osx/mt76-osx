/* SPDX-License-Identifier: GPL-3.0-or-later */
/* The 802.11 constants the station code uses. */
#ifndef MT76_OSX_IEEE80211_H
#define MT76_OSX_IEEE80211_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define WLAN_ADDR_LEN		6
#define WLAN_HDR_LEN		24
#define WLAN_MAX_MPDU		2400
#define WLAN_MAX_SSID		32

/* Frame control, first octet: version, type and subtype. */
#define FC0_TYPE_MASK		0x0c
#define FC0_TYPE_MGMT		0x00
#define FC0_TYPE_CTRL		0x04
#define FC0_TYPE_DATA		0x08
#define FC0_SUBTYPE_MASK	0xf0

#define FC0_ASSOC_REQ		0x00
#define FC0_ASSOC_RESP		0x10
#define FC0_REASSOC_RESP	0x30
#define FC0_PROBE_REQ		0x40
#define FC0_PROBE_RESP		0x50
#define FC0_BEACON		0x80
#define FC0_DISASSOC		0xa0
#define FC0_AUTH		0xb0
#define FC0_DEAUTH		0xc0
#define FC0_ACTION		0xd0

#define FC0_BAR			0x84
#define FC0_DATA		0x08
#define FC0_NULL		0x48
#define FC0_QOS_DATA		0x88
#define FC0_QOS_NULL		0xc8
#define FC0_DATA_NO_BODY	0x40	/* subtype bit: no frame body */
#define FC0_DATA_QOS		0x80	/* subtype bit: QoS control present */

/* Frame control, second octet. */
#define FC1_TODS		0x01
#define FC1_FROMDS		0x02
#define FC1_MOREFRAG		0x04
#define FC1_RETRY		0x08
#define FC1_PWRMGT		0x10
#define FC1_MOREDATA		0x20
#define FC1_PROTECTED		0x40
#define FC1_ORDER		0x80

#define QOS_TID_MASK		0x0f
#define QOS_AMSDU		0x80

#define CAPAB_ESS		0x0001
#define CAPAB_PRIVACY		0x0010
#define CAPAB_SHORT_PREAMBLE	0x0020
#define CAPAB_SPECTRUM_MGMT	0x0100
#define CAPAB_SHORT_SLOT	0x0400

#define EID_SSID		0
#define EID_SUPP_RATES		1
#define EID_DS_PARAMS		3
#define EID_PWR_CAPABILITY	33
#define EID_SUPPORTED_CHANNELS	36
#define EID_CHANNEL_SWITCH	37
#define EID_ERP_INFO		42
#define EID_HT_CAP		45
#define EID_RSN			48
#define EID_EXT_SUPP_RATES	50
#define EID_HT_OPERATION	61
#define EID_MMIE		76
#define EID_VHT_CAP		191
#define EID_VHT_OPERATION	192
#define EID_VENDOR		221

#define ACTION_BLOCK_ACK	3
#define ACTION_PUBLIC		4
#define ACTION_HT		7
#define ACTION_SA_QUERY		8

#define BA_ADDBA_REQ		0
#define BA_ADDBA_RESP		1
#define BA_DELBA		2

#define AUTH_ALG_OPEN		0
#define AUTH_ALG_SAE		3

#define STATUS_SUCCESS		0
#define REASON_UNSPECIFIED	1
#define REASON_LEAVING		3
#define REASON_INACTIVITY	4

#define ETHERTYPE_IPV4_		0x0800
#define ETHERTYPE_IPV6_		0x86dd
#define ETHERTYPE_EAPOL_	0x888e

static inline uint16_t get_le16(const uint8_t *p)
{
	return p[0] | p[1] << 8;
}

static inline uint16_t get_be16(const uint8_t *p)
{
	return p[0] << 8 | p[1];
}

static inline uint32_t get_le32(const uint8_t *p)
{
	return p[0] | p[1] << 8 | p[2] << 16 | (uint32_t)p[3] << 24;
}

static inline void put_le16_(uint8_t *p, uint16_t v)
{
	p[0] = v;
	p[1] = v >> 8;
}

static inline void put_be16_(uint8_t *p, uint16_t v)
{
	p[0] = v >> 8;
	p[1] = v;
}

static inline void put_le32_(uint8_t *p, uint32_t v)
{
	put_le16_(p, v);
	put_le16_(p + 2, v >> 16);
}

static inline bool addr_equal(const uint8_t *a, const uint8_t *b)
{
	return !memcmp(a, b, WLAN_ADDR_LEN);
}

static inline bool addr_is_group(const uint8_t *a)
{
	return a[0] & 1;
}

static inline bool addr_is_broadcast(const uint8_t *a)
{
	return (a[0] & a[1] & a[2] & a[3] & a[4] & a[5]) == 0xff;
}

static inline int channel_freq(bool is_5g, uint8_t channel)
{
	return (is_5g ? 5000 : 2407) + 5 * channel;
}

/*
 * Whether protected management frames cover action frames of this category.
 * The exceptions are public, HT, unprotected WNM, unprotected DMG, VHT and
 * vendor specific.
 */
static inline bool action_is_robust(uint8_t category)
{
	return category != ACTION_PUBLIC && category != ACTION_HT &&
	       category != 11 && category != 15 && category != 21 &&
	       category != 127;
}

/*
 * Returns the body of the first element with this id (and its length in *len),
 * or NULL. Truncated elements end the walk.
 */
static inline const uint8_t *ie_find(const uint8_t *ies, size_t n, uint8_t id,
				     uint8_t *len)
{
	while (n >= 2 && (size_t)ies[1] + 2 <= n) {
		if (ies[0] == id) {
			*len = ies[1];
			return ies + 2;
		}
		n -= ies[1] + 2;
		ies += ies[1] + 2;
	}
	return NULL;
}

/* Same for a vendor element starting with this OUI and type byte. */
static inline const uint8_t *ie_find_vendor(const uint8_t *ies, size_t n,
					    uint32_t oui_type, uint8_t *len)
{
	while (n >= 2 && (size_t)ies[1] + 2 <= n) {
		if (ies[0] == EID_VENDOR && ies[1] >= 4 &&
		    ((uint32_t)ies[2] << 24 | ies[3] << 16 | ies[4] << 8 |
		     ies[5]) == oui_type) {
			*len = ies[1];
			return ies + 2;
		}
		n -= ies[1] + 2;
		ies += ies[1] + 2;
	}
	return NULL;
}

#define OUI_TYPE_WMM		0x0050f202u

#endif
