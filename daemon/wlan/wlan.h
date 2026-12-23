/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * A client-only 802.11 layer: scanning, authentication, association, keys and
 * the data path. It stands in for mac80211 on top of mt_dev.h. Not thread
 * safe: every call must come from one thread.
 */
#ifndef MT76_OSX_WLAN_H
#define MT76_OSX_WLAN_H

#include "bss.h"
#include "mt_dev.h"
#include "rate.h"

typedef struct wlan wlan;

#define WLAN_SCAN_MAX_SSIDS	8

struct wlan_scan_request {
	struct {
		uint8_t ssid[WLAN_MAX_SSID];
		size_t len;
	} ssid[WLAN_SCAN_MAX_SSIDS];	/* len 0 is the wildcard */
	size_t n_ssids;			/* 0 requests a passive scan */
	const int *freqs;		/* 0 terminated, NULL for all */
	const uint8_t *extra_ies;
	size_t extra_ies_len;
};

struct wlan_auth_request {
	uint8_t bssid[6];
	int freq;
	uint8_t ssid[WLAN_MAX_SSID];
	size_t ssid_len;
	uint16_t alg;			/* AUTH_ALG_OPEN or AUTH_ALG_SAE */
	/* SAE only: transaction, status and fields, as sent on the air */
	const uint8_t *auth_data;
	size_t auth_data_len;
	const uint8_t *ies;
	size_t ies_len;
};

struct wlan_assoc_request {
	uint8_t bssid[6];
	int freq;
	uint8_t ssid[WLAN_MAX_SSID];
	size_t ssid_len;
	const uint8_t *ies;		/* RSN element and friends */
	size_t ies_len;
	bool privacy;			/* data frames must be encrypted */
	bool mfp;			/* protected management frames */
};

struct wlan_wmm_ac {
	uint8_t aifsn, ecwmin, ecwmax;
	uint16_t txop_32us;
};

struct wlan_assoc_result {
	uint8_t bssid[6];
	int freq;
	uint16_t status;
	const uint8_t *req_ies;
	size_t req_ies_len;
	const uint8_t *resp_ies;
	size_t resp_ies_len;
	const uint8_t *resp_frame;
	size_t resp_frame_len;
	const uint8_t *beacon_ies;
	size_t beacon_ies_len;
};

struct wlan_callbacks {
	uint64_t (*now_ms)(void *ctx);
	void (*log)(void *ctx, const char *line);
	/*
	 * Starts a new receive epoch: transfers that arrive from the adapter
	 * from now on are handed to wlan_rx() with the returned number, which
	 * is higher than every earlier one.
	 */
	uint32_t (*new_rx_epoch)(void *ctx);
	/* aborted only if wlan_scan_abort() or a new connection ended it */
	void (*scan_done)(void *ctx, bool aborted);
	void (*auth)(void *ctx, const uint8_t *bssid, uint16_t alg,
		     uint16_t transaction, uint16_t status, const uint8_t *ies,
		     size_t ies_len);
	void (*auth_timeout)(void *ctx, const uint8_t *bssid);
	void (*assoc)(void *ctx, const struct wlan_assoc_result *r);
	void (*assoc_timeout)(void *ctx, const uint8_t *bssid);
	/* The link is already torn down when this runs. */
	void (*disconnected)(void *ctx, const uint8_t *bssid, uint16_t reason,
			     bool disassoc, bool locally_generated,
			     const uint8_t *ies, size_t ies_len);
	void (*unprot_disconnect)(void *ctx, const uint8_t *sa,
				  const uint8_t *da, uint16_t reason,
				  bool disassoc);
	/* A whole management frame, already decrypted. */
	void (*action)(void *ctx, const uint8_t *frame, size_t len, int signal,
		       int freq);
	void (*eapol)(void *ctx, const uint8_t *src, const uint8_t *data,
		      size_t len);
	/* A received Ethernet frame for the host. */
	void (*ethernet)(void *ctx, const uint8_t *frame, size_t len);
};

enum wlan_state {
	WLAN_IDLE,
	WLAN_AUTHENTICATING,
	WLAN_AUTHENTICATED,
	WLAN_ASSOCIATING,
	WLAN_ASSOCIATED,
};

enum wlan_key_alg {
	WLAN_KEY_NONE,
	WLAN_KEY_TKIP,
	WLAN_KEY_CCMP,
	WLAN_KEY_BIP,		/* BIP-CMAC-128, key indices 4 and 5 */
};

/* Negotiation of transmit aggregation. */
enum txba_state { TXBA_IDLE, TXBA_PENDING, TXBA_ACTIVE, TXBA_FAILED };

struct wlan_status {
	enum wlan_state state;
	uint8_t bssid[6];
	uint8_t ssid[WLAN_MAX_SSID];
	size_t ssid_len;
	int freq;
	int center_freq;
	enum mt_width width;
	int signal;
	struct mt_rate tx_rate;
	uint32_t tx_kbps;
	uint32_t rx_kbps;
	bool tx_ampdu;
	int rx_ba_sessions;
	uint64_t tx_packets, tx_bytes, tx_dropped;
	uint64_t tx_retries, tx_failed;
	uint64_t rx_packets, rx_bytes, rx_dropped;
	uint64_t rx_replays, rx_decrypt_errors, rx_sw_decrypted;
	/* Responses count only when addressed to us, which proves that the
	 * access point heard our request. */
	uint64_t tx_probe_requests, rx_probe_responses;
	/* Block-ack negotiation, both directions. */
	uint64_t addba_sent, addba_accepted, addba_refused;
	uint64_t addba_received, addba_declined, delba_received;
	uint64_t addba_late, addba_unmatched;
	enum txba_state txba_state;
	/* What the access point sends us, and whether it hears our
	 * management frames. */
	uint64_t rx_action, rx_mgmt_protected_dropped;
	uint64_t rx_qos_data, rx_nonqos_data;
	uint64_t mgmt_tx_acked, mgmt_tx_unacked;
	int last_action_category;
	/* The start of the last block-ack frame from the access point. */
	uint8_t last_ba_frame[48];
	size_t last_ba_len;
};

wlan *wlan_new(mt_dev *dev, const struct wlan_callbacks *cb, void *ctx);
void wlan_free(wlan *w);

/*
 * One bulk IN transfer from the adapter, and the receive epoch it arrived in.
 * buf is modified.
 */
void wlan_rx(wlan *w, uint8_t *buf, size_t len, uint32_t epoch);
/*
 * Runs expired timers. Returns the time (on the now_ms clock) by which it must
 * be called again.
 */
uint64_t wlan_poll(wlan *w);

/* The radio keeps refusing to change channel and needs a reset. */
bool wlan_radio_failed(const wlan *w);
/* The radio is away from the network: keep data frames until it is back. */
bool wlan_tx_held(const wlan *w);

int wlan_scan(wlan *w, const struct wlan_scan_request *req);
void wlan_scan_abort(wlan *w);
size_t wlan_bss_count(const wlan *w);
const struct wlan_bss *wlan_bss_get(const wlan *w, size_t i);

int wlan_authenticate(wlan *w, const struct wlan_auth_request *req);
int wlan_associate(wlan *w, const struct wlan_assoc_request *req);
int wlan_deauthenticate(wlan *w, const uint8_t *bssid, uint16_t reason);
void wlan_set_authorized(wlan *w, bool authorized);

/*
 * addr is the peer for a pairwise key. seq is the receive sequence counter,
 * least significant byte first. WLAN_KEY_NONE removes a key.
 */
int wlan_set_key(wlan *w, enum wlan_key_alg alg, bool pairwise,
		 const uint8_t *addr, int key_idx, const uint8_t *seq,
		 size_t seq_len, const uint8_t *key, size_t key_len);

/* An EAPOL payload for the authenticator. */
int wlan_send_eapol(wlan *w, const uint8_t *dst, const uint8_t *data,
		    size_t len);
/* An Ethernet frame from the host. */
int wlan_send_ethernet(wlan *w, const uint8_t *frame, size_t len);
/* An action frame body, starting with the category. */
int wlan_send_action(wlan *w, const uint8_t *dst, const uint8_t *body,
		     size_t len);

enum wlan_state wlan_get_state(const wlan *w);
void wlan_get_status(const wlan *w, struct wlan_status *out);

#endif
