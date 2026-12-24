/* SPDX-License-Identifier: GPL-3.0-or-later */
/* State shared by the three parts of the station layer. */
#ifndef MT76_OSX_WLAN_PRIV_H
#define MT76_OSX_WLAN_PRIV_H

#include "frames.h"
#include "reorder.h"
#include "wlan.h"

#define NUM_TIDS		16
#define NONQOS_TID		16
#define MAX_SCAN_CHANNELS	64
#define MGMT_BUF_LEN		1500
#define TXBA_TOKENS		4

#define CALIB_INTERVAL_MS	1000
#define TXSTAT_INTERVAL_MS	100
#define MACCHECK_INTERVAL_MS	500
#define BEACON_LOSS_MIN_MS	3500
#define PROBE_WAIT_MS		1500

struct wlan_key {
	enum wlan_key_alg alg;
	uint8_t key[32];
	size_t len;
	uint64_t rx_pn;		/* group keys and IGTKs */
	uint32_t rx_epoch;	/* the first one that can belong to this key */
};

/* What the access point told us about itself. */
struct ap_info {
	uint16_t capab;
	bool wmm, ht, vht, has_ht_op, has_vht_op, cck_only;
	bool use_vht;		/* set by us: the adapter can do it */
	uint16_t ht_cap;
	uint8_t ampdu_params;
	uint8_t ht_mcs[2];
	uint8_t ht_param;
	uint16_t ht_op_mode;
	uint32_t vht_cap;
	uint16_t vht_rx_map;
	uint8_t vht_width, vht_ccfs0;
	uint8_t erp;
	int wmm_set;		/* parameter set count, -1 if absent */
	bool have_wmm_params;
	struct wlan_wmm_ac ac[4];
	bool rsn_mfpc;		/* the access point can protect management */
};

struct wlan {
	mt_dev *dev;
	struct wlan_callbacks cb;
	void *ctx;
	uint8_t mac[6];
	bool has_vht;
	int tuned_freq;		/* where the radio is, 0 if unknown */
	uint32_t tuned_epoch;	/* the first one heard there */
	int tune_failures;	/* in a row */
	struct bss_table bss;

	struct {
		bool active;
		struct wlan_scan_request req;
		uint8_t *extra_ies;
		int chan[MAX_SCAN_CHANNELS];
		int n, pos;
		bool off_channel;
		int since_home;
		uint64_t deadline;
	} scan;

	enum wlan_state state;
	uint8_t bssid[6];
	uint8_t ssid[WLAN_MAX_SSID];
	size_t ssid_len;
	int freq, center_freq;
	enum mt_width width;
	uint16_t beacon_int;
	bool privacy, mfp, authorized;
	struct ap_info ap;

	/* the authentication or association frame awaiting an answer */
	uint8_t pending[MGMT_BUF_LEN];
	size_t pending_len;
	bool pending_active;
	int tries;
	uint64_t pending_deadline;
	uint16_t auth_alg;

	struct wlan_key ptk;
	int ptk_idx;
	struct wlan_key gtk[4];
	struct wlan_key igtk[2];
	uint64_t ptk_rx_pn[NUM_TIDS + 1];
	uint64_t ptk_rx_mgmt_pn;
	uint64_t mgmt_tx_pn;

	uint16_t seq[NUM_TIDS];
	uint32_t last_seqctl[NUM_TIDS + 1];	/* value + 1, 0 is none */
	uint32_t last_mgmt_seqctl;

	struct reorder reorder[NUM_TIDS];

	struct {
		enum txba_state state;
		uint8_t token;
		int tries;
		uint64_t deadline;
		uint32_t retry_ms;	/* pause after the next failure */
		/* Recent request tokens: some access points answer after
		 * we have given up and asked again. */
		uint8_t sent[TXBA_TOKENS];
		unsigned int n_sent;
	} txba;

	struct rc rc;
	int signal;
	uint64_t last_rx_ap;
	bool probing;
	uint64_t probe_start, probe_deadline;
	uint64_t next_calib, next_txstat, next_maccheck;

	struct wlan_status stats;
};

uint64_t wlan_now(const wlan *w);
void wlan_log(wlan *w, const char *fmt, ...)
	__attribute__((format(printf, 2, 3)));

/* wlan_tx.c */
bool wlan_mfp_active(const wlan *w);
size_t wlan_mgmt_hdr(uint8_t *out, uint8_t fc0, const uint8_t *da,
		     const uint8_t *sa, const uint8_t *bssid);
int wlan_tx_mgmt(wlan *w, const uint8_t *frame, size_t len, int freq);
int wlan_tx_probe_req(wlan *w, const uint8_t *da, const uint8_t *ssid,
		      size_t ssid_len, int freq, const uint8_t *extra,
		      size_t extra_len);
void wlan_tx_nullfunc(wlan *w, bool power_save);
void wlan_tx_deauth(wlan *w, uint16_t reason);
size_t wlan_build_assoc_req(wlan *w, const struct wlan_assoc_request *req,
			    uint8_t *out, size_t max);
void wlan_tx_addba_request(wlan *w);

/* wlan_rx.c */
void wlan_stop_rx_ba(wlan *w, int tid, bool flush);

/* wlan.c */
void wlan_parse_ap_ies(struct ap_info *ap, const uint8_t *ies, size_t len);
void wlan_apply_edca(wlan *w);
void wlan_apply_bss_params(wlan *w);
/* A scan has the radio on another channel, and the access point waits. */
bool wlan_off_channel(const wlan *w);
/* Interrupts that. Fails if the radio is not on the network's channel. */
int wlan_go_home(wlan *w);
void wlan_txba_failed(wlan *w);
void wlan_txba_ended(wlan *w);
void wlan_teardown(wlan *w);
void wlan_connection_lost(wlan *w, uint16_t reason, bool send_deauth);
void wlan_handle_auth(wlan *w, const uint8_t *body, size_t len);
void wlan_handle_assoc_resp(wlan *w, const uint8_t *frame, size_t len);

#endif
