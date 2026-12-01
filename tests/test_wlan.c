/* SPDX-License-Identifier: GPL-3.0-or-later */
/* The station layer against a simulated access point, plus a fuzz pass. */
#include <errno.h>

#include "crypto.h"
#include "fake_dev.h"
#include "frames.h"
#include "test.h"
#include "wlan.h"

int test_checks, test_failures;

static const uint8_t AP[6] = { 0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee };
static const uint8_t HOST[6] = { 0x02, 0x99, 0x99, 0x99, 0x99, 0x99 };
static const uint8_t BCAST[6] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };
static const uint8_t TK[17] = "pairwise-key-001";
static const uint8_t GTK[17] = "group-key-000001";
static const uint8_t IGTK[17] = "igtk-key-0000001";

static mt_dev dev;
static wlan *w;
static uint64_t now = 100000;
static uint16_t ap_seq;

static struct {
	int scan_done, auth, auth_timeout, assoc, disconnected, unprot, action,
	    eapol, eth;
	uint16_t status, reason;
	bool local;
	uint8_t last_eth[1600];
	size_t last_eth_len;
} ev;

static uint64_t cb_now(void *c) { return now; }
static void cb_log(void *c, const char *l) {}
static void cb_scan(void *c, bool a) { ev.scan_done++; }
static void cb_auth(void *c, const uint8_t *b, uint16_t alg, uint16_t t,
		    uint16_t status, const uint8_t *ies, size_t n)
{
	ev.auth++;
	ev.status = status;
}
static void cb_auth_to(void *c, const uint8_t *b) { ev.auth_timeout++; }
static void cb_assoc(void *c, const struct wlan_assoc_result *r)
{
	ev.assoc++;
	ev.status = r->status;
}
static void cb_assoc_to(void *c, const uint8_t *b) {}
static void cb_disc(void *c, const uint8_t *b, uint16_t reason, bool dis,
		    bool local, const uint8_t *ies, size_t n)
{
	ev.disconnected++;
	ev.reason = reason;
	ev.local = local;
}
static void cb_unprot(void *c, const uint8_t *sa, const uint8_t *da,
		      uint16_t reason, bool dis)
{
	ev.unprot++;
}
static void cb_action(void *c, const uint8_t *f, size_t n, int s, int freq)
{
	ev.action++;
}
static void cb_eapol(void *c, const uint8_t *src, const uint8_t *d, size_t n)
{
	ev.eapol++;
}
static void cb_eth(void *c, const uint8_t *f, size_t n)
{
	ev.eth++;
	if (n <= sizeof(ev.last_eth)) {
		memcpy(ev.last_eth, f, n);
		ev.last_eth_len = n;
	}
}

static const struct wlan_callbacks callbacks = {
	cb_now, cb_log, cb_scan, cb_auth, cb_auth_to, cb_assoc, cb_assoc_to,
	cb_disc, cb_unprot, cb_action, cb_eapol, cb_eth,
};

/* Hands a frame from the air to the station. */
static void air_rx(const uint8_t *frame, size_t len,
		   const struct fake_rx_hdr *meta)
{
	struct fake_rx_hdr h = { .signal = -45 };
	uint8_t *buf = malloc(sizeof(h) + len);

	if (meta)
		h = *meta;
	memcpy(buf, &h, sizeof(h));
	memcpy(buf + sizeof(h), frame, len);
	wlan_rx(w, buf, sizeof(h) + len);
	free(buf);
}

static void run(int ms)
{
	for (int i = 0; i < ms; i += 10) {
		now += 10;
		wlan_poll(w);
	}
}

static size_t mgmt(uint8_t *f, uint8_t fc0, const uint8_t *da)
{
	memset(f, 0, 24);
	f[0] = fc0;
	memcpy(f + 4, da, 6);
	memcpy(f + 10, AP, 6);
	memcpy(f + 16, AP, 6);
	put_le16_(f + 22, ++ap_seq << 4);
	return 24;
}

static size_t ie(uint8_t *f, size_t n, uint8_t id, const void *d, size_t len)
{
	f[n++] = id;
	f[n++] = len;
	memcpy(f + n, d, len);
	return n + len;
}

static bool ap_without_pmf;

/* An 80 MHz VHT access point on channel 36, by default able to use PMF. */
static size_t ap_ies(uint8_t *f, size_t n)
{
	/* CCMP group and pairwise, PSK and PSK-SHA256, capabilities */
	uint8_t rsn[] = { 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 4,
			  2, 0, 0x00, 0x0f, 0xac, 2, 0x00, 0x0f, 0xac, 6,
			  0x80, 0x00 };

	static const uint8_t rates[] = { 0x8c, 0x12, 0x98, 0x24 };
	static const uint8_t wmm[] = {
		0x00, 0x50, 0xf2, 0x02, 0x01, 0x01, 0x00, 0x00,
		0x03, 0xa4, 0x00, 0x00, 0x27, 0xa4, 0x00, 0x00,
		0x42, 0x43, 0x5e, 0x00, 0x62, 0x32, 0x2f, 0x00 };
	uint8_t ht[26] = { 0xef, 0x01, 0x17, 0xff, 0xff };
	uint8_t htop[22] = { 36, 0x05, 0, 0 };
	uint8_t vht[12] = { 0xb0, 0x01, 0x80, 0x33, 0xfa, 0xff, 0, 0, 0xfa,
			    0xff };
	uint8_t vhtop[5] = { 1, 42, 0, 0, 0 };

	n = ie(f, n, 0, "testnet", 7);
	n = ie(f, n, 1, rates, sizeof(rates));
	if (ap_without_pmf)
		rsn[sizeof(rsn) - 2] = 0;
	n = ie(f, n, 48, rsn, sizeof(rsn));
	n = ie(f, n, 45, ht, sizeof(ht));
	n = ie(f, n, 61, htop, sizeof(htop));
	n = ie(f, n, 191, vht, sizeof(vht));
	n = ie(f, n, 192, vhtop, sizeof(vhtop));
	return ie(f, n, 221, wmm, sizeof(wmm));
}

static void send_beacon(uint8_t fc0, const uint8_t *da)
{
	uint8_t f[256];
	size_t n = mgmt(f, fc0, da);

	memset(f + n, 0, 12);
	put_le16_(f + n + 8, 100);
	put_le16_(f + n + 10, CAPAB_ESS | CAPAB_PRIVACY);
	n += 12;
	n = ap_ies(f, n);
	air_rx(f, n, NULL);
}

/* The next transmitted frame with this frame control byte. */
static struct fake_tx *expect_tx(uint8_t fc0)
{
	struct fake_tx *t;

	while ((t = fake_dev_pop(&dev)))
		if (t->frame[0] == fc0)
			return t;
	return NULL;
}

static void drain_tx(void)
{
	while (fake_dev_pop(&dev))
		;
}

static void test_passive_sweep(void)
{
	struct wlan_scan_request passive = { 0 };
	int transmitted = 0;

	CHECK(!wlan_scan(w, &passive));
	for (int i = 0; i < 400 && !ev.scan_done; i++) {
		now += 10;
		wlan_poll(w);
		if (dev.freq == 5180)
			send_beacon(FC0_BEACON, BCAST);
		while (fake_dev_pop(&dev))
			transmitted++;
	}
	CHECK(ev.scan_done == 1);
	CHECK(transmitted == 0);
	const struct wlan_bss *b = wlan_bss_get(w, 0);
	CHECK(b && b->beacon_seen_ms && b->beacon_rx_freq == 5180);
	ev.scan_done = 0;
}

static void do_scan(void)
{
	struct wlan_scan_request req = { .n_ssids = 1 };
	int probes = 0, radar_tx = 0;
	struct fake_tx *t;

	CHECK(!wlan_scan(w, &req));
	CHECK(wlan_scan(w, &req) == -EBUSY);
	for (int i = 0; i < 400 && !ev.scan_done; i++) {
		now += 10;
		wlan_poll(w);
		if (dev.freq == 5180 && i % 3 == 0)
			send_beacon(FC0_BEACON, BCAST);
		while ((t = fake_dev_pop(&dev))) {
			probes += t->frame[0] == FC0_PROBE_REQ;
			radar_tx += t->freq == 5260 || t->freq == 2472;
		}
	}
	CHECK(ev.scan_done == 1);
	CHECK(probes == 8);	/* every channel but the two passive ones */
	CHECK(radar_tx == 0);
	CHECK(wlan_bss_count(w) == 1);
}

static bool connect_station(bool mfp)
{
	static const uint8_t rsn[] = { 48, 2, 1, 0 };
	struct wlan_auth_request a = { .freq = 5180, .ssid = "testnet",
				       .ssid_len = 7 };
	struct wlan_assoc_request r = { .freq = 5180, .ssid = "testnet",
					.ssid_len = 7, .ies = rsn,
					.ies_len = sizeof(rsn),
					.privacy = true, .mfp = mfp };
	struct fake_tx *t;
	uint8_t f[256];
	size_t n;
	int auths = ev.auth, assocs = ev.assoc;

	send_beacon(FC0_BEACON, BCAST);
	memcpy(a.bssid, AP, 6);
	memcpy(r.bssid, AP, 6);
	drain_tx();
	if (wlan_authenticate(w, &a))
		return false;
	t = expect_tx(FC0_AUTH);
	if (!t || t->freq != 5180)
		return false;

	n = mgmt(f, FC0_AUTH, dev.mac);
	memset(f + n, 0, 6);
	put_le16_(f + n + 2, 2);
	air_rx(f, n + 6, NULL);
	if (ev.auth != auths + 1 || wlan_get_state(w) != WLAN_AUTHENTICATED)
		return false;

	if (wlan_associate(w, &r))
		return false;
	t = expect_tx(FC0_ASSOC_REQ);
	if (!t)
		return false;
	{
		const uint8_t *ies = t->frame + 28;
		size_t len = t->len - 28;
		uint8_t l;

		CHECK(ie_find(ies, len, EID_RSN, &l) != NULL);
		CHECK(ie_find(ies, len, EID_HT_CAP, &l) != NULL);
		CHECK(ie_find(ies, len, EID_VHT_CAP, &l) != NULL);
		CHECK(ie_find_vendor(ies, len, OUI_TYPE_WMM, &l) != NULL);
	}

	n = mgmt(f, FC0_ASSOC_RESP, dev.mac);
	put_le16_(f + n, CAPAB_ESS | CAPAB_PRIVACY);
	put_le16_(f + n + 2, 0);
	put_le16_(f + n + 4, 0xc001);
	n = ap_ies(f, n + 6);
	air_rx(f, n, NULL);
	return ev.assoc == assocs + 1 && ev.status == 0 &&
	       wlan_get_state(w) == WLAN_ASSOCIATED;
}

/* A data frame from the AP carrying an Ethernet payload. */
static size_t ap_data(uint8_t *f, const uint8_t *da, uint16_t sn, int tid,
		      uint16_t type, const char *payload)
{
	size_t n = 26, len = strlen(payload);

	memset(f, 0, 26);
	f[0] = FC0_QOS_DATA;
	f[1] = FC1_FROMDS;
	memcpy(f + 4, da, 6);
	memcpy(f + 10, AP, 6);
	memcpy(f + 16, HOST, 6);
	put_le16_(f + 22, sn << 4);
	f[24] = tid;
	memcpy(f + n, "\xaa\xaa\x03\x00\x00\x00", 6);
	put_be16_(f + n + 6, type);
	memcpy(f + n + 8, payload, len);
	return n + 8 + len;
}

/* Sends it protected, leaving decryption to software. */
static void ap_send_ccmp(const uint8_t *key, int key_idx, uint64_t pn,
			 const uint8_t *plain, size_t len)
{
	uint8_t out[512];
	size_t n = ccmp_protect(key, pn, key_idx, plain, len,
				frame_hdrlen(plain, len), out);

	air_rx(out, n, NULL);
}

static void install_keys(bool mfp)
{
	static const uint8_t rsc[6] = { 5 };

	CHECK(!wlan_set_key(w, WLAN_KEY_CCMP, true, AP, 0, NULL, 0, TK, 16));
	CHECK(!wlan_set_key(w, WLAN_KEY_CCMP, false, BCAST, 1, rsc, 6, GTK,
			    16));
	if (mfp)
		CHECK(!wlan_set_key(w, WLAN_KEY_BIP, false, BCAST, 4, NULL, 0,
				    IGTK, 16));
	wlan_set_authorized(w, true);
}

static void test_data_path(void)
{
	uint8_t f[256], eth[100], plain[256];
	struct fake_tx *t;
	size_t n;
	struct wlan_status st;

	REQUIRE(connect_station(false));
	wlan_get_status(w, &st);
	CHECK(st.width == MT_WIDTH_80 && st.center_freq == 5210);
	CHECK(dev.width == MT_WIDTH_80 && dev.center == 5210);
	CHECK(st.tx_rate.phy == MT_PHY_VHT);

	/* Before the keys: EAPOL passes in clear, nothing else does. */
	n = ap_data(f, dev.mac, 1, 0, 0x888e, "msg1");
	air_rx(f, n, NULL);
	CHECK(ev.eapol == 1);
	n = ap_data(f, dev.mac, 2, 0, 0x0800, "cleartext ip");
	air_rx(f, n, NULL);
	CHECK(ev.eth == 0);

	memcpy(eth, HOST, 6);
	memcpy(eth + 6, dev.mac, 6);
	put_be16_(eth + 12, 0x0800);
	memset(eth + 14, 0, sizeof(eth) - 14);
	CHECK(wlan_send_ethernet(w, eth, sizeof(eth)) == -EACCES);

	drain_tx();
	CHECK(!wlan_send_eapol(w, AP, (const uint8_t *)"msg2", 4));
	t = expect_tx(FC0_QOS_DATA);
	REQUIRE(t);
	CHECK(!(t->frame[1] & FC1_PROTECTED) && !t->p.hw_encrypt &&
	      !t->p.station);

	install_keys(false);
	CHECK(dev.pair_key && dev.group_key[1]);

	/* Installing the same keys again must not reach the hardware. */
	CHECK(!wlan_set_key(w, WLAN_KEY_CCMP, true, AP, 0, NULL, 0, TK, 16));
	CHECK(dev.pair_installs == 1);

	CHECK(!wlan_send_ethernet(w, eth, sizeof(eth)));
	t = expect_tx(FC0_QOS_DATA);
	REQUIRE(t);
	CHECK((t->frame[1] & FC1_PROTECTED) && t->p.hw_encrypt &&
	      t->p.station && !t->p.ampdu);

	/* A spoofed source address cannot be bridged. */
	memcpy(eth + 6, HOST, 6);
	CHECK(wlan_send_ethernet(w, eth, sizeof(eth)) == -EINVAL);

	/* Receive: software decryption, then replay rejection. */
	n = ap_data(plain, dev.mac, 3, 0, 0x0800, "hello station");
	ap_send_ccmp(TK, 0, 10, plain, n);
	CHECK(ev.eth == 1 && ev.last_eth_len == 14 + 13);
	CHECK(!memcmp(ev.last_eth + 6, HOST, 6));
	put_le16_(plain + 22, 4 << 4);
	ap_send_ccmp(TK, 0, 10, plain, n);
	CHECK(ev.eth == 1);
	wlan_get_status(w, &st);
	CHECK(st.rx_replays == 1);

	/* Receive: decrypted by the hardware. */
	{
		struct fake_rx_hdr h = { .signal = -40, .decrypted = true,
					 .has_pn = true, .pn = 11 };

		plain[1] |= FC1_PROTECTED;
		put_le16_(plain + 22, 5 << 4);
		air_rx(plain, n, &h);
		CHECK(ev.eth == 2);
		h.pn = 12;
		h.bad_crypto = true;
		put_le16_(plain + 22, 6 << 4);
		air_rx(plain, n, &h);
		CHECK(ev.eth == 2);
		plain[1] &= ~FC1_PROTECTED;
	}

	/* Cleartext is refused once keys exist, EAPOL included. */
	n = ap_data(f, dev.mac, 7, 0, 0x0800, "injected");
	air_rx(f, n, NULL);
	n = ap_data(f, dev.mac, 8, 0, 0x888e, "injected eapol");
	air_rx(f, n, NULL);
	CHECK(ev.eth == 2 && ev.eapol == 1);

	/* Group traffic uses the group key and honours its RSC. */
	n = ap_data(plain, BCAST, 9, 0, 0x0806, "arp who-has");
	ap_send_ccmp(GTK, 1, 5, plain, n);
	CHECK(ev.eth == 2);
	ap_send_ccmp(GTK, 1, 6, plain, n);
	CHECK(ev.eth == 3);
}

static void ap_action(const uint8_t *body, size_t len)
{
	uint8_t f[128];
	size_t n = mgmt(f, FC0_ACTION, dev.mac);

	memcpy(f + n, body, len);
	air_rx(f, n + len, NULL);
}

static void test_block_ack(void)
{
	/* ADDBA request: TID 0, immediate, 64 buffers, SSN 100 */
	uint8_t req[9] = { 3, 0, 7, 0x02, 0x10, 0, 0, 100 << 4 & 0xff,
			   100 >> 4 };
	uint8_t plain[256], eth[64];
	struct fake_tx *t;
	size_t n;
	int before;

	REQUIRE(connect_station(false));
	install_keys(false);

	drain_tx();
	ap_action(req, sizeof(req));
	t = expect_tx(FC0_ACTION);
	REQUIRE(t);
	CHECK(t->frame[25] == BA_ADDBA_RESP && t->frame[26] == 7 &&
	      get_le16(t->frame + 27) == 0);
	CHECK(dev.rx_ba[0]);

	before = ev.eth;
	n = ap_data(plain, dev.mac, 101, 0, 0x0800, "second");
	ap_send_ccmp(TK, 0, 21, plain, n);
	CHECK(ev.eth == before);
	n = ap_data(plain, dev.mac, 100, 0, 0x0800, "first!!");
	ap_send_ccmp(TK, 0, 20, plain, n);
	/* delivered in order, so neither looks like a replay */
	CHECK(ev.eth == before + 2 && ev.last_eth_len == 14 + 6);

	/* Our own transmit session. */
	drain_tx();
	run(800);
	t = expect_tx(FC0_ACTION);
	REQUIRE(t);
	REQUIRE(t->frame[25] == BA_ADDBA_REQ);
	{
		uint8_t resp[9] = { 3, 1, t->frame[26], 0, 0, 0x02, 0x10 };

		ap_action(resp, sizeof(resp));
	}
	memcpy(eth, HOST, 6);
	memcpy(eth + 6, dev.mac, 6);
	put_be16_(eth + 12, 0x0800);
	memset(eth + 14, 0, sizeof(eth) - 14);
	drain_tx();
	CHECK(!wlan_send_ethernet(w, eth, sizeof(eth)));
	t = expect_tx(FC0_QOS_DATA);
	REQUIRE(t);
	CHECK(t->p.ampdu && t->p.ampdu_factor == 3);
}

/*
 * Runs until we send an ADDBA request, keeping the link alive with beacons.
 * Returns the time that took in ms, or -1 if none came within max_ms.
 */
static int next_addba(int max_ms, uint8_t *token)
{
	struct fake_tx *t;

	for (int ms = 0; ms <= max_ms; ms += 100) {
		while ((t = fake_dev_pop(&dev)))
			if (t->frame[0] == FC0_ACTION &&
			    t->frame[24] == ACTION_BLOCK_ACK &&
			    t->frame[25] == BA_ADDBA_REQ) {
				*token = t->frame[26];
				return ms;
			}
		run(100);
		if (ms % 500 == 0)
			send_beacon(FC0_BEACON, BCAST);
	}
	return -1;
}

static void ap_addba_resp(uint8_t token, uint16_t status)
{
	uint8_t resp[9] = { 3, 1, token, status & 0xff, status >> 8, 0x02,
			    0x10 };

	ap_action(resp, sizeof(resp));
}

/*
 * An access point that ignores or refuses the first requests still gets
 * asked again later, so transmit aggregation is not lost for the connection.
 */
static void test_block_ack_retry(void)
{
	struct wlan_status st, before;
	uint8_t token = 0;
	int ms;

	REQUIRE(connect_station(false));
	install_keys(false);
	drain_tx();
	wlan_get_status(w, &before);

	/* three unanswered requests a second apart, then a pause */
	CHECK(next_addba(1000, &token) >= 0);
	CHECK((ms = next_addba(2000, &token)) >= 900 && ms <= 1100);
	CHECK((ms = next_addba(2000, &token)) >= 900 && ms <= 1100);
	ms = next_addba(30000, &token);
	CHECK(ms >= 15500 && ms <= 16500);
	wlan_get_status(w, &st);
	CHECK(st.addba_sent - before.addba_sent == 4 && !st.tx_ampdu);

	/* a refusal doubles the pause */
	ap_addba_resp(token, 37);
	wlan_get_status(w, &st);
	CHECK(st.addba_refused - before.addba_refused == 1 && st.txba_state == 3 /* failed */);
	ms = next_addba(40000, &token);
	CHECK(ms >= 29500 && ms <= 30500);

	ap_addba_resp(token, 0);
	wlan_get_status(w, &st);
	CHECK(st.tx_ampdu && st.addba_accepted - before.addba_accepted == 1);
	CHECK(st.state == WLAN_ASSOCIATED);
}

/*
 * An access point that answers after we have asked again still gets its
 * answer accepted; an answer to a request we never sent does not count.
 */
static void test_block_ack_late(void)
{
	struct wlan_status st, before;
	uint8_t first = 0, second = 0;

	REQUIRE(connect_station(false));
	install_keys(false);
	drain_tx();
	wlan_get_status(w, &before);

	CHECK(next_addba(1000, &first) >= 0);
	CHECK(next_addba(2000, &second) >= 0 && second != first);
	ap_addba_resp((uint8_t)(second + 50), 0);
	wlan_get_status(w, &st);
	CHECK(!st.tx_ampdu && st.addba_unmatched - before.addba_unmatched == 1);

	ap_addba_resp(first, 0);
	wlan_get_status(w, &st);
	CHECK(st.tx_ampdu && st.addba_late - before.addba_late == 1);
	/* the answer to the newer request changes nothing */
	ap_addba_resp(second, 0);
	wlan_get_status(w, &st);
	CHECK(st.tx_ampdu && st.addba_accepted - before.addba_accepted == 1);
	CHECK(next_addba(20000, &first) < 0);
}

static void ap_deauth(const uint8_t *da);

/*
 * PMF allowed by the supplicant but not offered by the access point, like a
 * network saved with ieee80211w=1: management frames stay in the clear both
 * ways, or block-ack negotiation and deauthentication break.
 */
static void test_pmf_optional(void)
{
	uint8_t req[9] = { 3, 0, 9, 0x02, 0x10, 0, 0, 0, 0 };
	struct wlan_status st, before;
	struct fake_tx *t;
	uint8_t token = 0;
	int disc;

	/* The supplicant leaves PMF off when the access point lacks it. */
	ap_without_pmf = true;
	REQUIRE(connect_station(false));
	install_keys(false);
	drain_tx();
	wlan_get_status(w, &before);

	ap_action(req, sizeof(req));
	wlan_get_status(w, &st);
	CHECK(st.addba_received - before.addba_received == 1);
	t = expect_tx(FC0_ACTION);
	REQUIRE(t);
	CHECK(!(t->frame[1] & FC1_PROTECTED) && t->frame[24] == 3 &&
	      t->frame[25] == BA_ADDBA_RESP);

	/* our own request goes out in the clear too */
	REQUIRE(next_addba(2000, &token) >= 0);
	ap_addba_resp(token, 0);
	wlan_get_status(w, &st);
	CHECK(st.tx_ampdu);

	/* and an unprotected deauthentication is obeyed */
	disc = ev.disconnected;
	ap_deauth(dev.mac);
	CHECK(ev.disconnected == disc + 1);
	CHECK(wlan_get_state(w) == WLAN_IDLE);
	ap_without_pmf = false;
}

/*
 * A beacon without PMF does not overrule the supplicant: a forged one
 * must not turn protection off.
 */
static void test_pmf_beacon_no_downgrade(void)
{
	int disc, unprot;

	ap_without_pmf = true;
	REQUIRE(connect_station(true));
	install_keys(true);
	disc = ev.disconnected;
	unprot = ev.unprot;
	ap_deauth(dev.mac);
	CHECK(ev.disconnected == disc && ev.unprot == unprot + 1);
	CHECK(wlan_get_state(w) == WLAN_ASSOCIATED);
	ap_without_pmf = false;
	wlan_deauthenticate(w, AP, REASON_LEAVING);
	drain_tx();
}

static void ap_deauth(const uint8_t *da)
{
	uint8_t f[64];
	size_t n = mgmt(f, FC0_DEAUTH, da);

	put_le16_(f + n, 7);
	air_rx(f, n + 2, NULL);
}

static void test_mfp(void)
{
	static const uint8_t sa_query[] = { ACTION_SA_QUERY, 0, 1, 2 };
	uint8_t f[128], out[160];
	struct fake_tx *t;
	size_t n;
	int disc, unprot, actions;

	REQUIRE(connect_station(true));
	install_keys(true);
	disc = ev.disconnected;
	unprot = ev.unprot;

	/* Forged deauthentication is reported, not obeyed. */
	ap_deauth(dev.mac);
	CHECK(ev.disconnected == disc && ev.unprot == unprot + 1);
	ap_deauth(BCAST);
	CHECK(ev.disconnected == disc && ev.unprot == unprot + 2);

	/* Our SA Query goes out encrypted. */
	drain_tx();
	CHECK(!wlan_send_action(w, AP, sa_query, sizeof(sa_query)));
	t = expect_tx(FC0_ACTION);
	REQUIRE(t);
	CHECK((t->frame[1] & FC1_PROTECTED) && !t->p.hw_encrypt &&
	      !t->p.station);
	{
		uint8_t copy[128];
		uint64_t pn;

		memcpy(copy, t->frame, t->len);
		n = ccmp_unprotect(TK, copy, t->len, 24, &pn);
		CHECK(n == 24 + sizeof(sa_query) && pn == 1);
		CHECK(!memcmp(copy + 24, sa_query, sizeof(sa_query)));
	}

	/* A protected action frame from the AP reaches the supplicant. */
	actions = ev.action;
	n = mgmt(f, FC0_ACTION, dev.mac);
	memcpy(f + n, sa_query, sizeof(sa_query));
	air_rx(f, n + 4, NULL);
	CHECK(ev.action == actions);
	n = ccmp_protect(TK, 1, 0, f, n + 4, 24, out);
	air_rx(out, n, NULL);
	CHECK(ev.action == actions + 1);

	/* A genuine protected broadcast deauthentication. */
	n = mgmt(f, FC0_DEAUTH, BCAST);
	put_le16_(f + n, 3);
	n = bip_protect(IGTK, 4, 9, f, n + 2);
	air_rx(f, n, NULL);
	CHECK(ev.disconnected == disc + 1 && ev.reason == 3 && !ev.local);
	CHECK(wlan_get_state(w) == WLAN_IDLE && !dev.sta && !dev.pair_key);
}

static void test_timeouts(void)
{
	struct wlan_auth_request a = { .freq = 5180, .ssid = "testnet",
				       .ssid_len = 7 };
	struct fake_tx *t;
	int count = 0, disc;

	memcpy(a.bssid, AP, 6);
	drain_tx();
	CHECK(!wlan_authenticate(w, &a));
	run(2500);
	while ((t = fake_dev_pop(&dev)))
		count += t->frame[0] == FC0_AUTH;
	CHECK(count == 4 && ev.auth_timeout == 1);
	CHECK(wlan_get_state(w) == WLAN_IDLE);

	/* Silence from the AP: probe, then give up. */
	REQUIRE(connect_station(false));
	install_keys(false);
	disc = ev.disconnected;
	drain_tx();
	run(7000);
	CHECK(ev.disconnected == disc + 1 && ev.local &&
	      ev.reason == REASON_INACTIVITY);

	/* Beacons keep the link up, and calibration runs. */
	REQUIRE(connect_station(false));
	install_keys(false);
	disc = ev.disconnected;
	dev.calibrations = 0;
	for (int i = 0; i < 80; i++) {
		run(100);
		send_beacon(FC0_BEACON, BCAST);
		drain_tx();
	}
	CHECK(ev.disconnected == disc && dev.calibrations >= 7);

	/* Scanning while connected comes back to the AP's channel. */
	{
		struct wlan_scan_request req = { .n_ssids = 1 };
		int scans = ev.scan_done, ps = 0, awake = 0;

		drain_tx();
		CHECK(!wlan_scan(w, &req));
		for (int i = 0; i < 600 && ev.scan_done == scans; i++) {
			run(10);
			while ((t = fake_dev_pop(&dev)))
				if (t->frame[0] == FC0_NULL) {
					if (t->frame[1] & FC1_PWRMGT)
						ps++;
					else
						awake++;
				}
		}
		CHECK(ev.scan_done == scans + 1);
		CHECK(ps > 2 && ps == awake);
		CHECK(dev.freq == 5180 && dev.width == MT_WIDTH_80);
	}
	wlan_deauthenticate(w, AP, REASON_LEAVING);
	CHECK(wlan_get_state(w) == WLAN_IDLE);
}

static void ap_auth(uint16_t alg, uint16_t transaction, uint16_t status)
{
	uint8_t f[30] = { FC0_AUTH };

	memcpy(f + 4, dev.mac, 6);
	memcpy(f + 10, AP, 6);
	memcpy(f + 16, AP, 6);
	put_le16_(f + 24, alg);
	put_le16_(f + 26, transaction);
	put_le16_(f + 28, status);
	air_rx(f, sizeof(f), NULL);
}

/* A refused or abandoned authentication must not block later scans. */
static void test_auth_failures(void)
{
	static const uint8_t commit[] = { 1, 0, 0, 0, 19, 0 };
	struct wlan_auth_request a = { .freq = 5180, .ssid = "testnet",
				       .ssid_len = 7, .alg = AUTH_ALG_SAE,
				       .auth_data = commit,
				       .auth_data_len = sizeof(commit) };
	struct wlan_scan_request req = { .n_ssids = 1 };
	int timeouts = ev.auth_timeout, answers;

	memcpy(a.bssid, AP, 6);
	wlan_deauthenticate(w, NULL, REASON_LEAVING);

	/* The access point refuses. */
	CHECK(!wlan_authenticate(w, &a));
	CHECK(wlan_scan(w, &req) == -EBUSY);
	answers = ev.auth;
	ap_auth(AUTH_ALG_SAE, 2, 15);
	CHECK(ev.auth == answers + 1 && ev.status == 15);
	CHECK(wlan_get_state(w) == WLAN_IDLE);
	CHECK(!wlan_scan(w, &req));
	wlan_scan_abort(w);

	/* An accepted commit that the supplicant never follows up. */
	CHECK(!wlan_authenticate(w, &a));
	ap_auth(AUTH_ALG_SAE, 1, 126);
	CHECK(wlan_get_state(w) == WLAN_AUTHENTICATING);
	run(4000);
	CHECK(wlan_get_state(w) == WLAN_AUTHENTICATING);
	run(2000);
	CHECK(wlan_get_state(w) == WLAN_IDLE);
	CHECK(ev.auth_timeout == timeouts + 1);
	drain_tx();
}

/* Random and mutated frames in every connection state. */
static void test_fuzz(void)
{
	static const uint8_t types[] = {
		FC0_BEACON, FC0_PROBE_RESP, FC0_AUTH, FC0_ASSOC_RESP,
		FC0_DEAUTH, FC0_DISASSOC, FC0_ACTION, FC0_BAR, FC0_DATA,
		FC0_QOS_DATA, FC0_QOS_NULL };

	srandom(1234);
	for (int round = 0; round < 60; round++) {
		if (connect_station(round & 1) && (round % 3))
			install_keys(round & 1);
		for (int i = 0; i < 2000; i++) {
			uint8_t f[400];
			size_t len = 10 + random() % 120;
			struct fake_rx_hdr h = { .signal = -50 };

			for (size_t k = 0; k < len; k++)
				f[k] = random();
			f[0] = types[random() % sizeof(types)];
			if (random() % 8) {
				/* mostly pass the address filters */
				f[1] = FC1_FROMDS |
				       (random() % 4 ? 0 : FC1_PROTECTED) |
				       (random() % 8 ? 0 : FC1_ORDER);
				memcpy(f + 4, random() % 3 ? dev.mac : BCAST,
				       6);
				if (len >= 22) {
					memcpy(f + 10, AP, 6);
					memcpy(f + 16, AP, 6);
				}
				if (len >= 24)
					f[22] &= 0xf0;
				if (len > 24 && f[0] == FC0_ACTION) {
					f[1] = 0;
					f[24] = random() % 2 ? 3 : f[24] % 12;
					if (len > 25)
						f[25] %= 4;
				}
				if (len > 40 && f[0] == FC0_QOS_DATA &&
				    !(random() % 2)) {
					f[1] = FC1_FROMDS;
					memcpy(f + 26,
					       "\xaa\xaa\x03\x00\x00\x00", 6);
				}
			}
			if (random() % 2) {
				h.decrypted = true;
				h.has_pn = random() % 8;
				h.pn = i + 100;
				h.key_idx = random() % 4;
			}
			air_rx(f, len, &h);
			if (!(i % 50))
				run(random() % 120);
			if (!(i % 16))
				drain_tx();
		}
		wlan_deauthenticate(w, NULL, REASON_LEAVING);
		drain_tx();
	}
	CHECK(wlan_get_state(w) == WLAN_IDLE);
}

int main(void)
{
	fake_dev_init(&dev);
	w = wlan_new(&dev, &callbacks, NULL);

	test_passive_sweep();
	do_scan();
	test_data_path();
	wlan_deauthenticate(w, AP, REASON_LEAVING);
	test_block_ack();
	test_block_ack_retry();
	test_block_ack_late();
	test_pmf_optional();
	test_pmf_beacon_no_downgrade();
	wlan_deauthenticate(w, AP, REASON_LEAVING);
	test_mfp();
	test_timeouts();
	test_auth_failures();
	test_fuzz();

	wlan_free(w);
	printf("station: %d checks, %d failures\n", test_checks,
	       test_failures);
	return test_failures != 0;
}
