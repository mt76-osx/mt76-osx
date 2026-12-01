/*
 * wpa_supplicant driver for MT76x2U adapters on macOS
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * The whole radio lives in this process: USB through IOUSBHost, the hardware
 * code from mt76, and a station-only 802.11 layer. wpa_supplicant runs the SME
 * and the key handshakes; this file connects the two and the network backend
 * to wpa_supplicant's event loop.
 */

#include "includes.h"
#include <fcntl.h>
#include <pthread.h>

#include "common.h"
#include "eloop.h"
#include "common/ieee802_11_defs.h"
#include "common/wpa_common.h"
#include "driver.h"

#include "mt_usb.h"
#include "mt_dev.h"
#include "wlan.h"
#include "netif.h"
#include "mt76_daemon.h"

#define RXQ_MAX_FRAMES	2048
#define RX_BATCH	128
#define TX_BACKLOG_MAX	48

struct rx_node {
	struct rx_node *next;
	size_t len;
	u8 data[];
};

struct mt76_drv {
	void *ctx;			/* struct wpa_supplicant */
	char ifname[32];
	mt_usb *usb;
	mt_dev *dev;
	wlan *wl;
	struct netif *netif;
	u8 mac[ETH_ALEN];
	char firmware_dir[512];
	char netif_kind[16];

	/* filled on the USB queue, drained on the event loop */
	pthread_mutex_t lock;
	struct rx_node *rx_head, *rx_tail;
	int rx_count;
	unsigned long rx_overflow;
	int pipe[2];

	int netif_fd;
	int power_fd;
	bool netif_paused;
	bool link_up;
	bool stopping;
	bool survey_sweeping;
};

static struct mt76_drv *global_drv;

static u64 drv_now_ms(void *ctx)
{
	struct os_reltime t;

	os_get_reltime(&t);
	return (u64) t.sec * 1000 + t.usec / 1000;
}

static void drv_netif_log(const char *line)
{
	wpa_printf(MSG_INFO, "mt76: %s", line);
}

static void drv_wlan_log(void *ctx, const char *line)
{
	wpa_printf(MSG_INFO, "mt76: %s", line);
}

static void drv_hw_log(int level, const char *line)
{
	/* mt_log levels: error, warning, info, debug */
	int msg = level == 0 ? MSG_ERROR : level == 1 ? MSG_WARNING :
		level == 2 ? MSG_INFO : MSG_DEBUG;

	wpa_printf(msg, "mt76: %s", line);
}

/* Timers */

static void drv_timer(void *eloop_ctx, void *timeout_ctx);

/* Runs the timers on the next turn of the event loop. */
static void drv_kick(struct mt76_drv *drv)
{
	if (drv->stopping)
		return;
	eloop_cancel_timeout(drv_timer, drv, NULL);
	eloop_register_timeout(0, 0, drv_timer, drv, NULL);
}

static void drv_netif_tx(void *ctx, const u8 *frame, size_t len)
{
	struct mt76_drv *drv = ctx;

	wlan_send_ethernet(drv->wl, frame, len);
}

static void drv_timer(void *eloop_ctx, void *timeout_ctx)
{
	struct mt76_drv *drv = eloop_ctx;
	u64 now, next, t;
	u64 delay;

	if (drv->stopping)
		return;
	if (mt_dev_gone(drv->dev)) {
		wpa_printf(MSG_ERROR, "mt76: the adapter was removed");
		drv->stopping = true;
		mt76_daemon_set_exit_reason(MT76_EXIT_DEVICE_GONE);
		eloop_terminate();
		return;
	}

	next = wlan_poll(drv->wl);
	now = drv_now_ms(drv);
	if (drv->netif && drv->netif->ops->tick) {
		t = drv->netif->ops->tick(drv->netif, now, drv_netif_tx, drv);
		if (t && t < next)
			next = t;
	}
	delay = next > now ? next - now : 1;
	if (delay > 1000)
		delay = 1000;
	/* a callback may already have asked for an earlier run */
	if (!eloop_is_timeout_registered(drv_timer, drv, NULL))
		eloop_register_timeout(delay / 1000, (delay % 1000) * 1000,
				       drv_timer, drv, NULL);
}

/* Host transmit */

static void drv_netif_readable(int sock, void *eloop_ctx, void *sock_ctx);

static void drv_netif_resume(void *eloop_ctx, void *timeout_ctx);

/*
 * Takes no more frames from the host than the USB queue has room for, so that
 * the rest wait in the host's queue instead of being dropped here.
 */
static void drv_netif_pump(struct mt76_drv *drv)
{
	int room = TX_BACKLOG_MAX - mt_usb_tx_inflight(drv->usb);
	bool more = true;

	if (room > 0)
		more = drv->netif->ops->read(drv->netif, room, drv_netif_tx,
					     drv);
	if (!more && mt_usb_tx_inflight(drv->usb) < TX_BACKLOG_MAX)
		return;
	drv->netif_paused = true;
	eloop_unregister_read_sock(drv->netif_fd);
	eloop_register_timeout(0, 500, drv_netif_resume, drv, NULL);
}

static void drv_netif_resume(void *eloop_ctx, void *timeout_ctx)
{
	struct mt76_drv *drv = eloop_ctx;

	if (!drv->netif_paused || drv->stopping)
		return;
	if (mt_usb_tx_inflight(drv->usb) > TX_BACKLOG_MAX / 2) {
		eloop_register_timeout(0, 500, drv_netif_resume, drv, NULL);
		return;
	}
	drv->netif_paused = false;
	eloop_register_read_sock(drv->netif_fd, drv_netif_readable, drv, NULL);
	/* frames may be waiting that will not make the descriptor readable */
	drv_netif_pump(drv);
}

static void drv_netif_readable(int sock, void *eloop_ctx, void *sock_ctx)
{
	drv_netif_pump(eloop_ctx);
}

static void drv_set_link(struct mt76_drv *drv, bool up)
{
	if (drv->link_up == up || !drv->netif)
		return;
	drv->link_up = up;
	drv->netif->ops->set_link(drv->netif, up);
	drv_kick(drv);
}

/* Receive */

static void drv_usb_rx(void *ctx, const u8 *data, size_t len)
{
	struct mt76_drv *drv = ctx;
	struct rx_node *n = malloc(sizeof(*n) + len);
	bool wake;

	if (!n)
		return;
	n->next = NULL;
	n->len = len;
	memcpy(n->data, data, len);

	pthread_mutex_lock(&drv->lock);
	if (drv->rx_count >= RXQ_MAX_FRAMES) {
		drv->rx_overflow++;
		pthread_mutex_unlock(&drv->lock);
		free(n);
		return;
	}
	wake = !drv->rx_head;
	if (drv->rx_tail)
		drv->rx_tail->next = n;
	else
		drv->rx_head = n;
	drv->rx_tail = n;
	drv->rx_count++;
	pthread_mutex_unlock(&drv->lock);

	if (wake && write(drv->pipe[1], "", 1) < 0) {
		/* the pipe is full, so a wakeup is already pending */
	}
}

static struct rx_node * drv_rx_pop(struct mt76_drv *drv)
{
	struct rx_node *n;

	pthread_mutex_lock(&drv->lock);
	n = drv->rx_head;
	if (n) {
		drv->rx_head = n->next;
		if (!drv->rx_head)
			drv->rx_tail = NULL;
		drv->rx_count--;
	}
	pthread_mutex_unlock(&drv->lock);
	return n;
}

static void drv_rx_ready(int sock, void *eloop_ctx, void *sock_ctx)
{
	struct mt76_drv *drv = eloop_ctx;
	char tmp[64];
	struct rx_node *n;
	int i;
	bool more;

	while (read(sock, tmp, sizeof(tmp)) > 0)
		;
	for (i = 0; i < RX_BATCH && !drv->stopping; i++) {
		n = drv_rx_pop(drv);
		if (!n)
			break;
		wlan_rx(drv->wl, n->data, n->len);
		free(n);
	}
	/* Give timers and sockets a turn before taking the rest. */
	pthread_mutex_lock(&drv->lock);
	more = drv->rx_head != NULL;
	pthread_mutex_unlock(&drv->lock);
	if (more && write(drv->pipe[1], "", 1) < 0) {
		/* already pending */
	}
	drv_kick(drv);
}

/* Events from the 802.11 layer */

static void drv_scan_done_event(void *eloop_ctx, void *timeout_ctx)
{
	struct mt76_drv *drv = eloop_ctx;
	union wpa_event_data event;

	os_memset(&event, 0, sizeof(event));
	event.scan_info.aborted = timeout_ctx != NULL;
	wpa_supplicant_event(drv->ctx, EVENT_SCAN_RESULTS, &event);
}

static void cb_scan_done(void *ctx, bool aborted)
{
	struct mt76_drv *drv = ctx;

	if (drv->survey_sweeping) {
		drv->survey_sweeping = false;
		return;
	}
	/*
	 * A scan can be aborted from inside authenticate(), so the event must
	 * not be delivered on this stack.
	 */
	eloop_register_timeout(0, 0, drv_scan_done_event, drv,
			       aborted ? drv : NULL);
}

static void cb_auth(void *ctx, const u8 *bssid, u16 alg, u16 transaction,
		    u16 status, const u8 *ies, size_t ies_len)
{
	struct mt76_drv *drv = ctx;
	union wpa_event_data event;

	os_memset(&event, 0, sizeof(event));
	os_memcpy(event.auth.peer, bssid, ETH_ALEN);
	os_memcpy(event.auth.bssid, bssid, ETH_ALEN);
	event.auth.auth_type = alg;
	event.auth.auth_transaction = transaction;
	event.auth.status_code = status;
	event.auth.ies = ies;
	event.auth.ies_len = ies_len;
	wpa_supplicant_event(drv->ctx, EVENT_AUTH, &event);
}

static void cb_auth_timeout(void *ctx, const u8 *bssid)
{
	struct mt76_drv *drv = ctx;
	union wpa_event_data event;

	os_memset(&event, 0, sizeof(event));
	os_memcpy(event.timeout_event.addr, bssid, ETH_ALEN);
	wpa_supplicant_event(drv->ctx, EVENT_AUTH_TIMED_OUT, &event);
}

static void cb_assoc(void *ctx, const struct wlan_assoc_result *r)
{
	struct mt76_drv *drv = ctx;
	union wpa_event_data event;

	os_memset(&event, 0, sizeof(event));
	if (r->status != WLAN_STATUS_SUCCESS) {
		event.assoc_reject.bssid = r->bssid;
		event.assoc_reject.status_code = r->status;
		event.assoc_reject.resp_ies = r->resp_ies;
		event.assoc_reject.resp_ies_len = r->resp_ies_len;
		wpa_supplicant_event(drv->ctx, EVENT_ASSOC_REJECT, &event);
		return;
	}
	event.assoc_info.req_ies = r->req_ies;
	event.assoc_info.req_ies_len = r->req_ies_len;
	event.assoc_info.resp_ies = r->resp_ies;
	event.assoc_info.resp_ies_len = r->resp_ies_len;
	event.assoc_info.resp_frame = r->resp_frame;
	event.assoc_info.resp_frame_len = r->resp_frame_len;
	event.assoc_info.beacon_ies = r->beacon_ies;
	event.assoc_info.beacon_ies_len = r->beacon_ies_len;
	event.assoc_info.freq = r->freq;
	event.assoc_info.addr = r->bssid;
	wpa_supplicant_event(drv->ctx, EVENT_ASSOC, &event);
}

static void cb_assoc_timeout(void *ctx, const u8 *bssid)
{
	struct mt76_drv *drv = ctx;
	union wpa_event_data event;

	os_memset(&event, 0, sizeof(event));
	os_memcpy(event.timeout_event.addr, bssid, ETH_ALEN);
	wpa_supplicant_event(drv->ctx, EVENT_ASSOC_TIMED_OUT, &event);
}

static void cb_disconnected(void *ctx, const u8 *bssid, u16 reason,
			    bool disassoc, bool local, const u8 *ies,
			    size_t ies_len)
{
	struct mt76_drv *drv = ctx;
	union wpa_event_data event;

	drv_set_link(drv, false);
	os_memset(&event, 0, sizeof(event));
	if (disassoc) {
		event.disassoc_info.addr = bssid;
		event.disassoc_info.reason_code = reason;
		event.disassoc_info.ie = ies;
		event.disassoc_info.ie_len = ies_len;
		event.disassoc_info.locally_generated = local;
		wpa_supplicant_event(drv->ctx, EVENT_DISASSOC, &event);
	} else {
		event.deauth_info.addr = bssid;
		event.deauth_info.reason_code = reason;
		event.deauth_info.ie = ies;
		event.deauth_info.ie_len = ies_len;
		event.deauth_info.locally_generated = local;
		wpa_supplicant_event(drv->ctx, EVENT_DEAUTH, &event);
	}
}

static void cb_unprot_disconnect(void *ctx, const u8 *sa, const u8 *da,
				 u16 reason, bool disassoc)
{
	struct mt76_drv *drv = ctx;
	union wpa_event_data event;

	os_memset(&event, 0, sizeof(event));
	if (disassoc) {
		event.unprot_disassoc.sa = sa;
		event.unprot_disassoc.da = da;
		event.unprot_disassoc.reason_code = reason;
		wpa_supplicant_event(drv->ctx, EVENT_UNPROT_DISASSOC, &event);
	} else {
		event.unprot_deauth.sa = sa;
		event.unprot_deauth.da = da;
		event.unprot_deauth.reason_code = reason;
		wpa_supplicant_event(drv->ctx, EVENT_UNPROT_DEAUTH, &event);
	}
}

static void cb_action(void *ctx, const u8 *frame, size_t len, int signal,
		      int freq)
{
	struct mt76_drv *drv = ctx;
	union wpa_event_data event;

	os_memset(&event, 0, sizeof(event));
	event.rx_mgmt.frame = frame;
	event.rx_mgmt.frame_len = len;
	event.rx_mgmt.freq = freq;
	event.rx_mgmt.ssi_signal = signal;
	wpa_supplicant_event(drv->ctx, EVENT_RX_MGMT, &event);
}

static void cb_eapol(void *ctx, const u8 *src, const u8 *data, size_t len)
{
	mt76_l2_rx_eapol(src, data, len);
}

static void cb_ethernet(void *ctx, const u8 *frame, size_t len)
{
	struct mt76_drv *drv = ctx;

	if (drv->netif)
		drv->netif->ops->input(drv->netif, frame, len);
}

static const struct wlan_callbacks drv_wlan_cb = {
	.now_ms = drv_now_ms,
	.log = drv_wlan_log,
	.scan_done = cb_scan_done,
	.auth = cb_auth,
	.auth_timeout = cb_auth_timeout,
	.assoc = cb_assoc,
	.assoc_timeout = cb_assoc_timeout,
	.disconnected = cb_disconnected,
	.unprot_disconnect = cb_unprot_disconnect,
	.action = cb_action,
	.eapol = cb_eapol,
	.ethernet = cb_ethernet,
};

int mt76_drv_send_eapol(const u8 *dst, const u8 *data, size_t len)
{
	if (!global_drv)
		return -1;
	if (wlan_send_eapol(global_drv->wl, dst, data, len))
		return -1;
	drv_kick(global_drv);
	return 0;
}

const u8 * mt76_drv_mac(void)
{
	return global_drv ? global_drv->mac : NULL;
}

/* Setup and teardown */

static void drv_free(struct mt76_drv *drv)
{
	struct rx_node *n;

	drv->stopping = true;
	eloop_cancel_timeout(drv_timer, drv, ELOOP_ALL_CTX);
	eloop_cancel_timeout(drv_netif_resume, drv, ELOOP_ALL_CTX);
	eloop_cancel_timeout(drv_scan_done_event, drv, ELOOP_ALL_CTX);
	if (drv->power_fd >= 0)
		eloop_unregister_read_sock(drv->power_fd);
	mt76_power_stop();

	if (drv->netif) {
		if (drv->netif_fd >= 0 && !drv->netif_paused)
			eloop_unregister_read_sock(drv->netif_fd);
		if (drv->link_up)
			drv->netif->ops->set_link(drv->netif, false);
		drv->netif->ops->destroy(drv->netif);
	}
	wlan_free(drv->wl);
	/* Shuts the MAC down first; this also stops USB receive. */
	mt_dev_close(drv->dev);
	mt_usb_close(drv->usb);
	if (drv->pipe[0] >= 0) {
		eloop_unregister_read_sock(drv->pipe[0]);
		close(drv->pipe[0]);
		close(drv->pipe[1]);
	}
	while ((n = drv_rx_pop(drv)))
		free(n);
	pthread_mutex_destroy(&drv->lock);
	if (global_drv == drv)
		global_drv = NULL;
	os_free(drv);
}

static void drv_power_event(int sock, void *eloop_ctx, void *sock_ctx)
{
	struct mt76_drv *drv = eloop_ctx;
	char c;

	if (read(sock, &c, 1) != 1)
		return;
	wpa_printf(MSG_INFO, "mt76: the system is going to sleep");
	wlan_deauthenticate(drv->wl, NULL, WLAN_REASON_DEAUTH_LEAVING);
	drv->stopping = true;
	/* The supervisor starts a fresh process after wake. */
	mt76_daemon_set_exit_reason(MT76_EXIT_SLEEP);
	eloop_terminate();
}

static void * drv_init2(void *ctx, const char *ifname, void *global_priv,
			enum wpa_p2p_mode p2p_mode)
{
	struct mt76_drv *drv;
	const char *fw;
	char err[256] = "";

	if (global_drv) {
		wpa_printf(MSG_ERROR, "mt76: only one interface is supported");
		return NULL;
	}
	drv = os_zalloc(sizeof(*drv));
	if (!drv)
		return NULL;
	drv->ctx = ctx;
	drv->pipe[0] = drv->pipe[1] = -1;
	drv->netif_fd = -1;
	drv->power_fd = -1;
	pthread_mutex_init(&drv->lock, NULL);
	os_strlcpy(drv->ifname, ifname, sizeof(drv->ifname));
	os_strlcpy(drv->netif_kind, "test", sizeof(drv->netif_kind));
	fw = getenv("MT76_FIRMWARE_DIR");
	os_strlcpy(drv->firmware_dir, fw ? fw : mt76_default_firmware_dir(),
		   sizeof(drv->firmware_dir));

	if (pipe(drv->pipe)) {
		drv->pipe[0] = -1;
		goto fail;
	}
	fcntl(drv->pipe[0], F_SETFL, O_NONBLOCK);
	fcntl(drv->pipe[1], F_SETFL, O_NONBLOCK);
	eloop_register_read_sock(drv->pipe[0], drv_rx_ready, drv, NULL);

	mt76_daemon_hook_logging(drv_hw_log);
	if (mt_usb_open(&drv->usb, err, sizeof(err))) {
		wpa_printf(MSG_ERROR, "mt76: USB: %s", err);
		mt76_daemon_set_exit_reason(MT76_EXIT_NO_DEVICE);
		goto fail;
	}
	wpa_printf(MSG_INFO, "mt76: %s", mt_usb_description(drv->usb));
	if (mt_dev_open(&drv->dev, drv->usb, drv->firmware_dir, drv_usb_rx,
			drv, err, sizeof(err))) {
		wpa_printf(MSG_ERROR, "mt76: %s", err);
		mt76_daemon_set_exit_reason(MT76_EXIT_DEVICE_ERROR);
		goto fail;
	}
	mt_dev_macaddr(drv->dev, drv->mac);
	drv->wl = wlan_new(drv->dev, &drv_wlan_cb, drv);
	if (!drv->wl || mt_dev_start(drv->dev)) {
		wpa_printf(MSG_ERROR, "mt76: cannot start the radio");
		mt76_daemon_set_exit_reason(MT76_EXIT_DEVICE_ERROR);
		goto fail;
	}

	drv->power_fd = mt76_power_start();
	if (drv->power_fd >= 0)
		eloop_register_read_sock(drv->power_fd, drv_power_event, drv,
					 NULL);

	global_drv = drv;
	drv_kick(drv);
	return drv;

fail:
	drv_free(drv);
	return NULL;
}

static void drv_deinit(void *priv)
{
	struct mt76_drv *drv = priv;

	wlan_deauthenticate(drv->wl, NULL, WLAN_REASON_DEAUTH_LEAVING);
	drv_free(drv);
}

/* Parses "key=value key=value" from -p or driver_param. */
static int drv_set_param(void *priv, const char *param)
{
	struct mt76_drv *drv = priv;
	char err[256] = "";
	const char *p;

	if (param && (p = os_strstr(param, "netif="))) {
		size_t n = strcspn(p + 6, " \t");

		if (n >= sizeof(drv->netif_kind))
			return -1;
		os_memcpy(drv->netif_kind, p + 6, n);
		drv->netif_kind[n] = '\0';
	}
	if (drv->netif)
		return 0;
	drv->netif = netif_create(drv->netif_kind, drv->mac, drv_netif_log,
				  err, sizeof(err));
	if (!drv->netif) {
		wpa_printf(MSG_ERROR, "mt76: network backend: %s", err);
		mt76_daemon_set_exit_reason(MT76_EXIT_CONFIG);
		return -1;
	}
	drv->netif_fd = drv->netif->ops->fd(drv->netif);
	if (drv->netif_fd >= 0)
		eloop_register_read_sock(drv->netif_fd, drv_netif_readable,
					 drv, NULL);
	return 0;
}

static const u8 * drv_get_mac_addr(void *priv)
{
	struct mt76_drv *drv = priv;

	return drv->mac;
}

static int drv_get_capa(void *priv, struct wpa_driver_capa *capa)
{
	os_memset(capa, 0, sizeof(*capa));
	capa->key_mgmt = WPA_DRIVER_CAPA_KEY_MGMT_WPA_PSK |
		WPA_DRIVER_CAPA_KEY_MGMT_WPA2_PSK |
		WPA_DRIVER_CAPA_KEY_MGMT_PSK_SHA256 |
		WPA_DRIVER_CAPA_KEY_MGMT_SAE;
	/* TKIP is offered as a group cipher only; see set_key(). */
	capa->enc = WPA_DRIVER_CAPA_ENC_TKIP | WPA_DRIVER_CAPA_ENC_CCMP |
		WPA_DRIVER_CAPA_ENC_BIP;
	capa->auth = WPA_DRIVER_AUTH_OPEN;
	capa->flags = WPA_DRIVER_FLAGS_SME | WPA_DRIVER_FLAGS_SAE |
		WPA_DRIVER_FLAGS_VALID_ERROR_CODES;
	capa->max_scan_ssids = 4;
	capa->max_probe_req_ie_len = 512;
	return 0;
}

static int drv_scan2(void *priv, struct wpa_driver_scan_params *params)
{
	struct mt76_drv *drv = priv;
	struct wlan_scan_request req;
	size_t i;
	int ret;

	os_memset(&req, 0, sizeof(req));
	for (i = 0; i < params->num_ssids &&
		     req.n_ssids < WLAN_SCAN_MAX_SSIDS; i++) {
		if (params->ssids[i].ssid_len > SSID_MAX_LEN)
			continue;
		if (params->ssids[i].ssid_len)
			os_memcpy(req.ssid[req.n_ssids].ssid,
				  params->ssids[i].ssid,
				  params->ssids[i].ssid_len);
		req.ssid[req.n_ssids++].len = params->ssids[i].ssid_len;
	}
	req.freqs = params->freqs;
	req.extra_ies = params->extra_ies;
	req.extra_ies_len = params->extra_ies_len;

	/* Normal station work always has priority over a survey dwell. */
	if (drv->survey_sweeping)
		wlan_scan_abort(drv->wl);
	ret = wlan_scan(drv->wl, &req);
	if (ret == 0)
		drv_kick(drv);
	return ret;
}

static int drv_abort_scan(void *priv, u64 scan_cookie)
{
	struct mt76_drv *drv = priv;

	wlan_scan_abort(drv->wl);
	return 0;
}

static struct wpa_scan_results * drv_get_scan_results(void *priv,
						      const u8 *bssid)
{
	struct mt76_drv *drv = priv;
	struct wpa_scan_results *res;
	size_t i, count = wlan_bss_count(drv->wl);
	u64 now = drv_now_ms(drv);

	res = os_zalloc(sizeof(*res));
	if (!res)
		return NULL;
	res->res = os_calloc(count ? count : 1, sizeof(*res->res));
	if (!res->res) {
		os_free(res);
		return NULL;
	}
	for (i = 0; i < count; i++) {
		const struct wlan_bss *b = wlan_bss_get(drv->wl, i);
		struct wpa_scan_res *r;

		if (bssid && !ether_addr_equal(bssid, b->bssid))
			continue;
		r = os_zalloc(sizeof(*r) + b->ies_len + b->beacon_ies_len);
		if (!r)
			break;
		r->flags = WPA_SCAN_LEVEL_DBM | WPA_SCAN_QUAL_INVALID |
			WPA_SCAN_NOISE_INVALID;
		os_memcpy(r->bssid, b->bssid, ETH_ALEN);
		r->freq = b->freq;
		r->beacon_int = b->beacon_int;
		r->caps = b->capab;
		r->level = b->signal;
		r->tsf = b->tsf;
		r->age = now - b->last_seen_ms;
		r->ie_len = b->ies_len;
		r->beacon_ie_len = b->beacon_ies_len;
		if (b->ies_len)
			os_memcpy(r + 1, b->ies, b->ies_len);
		if (b->beacon_ies_len)
			os_memcpy((u8 *) (r + 1) + b->ies_len, b->beacon_ies,
				  b->beacon_ies_len);
		res->res[res->num++] = r;
	}
	return res;
}

static int drv_authenticate(void *priv, struct wpa_driver_auth_params *params)
{
	struct mt76_drv *drv = priv;
	struct wlan_auth_request req;
	int ret;

	if (params->local_state_change)
		return 0;
	os_memset(&req, 0, sizeof(req));
	if (!params->bssid || params->ssid_len > SSID_MAX_LEN)
		return -1;
	os_memcpy(req.bssid, params->bssid, ETH_ALEN);
	req.freq = params->freq;
	if (params->ssid_len)
		os_memcpy(req.ssid, params->ssid, params->ssid_len);
	req.ssid_len = params->ssid_len;
	if (params->auth_alg & WPA_AUTH_ALG_SAE)
		req.alg = WLAN_AUTH_SAE;
	else if (params->auth_alg & WPA_AUTH_ALG_OPEN)
		req.alg = WLAN_AUTH_OPEN;
	else
		return -1;
	req.auth_data = params->auth_data;
	req.auth_data_len = params->auth_data_len;
	req.ies = params->ie;
	req.ies_len = params->ie_len;

	if (wlan_get_state(drv->wl) == WLAN_ASSOCIATED)
		drv_set_link(drv, false);
	ret = wlan_authenticate(drv->wl, &req);
	drv_kick(drv);
	return ret;
}

static int drv_associate(void *priv,
			 struct wpa_driver_associate_params *params)
{
	struct mt76_drv *drv = priv;
	struct wlan_assoc_request req;
	int ret;

	os_memset(&req, 0, sizeof(req));
	if (!params->bssid || params->ssid_len > SSID_MAX_LEN)
		return -1;
	os_memcpy(req.bssid, params->bssid, ETH_ALEN);
	req.freq = params->freq.freq;
	if (params->ssid_len)
		os_memcpy(req.ssid, params->ssid, params->ssid_len);
	req.ssid_len = params->ssid_len;
	req.ies = params->wpa_ie;
	req.ies_len = params->wpa_ie_len;
	req.privacy = params->key_mgmt_suite != WPA_KEY_MGMT_NONE ||
		params->pairwise_suite != WPA_CIPHER_NONE;
	/*
	 * wpa_supplicant turns "optional" into "required" when the access
	 * point advertises protection, and the 4-way handshake checks the
	 * access point's RSN element it decided from. Left at "optional", the
	 * access point cannot do it, and protection is not used.
	 */
	req.mfp = params->mgmt_frame_protection == MGMT_FRAME_PROTECTION_REQUIRED;

	ret = wlan_associate(drv->wl, &req);
	drv_kick(drv);
	return ret;
}

static int drv_deauthenticate(void *priv, const u8 *addr, u16 reason_code)
{
	struct mt76_drv *drv = priv;

	drv_set_link(drv, false);
	wlan_deauthenticate(drv->wl, addr, reason_code);
	drv_kick(drv);
	return 0;
}

static int drv_set_key(void *priv, struct wpa_driver_set_key_params *params)
{
	struct mt76_drv *drv = priv;
	enum wlan_key_alg alg;
	bool pairwise = !!(params->key_flag & KEY_FLAG_PAIRWISE);

	/*
	 * wpa_supplicant offers the next pairwise key before it sends message
	 * 4/4, for hardware that can add a receive-only key. Installing it for
	 * both directions would encrypt that message with a key the access
	 * point does not use yet. It expects other drivers to decline.
	 */
	if (params->key_flag & KEY_FLAG_NEXT)
		return -1;

	switch (params->alg) {
	case WPA_ALG_NONE:
		alg = WLAN_KEY_NONE;
		break;
	case WPA_ALG_TKIP:
		alg = WLAN_KEY_TKIP;
		break;
	case WPA_ALG_CCMP:
		alg = WLAN_KEY_CCMP;
		break;
	case WPA_ALG_BIP_CMAC_128:
		alg = WLAN_KEY_BIP;
		break;
	default:
		wpa_printf(MSG_ERROR, "mt76: unsupported key algorithm %d",
			   params->alg);
		return -1;
	}
	return wlan_set_key(drv->wl, alg, pairwise, params->addr,
			    params->key_idx, params->seq, params->seq_len,
			    params->key, params->key_len) ? -1 : 0;
}

static int drv_send_mlme(void *priv, const u8 *data, size_t data_len,
			 int noack, unsigned int freq, const u16 *csa_offs,
			 size_t csa_offs_len, int no_encrypt,
			 unsigned int wait, int link_id)
{
	struct mt76_drv *drv = priv;

	return wlan_send_mgmt(drv->wl, data, data_len) ? -1 : 0;
}

static int drv_send_action(void *priv, unsigned int freq, unsigned int wait,
			   const u8 *dst, const u8 *src, const u8 *bssid,
			   const u8 *data, size_t data_len, int no_cck,
			   int link_id)
{
	struct mt76_drv *drv = priv;

	return wlan_send_action(drv->wl, dst, data, data_len) ? -1 : 0;
}

static int drv_set_supp_port(void *priv, int authorized)
{
	struct mt76_drv *drv = priv;

	wlan_set_authorized(drv->wl, authorized);
	drv_kick(drv);
	return 0;
}

static int drv_set_operstate(void *priv, int state)
{
	struct mt76_drv *drv = priv;

	if (state)
		wlan_set_authorized(drv->wl, true);
	drv_set_link(drv, state != 0);
	return 0;
}

static int drv_get_bssid(void *priv, u8 *bssid)
{
	struct mt76_drv *drv = priv;
	struct wlan_status st;

	wlan_get_status(drv->wl, &st);
	if (st.state != WLAN_ASSOCIATED)
		os_memset(bssid, 0, ETH_ALEN);
	else
		os_memcpy(bssid, st.bssid, ETH_ALEN);
	return 0;
}

static int drv_get_ssid(void *priv, u8 *ssid)
{
	struct mt76_drv *drv = priv;
	struct wlan_status st;

	wlan_get_status(drv->wl, &st);
	if (st.state != WLAN_ASSOCIATED)
		return 0;
	os_memcpy(ssid, st.ssid, st.ssid_len);
	return st.ssid_len;
}

static int drv_signal_poll(void *priv, struct wpa_signal_info *si)
{
	struct mt76_drv *drv = priv;
	struct wlan_status st;

	wlan_get_status(drv->wl, &st);
	if (st.state != WLAN_ASSOCIATED)
		return -1;
	os_memset(si, 0, sizeof(*si));
	si->frequency = st.freq;
	si->data.signal = st.signal;
	si->data.current_tx_rate = st.tx_kbps;
	si->data.current_rx_rate = st.rx_kbps;
	si->data.tx_packets = st.tx_packets;
	si->data.rx_packets = st.rx_packets;
	si->chanwidth = st.width == MT_WIDTH_80 ? CHAN_WIDTH_80 :
		st.width == MT_WIDTH_40 ? CHAN_WIDTH_40 : CHAN_WIDTH_20;
	si->center_frq1 = st.center_freq;
	return 0;
}

/* A sweep is finite even if the viewer quits. Reading a page never tunes the radio. */
int mt76_survey(void *priv, const char *request, char *reply, size_t size,
		int station_idle)
{
	struct mt76_drv *drv = priv;
	size_t used = 0, index, end, count;
	u64 now = drv_now_ms(drv);

	if (!os_strcmp(request, "SWEEP")) {
		struct wlan_scan_request passive = { 0 };
		const char *status = "STATION";
		if (drv->survey_sweeping) {
			status = "SWEEPING";
		} else if (station_idle && wlan_get_state(drv->wl) == WLAN_IDLE) {
			int ret = wlan_scan(drv->wl, &passive);
			if (ret == 0) {
				drv->survey_sweeping = true;
				drv_kick(drv);
				status = "SWEEPING";
			} else if (ret == -EBUSY) {
				status = "BUSY";
			} else {
				return -1;
			}
		}
		return os_snprintf(reply, size, "%s\n", status);
	}
	if (os_strncmp(request, "PAGE ", 5) || !request[5] ||
	    strspn(request + 5, "0123456789") != strlen(request + 5))
		return -1;
	index = strtoul(request + 5, NULL, 10);
	if (index > BSS_MAX)
		return -1;
	count = wlan_bss_count(drv->wl);
	end = index + 16 < count ? index + 16 : count;
	used = os_snprintf(reply, size, "NEXT %zu\n", end < count ? end : 0);
	for (; index < end; index++) {
		const struct wlan_bss *b = wlan_bss_get(drv->wl, index);
		const u8 *ssid;
		u8 len;
		char hex[WLAN_MAX_SSID * 2 + 1] = "";
		int n;

		if (!b || !b->beacon_ies)
			continue;
		ssid = ie_find(b->beacon_ies, b->beacon_ies_len, EID_SSID, &len);
		if (ssid && len <= WLAN_MAX_SSID)
			wpa_snprintf_hex(hex, sizeof(hex), ssid, len);
		n = os_snprintf(reply + used, size - used,
				MACSTR "\t%s\t%u\t%d\t%u\t%llu\n",
				MAC2STR(b->bssid), hex, b->beacon_channel,
				b->beacon_signal, b->beacon_rx_freq,
				(unsigned long long)(now - b->beacon_seen_ms));
		if (os_snprintf_error(size - used, n))
			return -1;
		used += n;
	}
	return used;
}

/* Reported by "wpa_cli status-driver"; the menu bar app reads it. */
static int drv_status(void *priv, char *buf, size_t buflen)
{
	struct mt76_drv *drv = priv;
	struct wlan_status st;
	u8 mac[ETH_ALEN];
	int len;
	char netif[256] = "";

	wlan_get_status(drv->wl, &st);
	mt_dev_macaddr(drv->dev, mac);
	len = os_snprintf(buf, buflen,
			  "adapter=%s\nusb_mbps=%d\nfirmware=%s\n"
			  "mac=" MACSTR "\n"
			  "link=%d\nfreq=%d\nwidth=%d\nsignal=%d\n"
			  "tx_kbps=%u\nrx_kbps=%u\ntx_ampdu=%d\n"
			  "rx_ba_sessions=%d\n"
			  "tx_packets=%llu\ntx_bytes=%llu\ntx_dropped=%llu\n"
			  "tx_retries=%llu\ntx_failed=%llu\n"
			  "rx_packets=%llu\nrx_bytes=%llu\nrx_dropped=%llu\n"
			  "rx_replays=%llu\nrx_decrypt_errors=%llu\n"
			  "rx_overflow=%lu\n"
			  "tx_probe_requests=%llu\nrx_probe_responses=%llu\n"
			  "txba_state=%s\naddba_sent=%llu\naddba_accepted=%llu\n"
			  "addba_refused=%llu\naddba_received=%llu\n"
			  "addba_declined=%llu\ndelba_received=%llu\n"
			  "addba_late=%llu\naddba_unmatched=%llu\n"
			  "rx_action=%llu\nlast_action_category=%d\n"
			  "rx_mgmt_protected_dropped=%llu\n"
			  "rx_qos_data=%llu\nrx_nonqos_data=%llu\n"
			  "mgmt_tx_acked=%llu\nmgmt_tx_unacked=%llu\n",
			  mt_usb_description(drv->usb),
			  mt_usb_speed_mbps(drv->usb),
			  mt_dev_fw_version(drv->dev), MAC2STR(mac),
			  drv->link_up,
			  st.state ? st.freq : 0,
			  st.state ? 20 << st.width : 0,
			  st.state ? st.signal : 0,
			  st.tx_kbps, st.rx_kbps, st.tx_ampdu,
			  st.rx_ba_sessions,
			  st.tx_packets, st.tx_bytes, st.tx_dropped,
			  st.tx_retries, st.tx_failed,
			  st.rx_packets, st.rx_bytes, st.rx_dropped,
			  st.rx_replays, st.rx_decrypt_errors,
			  drv->rx_overflow, st.tx_probe_requests,
			  st.rx_probe_responses,
			  st.txba_state == 1 ? "pending" : st.txba_state == 2 ?
			  "active" : st.txba_state == 3 ? "failed" : "idle",
			  st.addba_sent, st.addba_accepted, st.addba_refused,
			  st.addba_received, st.addba_declined,
			  st.delba_received, st.addba_late,
			  st.addba_unmatched, st.rx_action,
			  st.last_action_category,
			  st.rx_mgmt_protected_dropped, st.rx_qos_data,
			  st.rx_nonqos_data, st.mgmt_tx_acked,
			  st.mgmt_tx_unacked);
	if (os_snprintf_error(buflen, len))
		return 0;
	if (st.last_ba_len) {
		/* addresses left out: header bytes 0-3 and 22 on */
		size_t keep = st.last_ba_len < sizeof(st.last_ba_frame) ?
			      st.last_ba_len : sizeof(st.last_ba_frame);
		int n = os_snprintf(buf + len, buflen - len,
				    "last_ba_len=%zu\nlast_ba_frame=%02x%02x%02x%02x..",
				    st.last_ba_len, st.last_ba_frame[0],
				    st.last_ba_frame[1], st.last_ba_frame[2],
				    st.last_ba_frame[3]);

		if (os_snprintf_error(buflen - len, n))
			return len;
		len += n;
		for (size_t i = 22; i < keep && (size_t) len + 3 < buflen; i++)
			len += os_snprintf(buf + len, buflen - len, "%02x",
					   st.last_ba_frame[i]);
		if ((size_t) len + 2 < buflen)
			len += os_snprintf(buf + len, buflen - len, "\n");
	}
	if (drv->netif) {
		drv->netif->ops->status(drv->netif, netif, sizeof(netif));
		len += os_strlcpy(buf + len, netif, buflen - len);
		if ((size_t) len >= buflen)
			len = buflen - 1;
	}
	return len;
}

const struct wpa_driver_ops wpa_driver_mt76_ops = {
	.name = "mt76",
	.desc = "MediaTek MT76x2U over IOUSBHost",
	.init2 = drv_init2,
	.deinit = drv_deinit,
	.set_param = drv_set_param,
	.get_mac_addr = drv_get_mac_addr,
	.get_capa = drv_get_capa,
	.scan2 = drv_scan2,
	.abort_scan = drv_abort_scan,
	.get_scan_results = drv_get_scan_results,
	.authenticate = drv_authenticate,
	.associate = drv_associate,
	.deauthenticate = drv_deauthenticate,
	.set_key = drv_set_key,
	.send_mlme = drv_send_mlme,
	.send_action = drv_send_action,
	.set_supp_port = drv_set_supp_port,
	.set_operstate = drv_set_operstate,
	.get_bssid = drv_get_bssid,
	.get_ssid = drv_get_ssid,
	.signal_poll = drv_signal_poll,
	.status = drv_status,
};
