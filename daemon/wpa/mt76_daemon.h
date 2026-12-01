/*
 * Glue shared by the mt76 parts that are compiled into wpa_supplicant
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#ifndef MT76_DAEMON_H
#define MT76_DAEMON_H

#include <stddef.h>
#include <stdint.h>

/* Process exit codes, so that a supervisor knows whether to restart. */
enum mt76_exit_reason {
	MT76_EXIT_NORMAL = 0,
	MT76_EXIT_CONFIG = 64,
	MT76_EXIT_NO_DEVICE = 69,
	MT76_EXIT_DEVICE_ERROR = 74,
	MT76_EXIT_DEVICE_GONE = 75,
	MT76_EXIT_SLEEP = 76,
};

void mt76_daemon_set_exit_reason(enum mt76_exit_reason reason);
void mt76_daemon_hook_logging(void (*sink)(int level, const char *line));
const char * mt76_default_firmware_dir(void);

/* A descriptor that becomes readable when the system is about to sleep. */
int mt76_power_start(void);
void mt76_power_stop(void);

int mt76_survey(void *priv, const char *request, char *reply, size_t size,
		int station_idle);

/* EAPOL between l2_packet_mt76.c and driver_mt76.c */
void mt76_l2_rx_eapol(const uint8_t *src, const uint8_t *data, size_t len);
int mt76_drv_send_eapol(const uint8_t *dst, const uint8_t *data, size_t len);
const uint8_t * mt76_drv_mac(void);

#endif /* MT76_DAEMON_H */
