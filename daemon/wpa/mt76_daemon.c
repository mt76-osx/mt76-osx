/*
 * Process-level helpers: exit codes, firmware location, sleep notification
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#include <IOKit/IOKitLib.h>
#include <IOKit/IOMessage.h>
#include <IOKit/pwr_mgt/IOPMLib.h>
#include <dispatch/dispatch.h>
#include <fcntl.h>
#include <mach-o/dyld.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "mt76_daemon.h"

static enum mt76_exit_reason exit_reason;

/* wpa_supplicant's main() only knows success and failure. */
static void apply_exit_reason(void)
{
	if (exit_reason != MT76_EXIT_NORMAL) {
		fflush(NULL);
		_exit(exit_reason);
	}
}

void mt76_daemon_set_exit_reason(enum mt76_exit_reason reason)
{
	static bool registered;

	exit_reason = reason;
	if (!registered) {
		registered = true;
		atexit(apply_exit_reason);
	}
}

const char * mt76_default_firmware_dir(void)
{
	static const char *const relative[] = {
		"firmware", "../firmware", "../share/mt76/firmware"
	};
	static char dir[1100];
	char exe[1024], real[1024];
	uint32_t size = sizeof(exe);
	char *slash;
	size_t i;

	if (_NSGetExecutablePath(exe, &size) || !realpath(exe, real))
		return "firmware";
	slash = strrchr(real, '/');
	if (slash)
		*slash = '\0';
	for (i = 0; i < sizeof(relative) / sizeof(relative[0]); i++) {
		struct stat st;
		char probe[1200];

		snprintf(dir, sizeof(dir), "%s/%s", real, relative[i]);
		snprintf(probe, sizeof(probe), "%s/mt7662.bin", dir);
		if (!stat(probe, &st))
			return dir;
	}
	return "firmware";
}

static io_connect_t root_port;
static IONotificationPortRef notify_port;
static io_object_t notifier;
static dispatch_queue_t power_queue;
static int power_pipe[2] = { -1, -1 };

static void power_callback(void *refcon, io_service_t service,
			   natural_t type, void *argument)
{
	switch (type) {
	case kIOMessageCanSystemSleep:
		IOAllowPowerChange(root_port, (long) argument);
		break;
	case kIOMessageSystemWillSleep:
		if (write(power_pipe[1], "s", 1) == 1)
			usleep(700000); /* time to say goodbye to the AP */
		IOAllowPowerChange(root_port, (long) argument);
		break;
	default:
		break;
	}
}

int mt76_power_start(void)
{
	if (pipe(power_pipe))
		return -1;
	fcntl(power_pipe[0], F_SETFL, O_NONBLOCK);
	root_port = IORegisterForSystemPower(NULL, &notify_port,
					     power_callback, &notifier);
	if (!root_port) {
		close(power_pipe[0]);
		close(power_pipe[1]);
		power_pipe[0] = power_pipe[1] = -1;
		return -1;
	}
	power_queue = dispatch_queue_create("mt76.power", NULL);
	IONotificationPortSetDispatchQueue(notify_port, power_queue);
	return power_pipe[0];
}

void mt76_power_stop(void)
{
	if (!root_port)
		return;
	IODeregisterForSystemPower(&notifier);
	IOServiceClose(root_port);
	IONotificationPortDestroy(notify_port);
	root_port = 0;
	/* The pipe stays open: the event loop may still watch it. */
}
