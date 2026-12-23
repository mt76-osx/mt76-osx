/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * The network interface provided by the MT76Ethernet driver extension (see
 * dext/). Frames cross in shared memory; the extension signals that the host
 * has something to send by completing an asynchronous call.
 */
#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>
#include <dispatch/dispatch.h>
#include <fcntl.h>
#include <mach/mach.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "netif.h"
#include "mt76_dext_abi.h"

_Static_assert(NETIF_FRAME_MAX == MT76_FRAME_MAX,
	       "the extension and the daemon disagree on the frame size");

struct netif_dext {
	struct netif n;
	netif_log_cb log;
	io_service_t service;
	io_connect_t connection;
	struct mt76_shared *shared;
	mach_vm_address_t address;
	IONotificationPortRef port;
	dispatch_queue_t queue;
	int pipe[2];
	bool armed;
};

static void wake(struct netif_dext *d)
{
	if (write(d->pipe[1], "", 1) < 0) {
		/* the pipe is full, so a wakeup is already pending */
	}
}

/* Runs on the notification queue. */
static void transmit_ready(void *refcon, IOReturn result, void **args,
			   uint32_t count)
{
	struct netif_dext *d = refcon;

	if (result == kIOReturnSuccess) {
		__atomic_store_n(&d->armed, false, __ATOMIC_RELEASE);
		wake(d);
	}
}

static void arm(struct netif_dext *d)
{
	uint64_t ref[kIOAsyncCalloutCount] = {};
	kern_return_t kr;

	if (__atomic_exchange_n(&d->armed, true, __ATOMIC_ACQ_REL))
		return;
	ref[kIOAsyncCalloutFuncIndex] = (uint64_t)(uintptr_t)transmit_ready;
	ref[kIOAsyncCalloutRefconIndex] = (uint64_t)(uintptr_t)d;
	kr = IOConnectCallAsyncScalarMethod(
		d->connection, kMT76SelectorArmTransmit,
		IONotificationPortGetMachPort(d->port), ref,
		kIOAsyncCalloutCount, NULL, 0, NULL, NULL);
	if (kr != KERN_SUCCESS) {
		__atomic_store_n(&d->armed, false, __ATOMIC_RELEASE);
		if (d->log)
			d->log("the driver extension stopped answering");
	}
}

static void nothing(void *context)
{
}

static void dext_destroy(struct netif *n)
{
	struct netif_dext *d = (struct netif_dext *)n;

	if (d->port) {
		IONotificationPortDestroy(d->port);
		/* Let a callback that is already running finish. */
		dispatch_sync_f(d->queue, NULL, nothing);
		dispatch_release(d->queue);
	}
	if (d->address)
		IOConnectUnmapMemory64(d->connection, MT76_MEMORY_RINGS,
				       mach_task_self(), d->address);
	if (d->connection)
		IOServiceClose(d->connection);
	if (d->service)
		IOObjectRelease(d->service);
	if (d->pipe[0] >= 0) {
		close(d->pipe[0]);
		close(d->pipe[1]);
	}
	free(d);
}

static int dext_fd(struct netif *n)
{
	return ((struct netif_dext *)n)->pipe[0];
}

static bool dext_read(struct netif *n, int max, netif_tx_cb tx, void *ctx)
{
	struct netif_dext *d = (struct netif_dext *)n;
	const struct mt76_slot *slot;
	uint8_t frame[MT76_FRAME_MAX];
	char drain[64];
	uint32_t len;

	while (read(d->pipe[0], drain, sizeof(drain)) > 0)
		;
	for (int i = 0; i < max; i++) {
		slot = mt76_ring_peek(&d->shared->to_daemon, &len);
		if (!slot)
			break;
		memcpy(frame, slot->data, len);
		mt76_ring_consume(&d->shared->to_daemon);
		tx(ctx, frame, len);
	}
	if (!mt76_ring_empty(&d->shared->to_daemon))
		return true;
	arm(d);			/* completes at once if frames arrived */
	return false;
}

static void dext_input(struct netif *n, const uint8_t *frame, size_t len)
{
	struct netif_dext *d = (struct netif_dext *)n;
	struct mt76_slot *slot;

	if (len < 14 || len > MT76_FRAME_MAX)
		return;
	slot = mt76_ring_reserve(&d->shared->to_host);
	if (!slot)
		return;
	memcpy(slot->data, frame, len);
	slot->len = (uint32_t)len;
	mt76_ring_commit(&d->shared->to_host);
	IOConnectCallScalarMethod(d->connection, kMT76SelectorKickReceive,
				  NULL, 0, NULL, NULL);
}

static void dext_set_link(struct netif *n, bool up)
{
	struct netif_dext *d = (struct netif_dext *)n;
	uint64_t value = up;

	if (IOConnectCallScalarMethod(d->connection, kMT76SelectorSetLink,
				      &value, 1, NULL, NULL) != KERN_SUCCESS &&
	    d->log)
		d->log("the driver extension did not change the link state");
}

/* The BSD name of the interface, which appears below our service. */
static bool bsd_name(struct netif_dext *d, char *out, size_t len)
{
	CFTypeRef name = IORegistryEntrySearchCFProperty(
		d->service, kIOServicePlane, CFSTR("BSD Name"),
		kCFAllocatorDefault, kIORegistryIterateRecursively);
	bool ok = false;

	if (name && CFGetTypeID(name) == CFStringGetTypeID())
		ok = CFStringGetCString(name, out, len, kCFStringEncodingUTF8);
	if (name)
		CFRelease(name);
	return ok;
}

static void dext_status(struct netif *n, char *buf, size_t len)
{
	struct netif_dext *d = (struct netif_dext *)n;
	char name[32];

	if (bsd_name(d, name, sizeof(name)))
		snprintf(buf, len, "netif=dext\nifname=%s\n", name);
	else
		snprintf(buf, len, "netif=dext\n");
}

static const struct netif_ops dext_ops = {
	.destroy = dext_destroy,
	.fd = dext_fd,
	.read = dext_read,
	.input = dext_input,
	.set_link = dext_set_link,
	.status = dext_status,
};

static io_service_t find_service(void)
{
	CFMutableDictionaryRef match = IOServiceMatching("IOService");
	CFMutableDictionaryRef property;

	if (!match)
		return IO_OBJECT_NULL;
	property = CFDictionaryCreateMutable(kCFAllocatorDefault, 1,
		&kCFTypeDictionaryKeyCallBacks,
		&kCFTypeDictionaryValueCallBacks);
	CFDictionarySetValue(property, CFSTR("IOUserClass"),
			     CFSTR(MT76_DEXT_SERVICE));
	CFDictionarySetValue(match, CFSTR(kIOPropertyMatchKey), property);
	CFRelease(property);
	return IOServiceGetMatchingService(kIOMainPortDefault, match);
}

struct netif *netif_dext_create(const uint8_t mac[6], netif_log_cb log,
				char *err, size_t errlen)
{
	struct netif_dext *d = calloc(1, sizeof(*d));
	mach_vm_size_t size = 0;
	kern_return_t kr;

	if (!d)
		return NULL;
	d->n.ops = &dext_ops;
	d->log = log;
	d->pipe[0] = d->pipe[1] = -1;

	d->service = find_service();
	if (!d->service) {
		snprintf(err, errlen,
			 "the MT76Ethernet driver extension is not loaded");
		goto fail;
	}
	kr = IOServiceOpen(d->service, mach_task_self(), 0, &d->connection);
	if (kr != KERN_SUCCESS) {
		snprintf(err, errlen,
			 "cannot open the driver extension (0x%08x)", kr);
		goto fail;
	}
	kr = IOConnectMapMemory64(d->connection, MT76_MEMORY_RINGS,
				  mach_task_self(), &d->address, &size,
				  kIOMapAnywhere);
	d->shared = (struct mt76_shared *)(uintptr_t)d->address;
	if (kr != KERN_SUCCESS || size < sizeof(struct mt76_shared) ||
	    d->shared->magic != MT76_SHARED_MAGIC ||
	    d->shared->version != MT76_DEXT_ABI_VERSION) {
		snprintf(err, errlen,
			 "the driver extension is a different version");
		goto fail;
	}
	kr = IOConnectCallStructMethod(d->connection, kMT76SelectorCreate,
				       mac, 6, NULL, NULL);
	if (kr != KERN_SUCCESS) {
		snprintf(err, errlen,
			 "cannot create the network interface (0x%08x)", kr);
		goto fail;
	}
	if (pipe(d->pipe)) {
		d->pipe[0] = -1;
		snprintf(err, errlen, "cannot create a pipe");
		goto fail;
	}
	fcntl(d->pipe[0], F_SETFL, O_NONBLOCK);
	fcntl(d->pipe[1], F_SETFL, O_NONBLOCK);
	d->queue = dispatch_queue_create("mt76.dext", NULL);
	d->port = IONotificationPortCreate(kIOMainPortDefault);
	if (!d->port) {
		dispatch_release(d->queue);
		snprintf(err, errlen, "cannot create a notification port");
		goto fail;
	}
	IONotificationPortSetDispatchQueue(d->port, d->queue);
	/* Frames left over from an earlier daemon are stale. */
	__atomic_store_n(&d->shared->to_daemon.head,
			 __atomic_load_n(&d->shared->to_daemon.tail,
					 __ATOMIC_ACQUIRE), __ATOMIC_RELEASE);
	arm(d);
	return &d->n;

fail:
	dext_destroy(&d->n);
	return NULL;
}
