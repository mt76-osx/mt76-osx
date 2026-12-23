// SPDX-License-Identifier: GPL-3.0-or-later
// User-space USB transport for MT76x2U adapters, built on IOUSBHost.

#import <Foundation/Foundation.h>
#import <IOKit/IOKitLib.h>
#import <IOKit/usb/USB.h>
#import <IOUSBHost/IOUSBHost.h>
#include <errno.h>
#include <stdatomic.h>

#include "mt_usb.h"

#define TX_MAX_INFLIGHT 64

// USB IDs from upstream mt76x2/usb.c.
static const struct {
	uint16_t vid, pid;
	const char *name;
} device_table[] = {
	{ 0x0b05, 0x1833, "Asus USB-AC54" },
	{ 0x0b05, 0x17eb, "Asus USB-AC55" },
	{ 0x0b05, 0x180b, "Asus USB-N53 B1" },
	{ 0x0e8d, 0x7612, "MT7612U (Alfa AWUS036ACM, Aukey USBAC1200 and others)" },
	{ 0x057c, 0x8503, "AVM FRITZ!WLAN AC860" },
	{ 0x7392, 0xb711, "Edimax EW-7722UAC" },
	{ 0x056e, 0x400a, "ELECOM WDC-867SU3S" },
	{ 0x0e8d, 0x7632, "HC-M7662BU1" },
	{ 0x0471, 0x2126, "LiteOn WN4516R" },
	{ 0x0471, 0x7600, "LiteOn WN4519R" },
	{ 0x2c4e, 0x0103, "Mercury UD13" },
	{ 0x0846, 0x9014, "Netgear WNDA3100v3" },
	{ 0x0846, 0x9053, "Netgear A6210" },
	{ 0x045e, 0x02e6, "Xbox One Wireless Adapter" },
	{ 0x045e, 0x02fe, "Xbox One Wireless Adapter" },
	{ 0x2357, 0x0137, "TP-Link TL-WDN6200" },
};

struct mt_usb {
	IOUSBHostInterface *interface;
	IOUSBHostPipe *in[MT_USB_N_IN];
	IOUSBHostPipe *out[MT_USB_N_OUT];
	dispatch_queue_t queue;
	char description[160];
	int speed_mbps;
	_Atomic bool gone;
	_Atomic bool rx_stopping;
	_Atomic int tx_inflight;
	_Atomic int rx_inflight;
	mt_usb_rx_cb rx_cb;
	void *rx_ctx;
	int rx_ep;
};

static int errno_from_ioreturn(IOReturn r)
{
	switch (r) {
	case kIOReturnSuccess:
		return 0;
	case kIOReturnTimeout:
	case kIOUSBTransactionTimeout:
		return -ETIMEDOUT;
	case kIOReturnNoDevice:
	case kIOReturnNotResponding:
	case kIOReturnNotAttached:
		return -ENODEV;
	case kIOReturnAborted:
		return -ECANCELED;
	case kIOUSBPipeStalled:
		return -EPIPE;
	case kIOReturnExclusiveAccess:
		return -EBUSY;
	case kIOReturnNotPermitted:
	case kIOReturnNotPrivileged:
		return -EPERM;
	default:
		return -EIO;
	}
}

static int errno_from_error(mt_usb *u, NSError *e)
{
	int r = errno_from_ioreturn(e ? (IOReturn)e.code : kIOReturnError);

	if (r == -ENODEV)
		atomic_store(&u->gone, true);
	return r;
}

static long registry_number(io_service_t s, CFStringRef key)
{
	long v = -1;
	CFTypeRef ref = IORegistryEntryCreateCFProperty(s, key,
							kCFAllocatorDefault, 0);

	if (ref) {
		if (CFGetTypeID(ref) == CFNumberGetTypeID())
			CFNumberGetValue(ref, kCFNumberLongType, &v);
		CFRelease(ref);
	}
	return v;
}

// Returns a retained io_service_t for the first supported adapter, or 0.
static io_service_t find_device(const char **name)
{
	io_iterator_t it = 0;
	io_service_t s, found = 0;

	if (IOServiceGetMatchingServices(kIOMainPortDefault,
					 IOServiceMatching("IOUSBHostDevice"),
					 &it) != KERN_SUCCESS)
		return 0;

	while ((s = IOIteratorNext(it))) {
		long vid = registry_number(s, CFSTR("idVendor"));
		long pid = registry_number(s, CFSTR("idProduct"));

		for (size_t i = 0; !found &&
		     i < sizeof(device_table) / sizeof(device_table[0]); i++) {
			if (vid == device_table[i].vid &&
			    pid == device_table[i].pid) {
				found = s;
				*name = device_table[i].name;
			}
		}
		if (found)
			break;
		IOObjectRelease(s);
	}
	IOObjectRelease(it);
	return found;
}

static io_service_t find_interface0(io_service_t device)
{
	io_iterator_t it = 0;
	io_service_t s;

	if (IORegistryEntryGetChildIterator(device, kIOServicePlane, &it) !=
	    KERN_SUCCESS)
		return 0;

	while ((s = IOIteratorNext(it))) {
		if (IOObjectConformsTo(s, "IOUSBHostInterface") &&
		    registry_number(s, CFSTR("bInterfaceNumber")) == 0)
			break;
		IOObjectRelease(s);
	}
	IOObjectRelease(it);
	return s;
}

static bool open_pipes(mt_usb *u, char *err, size_t errlen)
{
	const IOUSBConfigurationDescriptor *cfg =
		u->interface.configurationDescriptor;
	const IOUSBInterfaceDescriptor *ifd = u->interface.interfaceDescriptor;
	const IOUSBDescriptorHeader *cur = NULL;
	int n_in = 0, n_out = 0;

	while ((cur = (const IOUSBDescriptorHeader *)
		IOUSBGetNextEndpointDescriptor(cfg, ifd, cur))) {
		const IOUSBEndpointDescriptor *ep =
			(const IOUSBEndpointDescriptor *)cur;
		NSError *e = nil;
		bool is_in = ep->bEndpointAddress & 0x80;

		if ((ep->bmAttributes & 0x03) != 0x02) // bulk only
			continue;
		if (is_in ? n_in >= MT_USB_N_IN : n_out >= MT_USB_N_OUT)
			continue;

		IOUSBHostPipe *pipe = [u->interface
			copyPipeWithAddress:ep->bEndpointAddress error:&e];
		if (!pipe) {
			snprintf(err, errlen, "cannot open endpoint 0x%02x: %s",
				 ep->bEndpointAddress,
				 e.localizedDescription.UTF8String);
			return false;
		}
		if (is_in)
			u->in[n_in++] = pipe;
		else
			u->out[n_out++] = pipe;
	}

	if (n_in != MT_USB_N_IN || n_out != MT_USB_N_OUT) {
		snprintf(err, errlen,
			 "unexpected endpoint layout: %d bulk in, %d bulk out",
			 n_in, n_out);
		return false;
	}
	return true;
}

static uint64_t entry_id(io_service_t s)
{
	uint64_t v = 0;

	IORegistryEntryGetRegistryEntryID(s, &v);
	return v;
}

// Like usb_reset_device() at the top of the Linux probe: firmware left running
// by an earlier session stops answering MCU commands until the port is reset.
// The reset re-enumerates the device, so wait for the new registry entry.
static int reset_device(char *err, size_t errlen)
{
	const char *name = NULL;
	io_service_t dev = find_device(&name);
	NSError *e = nil;
	uint64_t old_id;

	if (!dev) {
		snprintf(err, errlen,
			 "no supported MT76x2U adapter is plugged in");
		return -ENODEV;
	}
	old_id = entry_id(dev);

	IOUSBHostDevice *d = [[IOUSBHostDevice alloc]
		initWithIOService:dev
		options:IOUSBHostObjectInitOptionsNone
		queue:nil error:&e interestHandler:nil];
	IOObjectRelease(dev);
	if (!d) {
		snprintf(err, errlen, "cannot open the adapter to reset it: %s",
			 e.localizedDescription.UTF8String);
		return errno_from_ioreturn((IOReturn)e.code);
	}
	BOOL ok = [d resetWithError:&e];
	[d destroy];
	if (!ok) {
		snprintf(err, errlen, "USB reset failed: %s",
			 e.localizedDescription.UTF8String);
		return errno_from_ioreturn((IOReturn)e.code);
	}

	// Wait for the adapter to come back with its interface published.
	bool back = false;

	for (int i = 0; i < 100; i++) {
		usleep(50000);
		dev = find_device(&name);
		back = dev != 0;
		if (!dev)
			continue;
		io_service_t intf = find_interface0(dev);
		bool fresh = entry_id(dev) != old_id;

		IOObjectRelease(dev);
		if (intf) {
			IOObjectRelease(intf);
			// Some host controllers keep the same entry.
			if (fresh || i >= 20) {
				usleep(100000);
				return 0;
			}
		} else if (i >= 60) {
			// macOS has not configured it; mt_usb_open() will.
			return 0;
		}
	}
	snprintf(err, errlen, "the adapter did not come back after a USB reset");
	return back ? -ETIMEDOUT : -ENODEV;
}

int mt_usb_open(mt_usb **out, char *err, size_t errlen)
{
	@autoreleasepool {
		int reset = reset_device(err, errlen);

		if (reset)
			return reset;

		const char *name = NULL;
		io_service_t dev = find_device(&name);
		io_service_t intf;
		NSError *e = nil;

		if (!dev) {
			snprintf(err, errlen,
				 "no supported MT76x2U adapter is plugged in");
			return -ENODEV;
		}

		intf = find_interface0(dev);
		if (!intf) {
			// Nothing configured the device yet; do it ourselves.
			IOUSBHostDevice *d = [[IOUSBHostDevice alloc]
				initWithIOService:dev
				options:IOUSBHostObjectInitOptionsNone
				queue:nil error:&e interestHandler:nil];
			if (d) {
				[d configureWithValue:1 matchInterfaces:YES
						error:&e];
				[d destroy];
			}
			for (int i = 0; !intf && i < 50; i++) {
				usleep(100000);
				intf = find_interface0(dev);
			}
		}
		if (!intf) {
			IOObjectRelease(dev);
			snprintf(err, errlen, "the adapter has no USB interface 0 (%s)",
				 e ? e.localizedDescription.UTF8String : "not configured");
			return -EIO;
		}

		mt_usb *u = calloc(1, sizeof(*u));
		long speed = registry_number(dev, CFSTR("UsbLinkSpeed"));

		u->speed_mbps = speed > 0 ? (int)(speed / 1000000) : 0;
		snprintf(u->description, sizeof(u->description),
			 "%04lx:%04lx %s",
			 registry_number(dev, CFSTR("idVendor")),
			 registry_number(dev, CFSTR("idProduct")), name);
		u->queue = dispatch_queue_create("mt76.usb", DISPATCH_QUEUE_SERIAL);

		u->interface = [[IOUSBHostInterface alloc]
			initWithIOService:intf
			options:IOUSBHostObjectInitOptionsNone
			queue:u->queue
			error:&e
			interestHandler:^(IOUSBHostObject *obj, uint32_t type, void *arg) {
				if (type == kIOMessageServiceIsTerminated)
					atomic_store(&u->gone, true);
			}];
		IOObjectRelease(intf);
		IOObjectRelease(dev);

		if (!u->interface) {
			int ret = errno_from_ioreturn((IOReturn)e.code);

			snprintf(err, errlen, "cannot open the adapter: %s (%s)",
				 e.localizedDescription.UTF8String,
				 e.localizedFailureReason.UTF8String ?: "no reason given");
			free(u);
			return ret ? ret : -EIO;
		}

		if (!open_pipes(u, err, errlen)) {
			[u->interface destroy];
			free(u);
			return -EIO;
		}

		*out = u;
		return 0;
	}
}

void mt_usb_close(mt_usb *u)
{
	if (!u)
		return;
	mt_usb_rx_stop(u);
	for (int i = 0; i < MT_USB_N_OUT; i++) {
		[u->out[i] abortWithOption:IOUSBHostAbortOptionSynchronous error:nil];
		u->out[i] = nil;
	}
	for (int i = 0; i < MT_USB_N_IN; i++)
		u->in[i] = nil;
	[u->interface destroy];
	u->interface = nil;
	// Let completion blocks already on the queue finish before freeing.
	dispatch_sync(u->queue, ^{});
	u->queue = nil;
	free(u);
}

bool mt_usb_gone(const mt_usb *u)
{
	return atomic_load(&((mt_usb *)u)->gone);
}

const char *mt_usb_description(const mt_usb *u)
{
	return u->description;
}

int mt_usb_speed_mbps(const mt_usb *u)
{
	return u->speed_mbps;
}

int mt_usb_control(mt_usb *u, uint8_t type, uint8_t request, uint16_t value,
		   uint16_t index, void *data, uint16_t len, int timeout_ms)
{
	@autoreleasepool {
		IOUSBDeviceRequest req = {
			.bmRequestType = type,
			.bRequest = request,
			.wValue = value,
			.wIndex = index,
			.wLength = len,
		};
		NSMutableData *buf = nil;
		NSUInteger done = 0;
		NSError *e = nil;

		if (atomic_load(&u->gone))
			return -ENODEV;
		if (len)
			buf = (type & 0x80) ?
				[NSMutableData dataWithLength:len] :
				[NSMutableData dataWithBytes:data length:len];

		if (![u->interface sendDeviceRequest:req data:buf
				    bytesTransferred:&done
				   completionTimeout:timeout_ms / 1000.0
					       error:&e])
			return errno_from_error(u, e);

		if ((type & 0x80) && done)
			memcpy(data, buf.bytes, done < len ? done : len);
		return (int)done;
	}
}

static int bulk_sync(mt_usb *u, IOUSBHostPipe *pipe, NSMutableData *buf,
		     int timeout_ms)
{
	NSUInteger done = 0;
	NSError *e = nil;

	if (atomic_load(&u->gone))
		return -ENODEV;
	if (![pipe sendIORequestWithData:buf bytesTransferred:&done
		       completionTimeout:timeout_ms / 1000.0 error:&e]) {
		int ret = errno_from_error(u, e);

		if (ret == -EPIPE)
			[pipe clearStallWithError:nil];
		return ret;
	}
	return (int)done;
}

int mt_usb_bulk_in(mt_usb *u, int ep, void *data, int len, int timeout_ms)
{
	@autoreleasepool {
		NSMutableData *buf = [NSMutableData dataWithLength:len];
		int ret = bulk_sync(u, u->in[ep], buf, timeout_ms);

		if (ret > 0)
			memcpy(data, buf.bytes, ret);
		return ret;
	}
}

int mt_usb_bulk_out(mt_usb *u, int ep, const void *data, int len,
		    int timeout_ms)
{
	@autoreleasepool {
		NSMutableData *buf = [NSMutableData dataWithBytes:data length:len];

		return bulk_sync(u, u->out[ep], buf, timeout_ms);
	}
}

int mt_usb_bulk_out_async(mt_usb *u, int ep, const void *data, int len)
{
	@autoreleasepool {
		NSError *e = nil;

		if (atomic_load(&u->gone))
			return -ENODEV;
		if (atomic_load(&u->tx_inflight) >= TX_MAX_INFLIGHT)
			return -EBUSY;

		NSMutableData *buf = [NSMutableData dataWithBytes:data length:len];
		IOUSBHostPipe *pipe = u->out[ep];

		atomic_fetch_add(&u->tx_inflight, 1);
		BOOL ok = [pipe enqueueIORequestWithData:buf
				       completionTimeout:1.0
						   error:&e
				       completionHandler:^(IOReturn status, NSUInteger n) {
			(void)buf; // keeps the buffer alive until completion
			int ret = errno_from_ioreturn(status);

			atomic_fetch_sub(&u->tx_inflight, 1);
			if (ret == -ENODEV)
				atomic_store(&u->gone, true);
			// A timeout does not halt the pipe, and clearing it
			// would abort the frames queued behind this one.
			else if (ret && ret != -ECANCELED && ret != -ETIMEDOUT)
				[pipe clearStallWithError:nil];
		}];
		if (!ok) {
			atomic_fetch_sub(&u->tx_inflight, 1);
			return errno_from_error(u, e);
		}
		return len;
	}
}

int mt_usb_tx_inflight(mt_usb *u)
{
	return atomic_load(&u->tx_inflight);
}

static void rx_submit(mt_usb *u, NSMutableData *buf)
{
	NSError *e = nil;

	if (atomic_load(&u->rx_stopping) || atomic_load(&u->gone))
		return;

	atomic_fetch_add(&u->rx_inflight, 1);
	BOOL ok = [u->in[u->rx_ep] enqueueIORequestWithData:buf
					  completionTimeout:0
						      error:&e
					  completionHandler:^(IOReturn status, NSUInteger n) {
		atomic_fetch_sub(&u->rx_inflight, 1);
		if (status == kIOReturnSuccess) {
			if (n)
				u->rx_cb(u->rx_ctx, buf.bytes, n);
		} else if (errno_from_ioreturn(status) == -ENODEV) {
			atomic_store(&u->gone, true);
		} else if (status != kIOReturnAborted) {
			// This aborts all the other transfers, too.
			[u->in[u->rx_ep] clearStallWithError:nil];
		}
		// Does nothing once we are stopping or the adapter is gone.
		rx_submit(u, buf);
	}];
	if (!ok) {
		atomic_fetch_sub(&u->rx_inflight, 1);
		errno_from_error(u, e);
	}
}

int mt_usb_rx_start(mt_usb *u, int ep, int nbufs, int bufsize,
		    mt_usb_rx_cb cb, void *ctx)
{
	@autoreleasepool {
		u->rx_ep = ep;
		u->rx_cb = cb;
		u->rx_ctx = ctx;
		atomic_store(&u->rx_stopping, false);

		for (int i = 0; i < nbufs; i++) {
			NSError *e = nil;
			NSMutableData *buf =
				[u->interface ioDataWithCapacity:bufsize error:&e];

			if (!buf)
				return -ENOMEM;
			rx_submit(u, buf);
		}
		return atomic_load(&u->rx_inflight) ? 0 : -EIO;
	}
}

void mt_usb_rx_stop(mt_usb *u)
{
	atomic_store(&u->rx_stopping, true);
	if (!u->in[u->rx_ep])
		return;
	[u->in[u->rx_ep] abortWithOption:IOUSBHostAbortOptionSynchronous error:nil];
	for (int i = 0; i < 100 && atomic_load(&u->rx_inflight); i++)
		usleep(5000);
}
