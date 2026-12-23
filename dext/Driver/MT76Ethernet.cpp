/* SPDX-License-Identifier: GPL-3.0-or-later */
#include <DriverKit/DriverKit.h>
#include <NetworkingDriverKit/NetworkingDriverKit.h>
#include <os/log.h>
#include <string.h>

#include "MT76Ethernet.h"
#include "MT76EthernetClient.h"
#include "mt76_dext_abi.h"

#define LOG(fmt, ...) os_log(OS_LOG_DEFAULT, "MT76Ethernet: " fmt, ##__VA_ARGS__)

constexpr uint32_t kQueueDepth = 128;
constexpr uint32_t kPacketCount = 4 * kQueueDepth;
constexpr uint32_t kBufferSize = 2048;
constexpr uint32_t kMtu = 1500;
constexpr MediaWord kMedia = kIOUserNetworkMediaEthernet1000BaseT |
	kIOUserNetworkMediaOptionFullDuplex;

/* The daemon's pending wait for frames to transmit. */
struct Waiter {
	IOUserClient *client;
	OSAction *action;

	void complete()
	{
		if (action)
			client->AsyncCompletion(action, kIOReturnSuccess,
						nullptr, 0);
		release();
	}
	void release()
	{
		OSSafeReleaseNULL(action);
		OSSafeReleaseNULL(client);
	}
	Waiter take()
	{
		Waiter w = *this;

		client = nullptr;
		action = nullptr;
		return w;
	}
};

/* A bounded list of packets; callers hold the lock. */
struct PacketList {
	IOUserNetworkPacket *item[kPacketCount];
	uint32_t head, count;

	bool push(IOUserNetworkPacket *p)
	{
		if (count == kPacketCount)
			return false;
		item[(head + count++) % kPacketCount] = p;
		return true;
	}
	IOUserNetworkPacket *pop()
	{
		if (!count)
			return nullptr;
		IOUserNetworkPacket *p = item[head];
		head = (head + 1) % kPacketCount;
		count--;
		return p;
	}
	uint32_t pop(IOUserNetworkPacket **out, uint32_t max)
	{
		uint32_t n = 0;

		while (n < max && count)
			out[n++] = pop();
		return n;
	}
};

struct MT76Ethernet_IVars {
	IOLock *lock;

	IOBufferMemoryDescriptor *ringMemory;
	mt76_shared *shared;
	Waiter waiter;
	/* The daemon's connection: compared only, never dereferenced. */
	const IOUserClient *owner;

	IOUserNetworkPacketBufferPool *pool;
	IOUserNetworkTxSubmissionQueue *txSubmission;
	IOUserNetworkTxCompletionQueue *txCompletion;
	IOUserNetworkRxSubmissionQueue *rxSubmission;
	IOUserNetworkRxCompletionQueue *rxCompletion;

	PacketList txDone;	/* sent, to be returned */
	PacketList rxFree;	/* empty buffers from the stack */
	PacketList rxDone;	/* filled, to be delivered */

	uint8_t mac[6];
	bool registered;
	bool enabled;
	bool linkUp;
};

/*
 * The wait to complete if frames are queued for the daemon, or an empty one.
 * Lock held; the caller completes it after unlocking.
 */
static Waiter readyWaiterLocked(MT76Ethernet_IVars *iv)
{
	if (iv->waiter.action && !mt76_ring_empty(&iv->shared->to_daemon))
		return iv->waiter.take();
	return Waiter{};
}

/* Frames from the network stack, bound for the radio. */
static uint32_t transmitDequeue(OSObject *, IOUserNetworkPacketQueue *,
				IOUserNetworkPacket **packets, uint32_t count,
				void *refCon)
{
	MT76Ethernet_IVars *iv = static_cast<MT76Ethernet_IVars *>(refCon);
	uint32_t taken = 0;

	IOLockLock(iv->lock);
	for (; taken < count; taken++) {
		IOUserNetworkPacket *p = packets[taken];
		uint32_t len = p->getDataLength();
		mt76_slot *slot = mt76_ring_reserve(&iv->shared->to_daemon);
		uint32_t off = static_cast<uint32_t>(p->getDataOff());

		/* A full ring drops the frame, as a full NIC queue would. */
		if (slot && iv->linkUp && len >= 14 && len <= MT76_FRAME_MAX &&
		    off + len <= kBufferSize) {
			memcpy(slot->data,
			       reinterpret_cast<const uint8_t *>(
				       p->getDataVirtualAddress()) + off, len);
			slot->len = len;
			mt76_ring_commit(&iv->shared->to_daemon);
		}
		if (!iv->txDone.push(p))
			break;
	}
	Waiter ready = readyWaiterLocked(iv);
	IOLockUnlock(iv->lock);

	ready.complete();
	if (taken)
		iv->txCompletion->requestEnqueue();
	return taken;
}

static uint32_t transmitComplete(OSObject *, IOUserNetworkPacketQueue *,
				 IOUserNetworkPacket **packets, uint32_t room,
				 void *refCon)
{
	MT76Ethernet_IVars *iv = static_cast<MT76Ethernet_IVars *>(refCon);

	IOLockLock(iv->lock);
	uint32_t n = iv->txDone.pop(packets, room);
	IOLockUnlock(iv->lock);
	return n;
}

/* The stack hands over empty buffers for received frames. */
static uint32_t receiveSubmit(OSObject *, IOUserNetworkPacketQueue *,
			      IOUserNetworkPacket **packets, uint32_t count,
			      void *refCon)
{
	MT76Ethernet_IVars *iv = static_cast<MT76Ethernet_IVars *>(refCon);
	uint32_t n = 0;

	IOLockLock(iv->lock);
	while (n < count && iv->rxFree.push(packets[n]))
		n++;
	IOLockUnlock(iv->lock);
	return n;
}

static uint32_t receiveComplete(OSObject *, IOUserNetworkPacketQueue *,
				IOUserNetworkPacket **packets, uint32_t room,
				void *refCon)
{
	MT76Ethernet_IVars *iv = static_cast<MT76Ethernet_IVars *>(refCon);

	IOLockLock(iv->lock);
	uint32_t n = iv->rxDone.pop(packets, room);
	IOLockUnlock(iv->lock);
	return n;
}

bool MT76Ethernet::init()
{
	if (!super::init())
		return false;
	ivars = IONewZero(MT76Ethernet_IVars, 1);
	if (!ivars)
		return false;
	ivars->lock = IOLockAlloc();
	return ivars->lock != nullptr;
}

void MT76Ethernet::ReleaseQueues()
{
	OSSafeReleaseNULL(ivars->txSubmission);
	OSSafeReleaseNULL(ivars->txCompletion);
	OSSafeReleaseNULL(ivars->rxSubmission);
	OSSafeReleaseNULL(ivars->rxCompletion);
	OSSafeReleaseNULL(ivars->pool);
}

void MT76Ethernet::free()
{
	if (ivars) {
		ReleaseQueues();
		ivars->waiter.release();
		OSSafeReleaseNULL(ivars->ringMemory);
		if (ivars->lock)
			IOLockFree(ivars->lock);
	}
	IOSafeDeleteNULL(ivars, MT76Ethernet_IVars, 1);
	super::free();
}

kern_return_t IMPL(MT76Ethernet, Start)
{
	IOAddressSegment range = {};
	kern_return_t ret = Start(provider, SUPERDISPATCH);

	if (ret != kIOReturnSuccess)
		return ret;
	ret = IOBufferMemoryDescriptor::Create(kIOMemoryDirectionInOut,
		sizeof(mt76_shared), 16384, &ivars->ringMemory);
	if (ret == kIOReturnSuccess)
		ret = ivars->ringMemory->SetLength(sizeof(mt76_shared));
	if (ret == kIOReturnSuccess)
		ret = ivars->ringMemory->GetAddressRange(&range);
	if (ret != kIOReturnSuccess) {
		LOG("cannot allocate the rings: 0x%x", ret);
		return ret;
	}
	ivars->shared = reinterpret_cast<mt76_shared *>(range.address);
	memset(ivars->shared, 0, sizeof(mt76_shared));
	ivars->shared->magic = MT76_SHARED_MAGIC;
	ivars->shared->version = MT76_DEXT_ABI_VERSION;

	/* The interface appears once the daemon supplies the MAC address. */
	ret = RegisterService();
	LOG("started: 0x%x", ret);
	return ret;
}

kern_return_t IMPL(MT76Ethernet, Stop)
{
	ClientClosed(nullptr);
	return Stop(provider, SUPERDISPATCH);
}

kern_return_t IMPL(MT76Ethernet, NewUserClient)
{
	IOService *service = nullptr;
	kern_return_t ret;

	if (type != 0)
		return kIOReturnBadArgument;
	ret = Create(this, "UserClientProperties", &service);
	if (ret != kIOReturnSuccess)
		return ret;
	*userClient = OSDynamicCast(IOUserClient, service);
	if (!*userClient) {
		service->release();
		return kIOReturnError;
	}
	return kIOReturnSuccess;
}

kern_return_t MT76Ethernet::CreateInterface(IOUserClient *client,
	const uint8_t *mac)
{
	IOUserNetworkPacketBufferPoolOptions options = {};
	kern_return_t ret;

	if (ivars->registered) {	/* a restarted daemon, same adapter */
		if (memcmp(ivars->mac, mac, 6))
			return kIOReturnExclusiveAccess;
		IOLockLock(ivars->lock);
		ivars->owner = client;
		IOLockUnlock(ivars->lock);
		return kIOReturnSuccess;
	}
	memcpy(ivars->mac, mac, 6);

	options.packetCount = kPacketCount;
	options.bufferCount = kPacketCount;
	options.bufferSize = kBufferSize;
	options.maxBuffersPerPacket = 1;
	options.poolFlags = PoolFlagMapToDext;
	options.dmaSpecification.maxAddressBits = 64;
	ret = IOUserNetworkPacketBufferPool::CreateWithOptions(this,
		"MT76Ethernet", &options, &ivars->pool);
	if (ret != kIOReturnSuccess) {
		LOG("cannot create the packet pool: 0x%x", ret);
		return ret;
	}

	ivars->txSubmission = IOUserNetworkTxSubmissionQueue::withPool(
		ivars->pool, kQueueDepth, 0, this, nullptr, transmitDequeue,
		ivars);
	ivars->txCompletion = IOUserNetworkTxCompletionQueue::withPool(
		ivars->pool, kQueueDepth, 0, this, transmitComplete, ivars);
	ivars->rxSubmission = IOUserNetworkRxSubmissionQueue::withPool(
		ivars->pool, kQueueDepth, kPacketCount, 0, this, receiveSubmit,
		ivars);
	ivars->rxCompletion = IOUserNetworkRxCompletionQueue::withPool(
		ivars->pool, kQueueDepth, 0, this, receiveComplete, ivars);
	if (!ivars->txSubmission || !ivars->txCompletion ||
	    !ivars->rxSubmission || !ivars->rxCompletion) {
		LOG("cannot create the packet queues");
		ReleaseQueues();
		return kIOReturnNoMemory;
	}

	IOUserNetworkPacketQueue *queues[] = {
		ivars->txSubmission, ivars->txCompletion,
		ivars->rxSubmission, ivars->rxCompletion,
	};
	ether_addr_t address;

	memcpy(address.octet, mac, sizeof(address.octet));
	ret = reportLinkStatus(kIOUserNetworkLinkStatusInactive, kMedia);
	if (ret != kIOReturnSuccess)
		LOG("cannot report the link as down: 0x%x", ret);
	ret = registerEthernetInterface(address, queues, 4, ivars->pool,
					ivars->pool);
	if (ret != kIOReturnSuccess) {
		LOG("cannot register the interface: 0x%x", ret);
		ReleaseQueues();
		return ret;
	}
	IOLockLock(ivars->lock);
	ivars->owner = client;
	IOLockUnlock(ivars->lock);
	ivars->registered = true;
	LOG("Ethernet interface registered");
	return kIOReturnSuccess;
}

kern_return_t MT76Ethernet::SetLink(bool up)
{
	if (!ivars->registered)
		return kIOReturnNotReady;
	ivars->linkUp = up;
	kern_return_t ret = reportLinkStatus(
		up ? kIOUserNetworkLinkStatusActive :
		     kIOUserNetworkLinkStatusInactive, kMedia);
	/* Pick up anything the stack queued while the link was down. */
	if (up && ivars->enabled)
		ivars->txSubmission->requestDequeue();
	return ret;
}

kern_return_t MT76Ethernet::ArmTransmit(IOUserClient *client,
	OSAction *completion)
{
	client->retain();
	completion->retain();
	IOLockLock(ivars->lock);
	Waiter old = ivars->waiter.take();
	ivars->owner = client;
	ivars->waiter = Waiter{client, completion};
	Waiter ready = readyWaiterLocked(ivars);
	IOLockUnlock(ivars->lock);

	old.release();
	ready.complete();
	return kIOReturnSuccess;
}

kern_return_t MT76Ethernet::ReceiveKick()
{
	uint32_t delivered = 0;
	uint32_t len;
	const mt76_slot *slot;

	if (!ivars->registered)
		return kIOReturnNotReady;
	IOLockLock(ivars->lock);
	while ((slot = mt76_ring_peek(&ivars->shared->to_host, &len))) {
		IOUserNetworkPacket *p = ivars->enabled ?
			ivars->rxFree.pop() : nullptr;

		if (p) {
			memcpy(reinterpret_cast<void *>(
				       p->getDataVirtualAddress()),
			       slot->data, len);
			p->setDataLength(len);
			p->setLinkHeaderLength(14);
			ivars->rxDone.push(p);
			delivered++;
		}
		/* With no buffer free, the frame is dropped. */
		mt76_ring_consume(&ivars->shared->to_host);
	}
	IOLockUnlock(ivars->lock);

	if (delivered) {
		ivars->rxCompletion->requestEnqueue();
		ivars->rxSubmission->requestDequeue();
	}
	return kIOReturnSuccess;
}

kern_return_t MT76Ethernet::CopyRings(IOMemoryDescriptor **memory)
{
	if (!ivars->ringMemory)
		return kIOReturnNotReady;
	ivars->ringMemory->retain();
	*memory = ivars->ringMemory;
	return kIOReturnSuccess;
}

void MT76Ethernet::ClientClosed(IOUserClient *client)
{
	IOLockLock(ivars->lock);
	if (client && client != ivars->owner) {
		/* An earlier daemon's connection, or somebody passing by. */
		IOLockUnlock(ivars->lock);
		return;
	}
	ivars->owner = nullptr;
	Waiter old = ivars->waiter.take();
	IOLockUnlock(ivars->lock);
	old.release();
	if (ivars->registered && ivars->linkUp)
		SetLink(false);
}

IOReturn MT76Ethernet::setInterfaceEnable(bool enable)
{
	IOUserNetworkPacketQueue *queues[] = {
		ivars->txSubmission, ivars->txCompletion,
		ivars->rxSubmission, ivars->rxCompletion,
	};

	LOG("interface %{public}s", enable ? "enabled" : "disabled");
	ivars->enabled = enable;
	/* Queues start disabled. */
	for (auto *q : queues)
		if (q)
			q->setEnable(enable);
	if (enable) {
		ivars->rxSubmission->requestDequeue();
		if (ivars->linkUp)
			ivars->txSubmission->requestDequeue();
	}
	return kIOReturnSuccess;
}

/* The daemon's radio filters; there is nothing to program here. */
IOReturn MT76Ethernet::setPromiscuousModeEnable(bool) { return kIOReturnSuccess; }
IOReturn MT76Ethernet::setAllMulticastModeEnable(bool) { return kIOReturnSuccess; }
IOReturn MT76Ethernet::setMulticastAddresses(const ether_addr_t *, uint32_t)
{
	return kIOReturnSuccess;
}

IOReturn MT76Ethernet::handleChosenMedia(MediaWord) { return kIOReturnSuccess; }

IOReturn MT76Ethernet::getSupportedMediaArray(MediaWord *media, uint32_t *count)
{
	if (!media || !count || *count < 1)
		return kIOReturnBadArgument;
	media[0] = kMedia;
	*count = 1;
	return kIOReturnSuccess;
}

IOReturn MT76Ethernet::setMaxTransferUnit(uint32_t mtu)
{
	return mtu <= kMtu ? kIOReturnSuccess : kIOReturnUnsupported;
}

/* The largest MTU supported, not the one in use. */
uint32_t MT76Ethernet::getMaxTransferUnit() { return kMtu; }
IOReturn MT76Ethernet::setHardwareAssists(uint32_t) { return kIOReturnSuccess; }
uint32_t MT76Ethernet::getHardwareAssists() { return 0; }

IOReturn MT76Ethernet::getHardwareAddress(ether_addr_t *addr)
{
	memcpy(addr->octet, ivars->mac, sizeof(addr->octet));
	return kIOReturnSuccess;
}

/* Superseded forms. */
kern_return_t IMPL(MT76Ethernet, SetInterfaceEnable)
{
	return setInterfaceEnable(isEnable);
}
kern_return_t IMPL(MT76Ethernet, SetPromiscuousModeEnable) { return kIOReturnSuccess; }
kern_return_t IMPL(MT76Ethernet, SetMulticastAddresses) { return kIOReturnSuccess; }
kern_return_t IMPL(MT76Ethernet, SetAllMulticastModeEnable) { return kIOReturnSuccess; }
kern_return_t IMPL(MT76Ethernet, SelectMediaType) { return kIOReturnSuccess; }
kern_return_t IMPL(MT76Ethernet, SetWakeOnMagicPacketEnable) { return kIOReturnUnsupported; }
kern_return_t IMPL(MT76Ethernet, SetMTU) { return setMaxTransferUnit(mtu); }
kern_return_t IMPL(MT76Ethernet, GetMaxTransferUnit)
{
	*mtu = kMtu;
	return kIOReturnSuccess;
}
kern_return_t IMPL(MT76Ethernet, SetHardwareAssists) { return kIOReturnSuccess; }
kern_return_t IMPL(MT76Ethernet, GetHardwareAssists)
{
	*hardwareAssists = 0;
	return kIOReturnSuccess;
}
