/* SPDX-License-Identifier: GPL-3.0-or-later */
#include <DriverKit/DriverKit.h>
#include <DriverKit/OSData.h>

#include "MT76Ethernet.h"
#include "MT76EthernetClient.h"
#include "mt76_dext_abi.h"

struct MT76EthernetClient_IVars {
	MT76Ethernet *driver;
};

bool MT76EthernetClient::init()
{
	if (!super::init())
		return false;
	ivars = IONewZero(MT76EthernetClient_IVars, 1);
	return ivars != nullptr;
}

void MT76EthernetClient::free()
{
	IOSafeDeleteNULL(ivars, MT76EthernetClient_IVars, 1);
	super::free();
}

kern_return_t IMPL(MT76EthernetClient, Start)
{
	kern_return_t ret = Start(provider, SUPERDISPATCH);

	if (ret != kIOReturnSuccess)
		return ret;
	ivars->driver = OSDynamicCast(MT76Ethernet, provider);
	if (!ivars->driver)
		return kIOReturnBadArgument;
	return kIOReturnSuccess;
}

kern_return_t IMPL(MT76EthernetClient, Stop)
{
	if (ivars->driver) {
		/* The daemon is gone, so the link is too. */
		ivars->driver->ClientClosed(this);
		ivars->driver = nullptr;
	}
	return Stop(provider, SUPERDISPATCH);
}

kern_return_t MT76EthernetClient::ExternalMethod(uint64_t selector,
	IOUserClientMethodArguments *a,
	const IOUserClientMethodDispatch *dispatch, OSObject *target,
	void *reference)
{
	if (!ivars->driver)
		return kIOReturnNotAttached;
	switch (selector) {
	case kMT76SelectorCreate: {
		if (!a->structureInput ||
		    a->structureInput->getLength() != 6)
			return kIOReturnBadArgument;
		return ivars->driver->CreateInterface(this,
			static_cast<const uint8_t *>(
				a->structureInput->getBytesNoCopy()));
	}
	case kMT76SelectorSetLink:
		if (a->scalarInputCount != 1)
			return kIOReturnBadArgument;
		return ivars->driver->SetLink(a->scalarInput[0] != 0);
	case kMT76SelectorArmTransmit:
		if (!a->completion)
			return kIOReturnBadArgument;
		return ivars->driver->ArmTransmit(this, a->completion);
	case kMT76SelectorKickReceive:
		return ivars->driver->ReceiveKick();
	default:
		return kIOReturnUnsupported;
	}
}

kern_return_t IMPL(MT76EthernetClient, CopyClientMemoryForType)
{
	if (type != MT76_MEMORY_RINGS || !ivars->driver)
		return kIOReturnBadArgument;
	return ivars->driver->CopyRings(memory);
}
