/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * The interface between the daemon and the MT76Ethernet driver extension.
 *
 * Ethernet frames cross in two single-producer, single-consumer rings in
 * memory shared with the daemon. Each side treats the other's indexes and
 * lengths as untrusted.
 */
#ifndef MT76_DEXT_ABI_H
#define MT76_DEXT_ABI_H

#include <stdint.h>

#define MT76_DEXT_SERVICE	"MT76Ethernet"
#define MT76_DEXT_ABI_VERSION	1u
#define MT76_SHARED_MAGIC	0x4d543736u	/* "MT76" */

/* External methods of the user client */
enum mt76_selector {
	/* struct in: 6-byte MAC address. Registers the Ethernet interface. */
	kMT76SelectorCreate,
	/* scalar in: 1 when the Wi-Fi link is up */
	kMT76SelectorSetLink,
	/*
	 * Asynchronous. Completes once, as soon as to_daemon is not empty; the
	 * daemon drains the ring and arms again.
	 */
	kMT76SelectorArmTransmit,
	/* The daemon added frames to to_host. */
	kMT76SelectorKickReceive,
};

#define MT76_MEMORY_RINGS	0u	/* IOConnectMapMemory64 type */

#define MT76_RING_SLOTS		256u	/* a power of two */
#define MT76_SLOT_BYTES		2048u
#define MT76_FRAME_MAX		1518u

struct mt76_slot {
	uint32_t len;
	uint8_t data[MT76_SLOT_BYTES - 4];
};

/* head and tail run freely and sit on cache lines of their own. */
struct mt76_ring {
	uint32_t head;			/* written by the consumer */
	uint32_t pad0[31];
	uint32_t tail;			/* written by the producer */
	uint32_t pad1[31];
	struct mt76_slot slot[MT76_RING_SLOTS];
};

struct mt76_shared {
	uint32_t magic;
	uint32_t version;
	uint32_t pad[30];
	struct mt76_ring to_daemon;	/* frames the host sends */
	struct mt76_ring to_host;	/* frames received over the air */
};

/* The slot to fill next, or NULL if the ring is full. */
static inline struct mt76_slot *mt76_ring_reserve(struct mt76_ring *r)
{
	uint32_t head = __atomic_load_n(&r->head, __ATOMIC_ACQUIRE);
	uint32_t tail = __atomic_load_n(&r->tail, __ATOMIC_RELAXED);

	if (tail - head >= MT76_RING_SLOTS)
		return 0;
	return &r->slot[tail % MT76_RING_SLOTS];
}

static inline void mt76_ring_commit(struct mt76_ring *r)
{
	uint32_t tail = __atomic_load_n(&r->tail, __ATOMIC_RELAXED);

	__atomic_store_n(&r->tail, tail + 1, __ATOMIC_RELEASE);
}

/*
 * The oldest frame and its length, or NULL. *len is the only copy of the
 * length the caller may use: the other side can change the slot at any time.
 */
static inline const struct mt76_slot *mt76_ring_peek(struct mt76_ring *r,
						     uint32_t *len)
{
	for (;;) {
		uint32_t tail = __atomic_load_n(&r->tail, __ATOMIC_ACQUIRE);
		uint32_t head = __atomic_load_n(&r->head, __ATOMIC_RELAXED);
		const struct mt76_slot *s;

		if (head == tail)
			return 0;
		if (tail - head > MT76_RING_SLOTS) {	/* nonsense: empty it */
			__atomic_store_n(&r->head, tail, __ATOMIC_RELEASE);
			return 0;
		}
		s = &r->slot[head % MT76_RING_SLOTS];
		*len = __atomic_load_n(&s->len, __ATOMIC_RELAXED);
		if (*len >= 14 && *len <= MT76_FRAME_MAX)
			return s;
		__atomic_store_n(&r->head, head + 1, __ATOMIC_RELEASE);
	}
}

static inline void mt76_ring_consume(struct mt76_ring *r)
{
	uint32_t head = __atomic_load_n(&r->head, __ATOMIC_RELAXED);

	__atomic_store_n(&r->head, head + 1, __ATOMIC_RELEASE);
}

static inline int mt76_ring_empty(struct mt76_ring *r)
{
	return __atomic_load_n(&r->tail, __ATOMIC_ACQUIRE) ==
	       __atomic_load_n(&r->head, __ATOMIC_RELAXED);
}

#endif
