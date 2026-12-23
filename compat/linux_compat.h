/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * The small slice of the Linux kernel API that the vendored mt76 hardware
 * files need, implemented for macOS user space.
 */
#ifndef MT76_OSX_LINUX_COMPAT_H
#define MT76_OSX_LINUX_COMPAT_H

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef int8_t s8;
typedef int16_t s16;
typedef int64_t s64;
typedef uint16_t __le16;
typedef uint32_t __le32;
typedef s64 ktime_t;
typedef int irqreturn_t;
typedef int gfp_t;

#ifndef __packed
#define __packed __attribute__((packed))
#endif
#ifndef __aligned
#define __aligned(x) __attribute__((aligned(x)))
#endif

#define BIT(n) (1UL << (n))
#define GENMASK(h, l) \
	((u32)(((~0UL) << (l)) & (~0UL >> (sizeof(unsigned long) * 8 - 1 - (h)))))
#define __bf_shf(x) (__builtin_ffsll(x) - 1)
#define FIELD_PREP(mask, val) \
	((u32)(((u64)(val) << __bf_shf(mask)) & (u64)(mask)))
#define FIELD_GET(mask, reg) \
	((u32)(((u64)(reg) & (u64)(mask)) >> __bf_shf(mask)))

#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
#ifndef offsetof
#define offsetof(t, m) __builtin_offsetof(t, m)
#endif
#define container_of(ptr, type, member) \
	((type *)(void *)((char *)(ptr) - offsetof(type, member)))
#define DIV_ROUND_UP(n, d) (((n) + (d) - 1) / (d))
#define round_up(x, y) ((((x) + (y) - 1) / (y)) * (y))
#define roundup(x, y) round_up(x, y)

#undef min
#undef max
#define min(a, b) ({ __typeof__(a) _a = (a); __typeof__(b) _b = (b); _a < _b ? _a : _b; })
#define max(a, b) ({ __typeof__(a) _a = (a); __typeof__(b) _b = (b); _a > _b ? _a : _b; })
#define min_t(type, a, b) min((type)(a), (type)(b))

/* macOS on arm64 and x86 is little endian. */
#define cpu_to_le16(x) ((__le16)(x))
#define cpu_to_le32(x) ((__le32)(x))
#define le16_to_cpu(x) ((u16)(x))
#define le32_to_cpu(x) ((u32)(x))

static inline u16 get_unaligned_le16(const void *p)
{
	u16 v;

	memcpy(&v, p, sizeof(v));
	return v;
}

static inline u32 get_unaligned_le32(const void *p)
{
	u32 v;

	memcpy(&v, p, sizeof(v));
	return v;
}

static inline void put_unaligned_le16(u16 v, void *p)
{
	memcpy(p, &v, sizeof(v));
}

static inline void put_unaligned_le32(u32 v, void *p)
{
	memcpy(p, &v, sizeof(v));
}

#define mb() __sync_synchronize()

/* Time */
#define HZ 1000
unsigned long mt_jiffies(void);
#define jiffies mt_jiffies()

static inline void mt_nsleep(u64 ns)
{
	struct timespec ts = { (time_t)(ns / 1000000000ULL),
			       (long)(ns % 1000000000ULL) };

	nanosleep(&ts, NULL);
}

#define udelay(us) mt_nsleep((u64)(us) * 1000)
#define mdelay(ms) mt_nsleep((u64)(ms) * 1000000)
#define msleep(ms) mdelay(ms)
#define usleep_range(lo, hi) mt_nsleep((u64)(lo) * 1000)

/* Bit operations on a word array. Only the event loop thread uses them. */
#define BITS_PER_LONG_MT (sizeof(unsigned long) * 8)
static inline void set_bit(int nr, unsigned long *addr)
{
	addr[nr / BITS_PER_LONG_MT] |= 1UL << (nr % BITS_PER_LONG_MT);
}

static inline void clear_bit(int nr, unsigned long *addr)
{
	addr[nr / BITS_PER_LONG_MT] &= ~(1UL << (nr % BITS_PER_LONG_MT));
}

static inline bool test_bit(int nr, const unsigned long *addr)
{
	return (addr[nr / BITS_PER_LONG_MT] >> (nr % BITS_PER_LONG_MT)) & 1;
}

/*
 * Locking. All hardware code runs on the single event loop thread, so the
 * kernel's mutexes and spinlocks have nothing to protect against here.
 */
struct mutex { int unused; };
typedef struct { int unused; } spinlock_t;
#define mutex_lock(m) ((void)(m))
#define mutex_unlock(m) ((void)(m))

struct list_head { struct list_head *next, *prev; };
struct work_struct { int unused; };
struct tasklet_struct { int unused; };
struct delayed_work { struct work_struct work; };
struct hrtimer { int unused; };
#define INIT_DELAYED_WORK(w, fn) ((void)(w), (void)(fn))
#define cancel_delayed_work_sync(w) ((void)(w))

#define DECLARE_KFIFO_PTR(name, type) struct { type *unused; } name
#define DECLARE_EWMA(name, a, b) struct ewma_##name { unsigned long internal; }

/* Device and logging */
struct device_node;
struct device {
	struct device_node *of_node;
};
#define of_property_read_bool(np, name) ((void)(np), false)

enum mt_log_level { MT_LOG_ERR, MT_LOG_WARN, MT_LOG_INFO, MT_LOG_DEBUG };
void mt_log(enum mt_log_level level, const char *fmt, ...)
	__attribute__((format(printf, 2, 3)));

#define dev_err(d, ...) ((void)(d), mt_log(MT_LOG_ERR, __VA_ARGS__))
#define dev_warn(d, ...) ((void)(d), mt_log(MT_LOG_WARN, __VA_ARGS__))
#define dev_info(d, ...) ((void)(d), mt_log(MT_LOG_INFO, __VA_ARGS__))
#define dev_dbg(d, ...) ((void)(d), mt_log(MT_LOG_DEBUG, __VA_ARGS__))
#define WARN_ON(c) ({ bool _w = !!(c); if (_w) mt_log(MT_LOG_WARN, "WARN_ON %s:%d\n", __FILE__, __LINE__); _w; })
#define WARN_ON_ONCE(c) WARN_ON(c)

#define GFP_KERNEL 0
#define kmalloc(n, f) malloc(n)
#define kfree(p) free(p)
/* Device-managed allocations live as long as the daemon does. */
#define devm_kmalloc(d, n, f) ((void)(d), malloc(n))
#define devm_kzalloc(d, n, f) ((void)(d), calloc(1, n))

#define EXPORT_SYMBOL_GPL(x)
#define MODULE_LICENSE(x)
#define MODULE_AUTHOR(x)
#define MODULE_DESCRIPTION(x)

/* Firmware files are read from the daemon's firmware directory. */
struct firmware {
	size_t size;
	const u8 *data;
};
int request_firmware(const struct firmware **fw, const char *name,
		     struct device *dev);
void release_firmware(const struct firmware *fw);

/* Just enough of sk_buff for the in-band MCU command path. */
struct sk_buff {
	u8 *head;
	u8 *data;
	unsigned int len;
	unsigned int size;
	char cb[48];
};

struct sk_buff_head { int unused; };

static inline struct sk_buff *alloc_skb(unsigned int size, gfp_t gfp)
{
	struct sk_buff *skb = calloc(1, sizeof(*skb));

	(void)gfp;
	if (!skb)
		return NULL;
	/* Room for the DMA padding that is appended before transmit. */
	skb->size = size + 64;
	skb->head = calloc(1, skb->size);
	if (!skb->head) {
		free(skb);
		return NULL;
	}
	skb->data = skb->head;
	return skb;
}

static inline void consume_skb(struct sk_buff *skb)
{
	if (skb) {
		free(skb->head);
		free(skb);
	}
}
#define dev_kfree_skb(s) consume_skb(s)

static inline void skb_reserve(struct sk_buff *skb, int len)
{
	skb->data += len;
}

static inline void *skb_put(struct sk_buff *skb, unsigned int len)
{
	void *tail = skb->data + skb->len;

	skb->len += len;
	return tail;
}

static inline void *skb_push(struct sk_buff *skb, unsigned int len)
{
	skb->data -= len;
	skb->len += len;
	return skb->data;
}

static inline struct sk_buff *skb_dequeue(struct sk_buff_head *q)
{
	(void)q;
	return NULL;
}

#endif
