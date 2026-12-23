/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * A real network interface without a driver extension. macOS "feth" devices
 * come in connected pairs. The first gets the adapter's MAC address and is
 * what the system uses; we read and write frames on the second through BPF.
 * Needs root.
 */
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/bpf.h>
#include <net/if.h>
#include <net/if_dl.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <unistd.h>

#include "netif.h"

extern char **environ;

#define IFCONFIG	"/sbin/ifconfig"
#define IPCONFIG	"/usr/sbin/ipconfig"
#define BPF_BUF_LEN	(512 * 1024)
/*
 * Names our pair for as long as it exists, so that the next daemon can remove
 * what a crashed one left behind. The living one holds a lock on it.
 */
#define RECORD		"/var/run/mt76-feth"

struct netif_feth {
	struct netif n;
	netif_log_cb log;
	char host[IFNAMSIZ];	/* the interface macOS uses */
	char wire[IFNAMSIZ];	/* our end */
	int record;		/* RECORD, or -1 if another daemon has it */
	int bpf;
	size_t buf_len;
	uint8_t *buf;
	size_t got, off;	/* the part of buf not yet handed on */
	bool up;
};

/* Runs a system tool without a shell. out receives its first output line. */
static int run_tool(const char *const argv[], char *out, size_t outlen)
{
	posix_spawn_file_actions_t actions;
	int pipefd[2], status = -1;
	pid_t pid;
	size_t got = 0;

	if (pipe(pipefd))
		return -1;
	posix_spawn_file_actions_init(&actions);
	posix_spawn_file_actions_adddup2(&actions, pipefd[1], 1);
	posix_spawn_file_actions_addclose(&actions, pipefd[0]);
	posix_spawn_file_actions_addclose(&actions, pipefd[1]);
	if (posix_spawn(&pid, argv[0], &actions, NULL, (char *const *)argv,
			environ)) {
		posix_spawn_file_actions_destroy(&actions);
		close(pipefd[0]);
		close(pipefd[1]);
		return -1;
	}
	posix_spawn_file_actions_destroy(&actions);
	close(pipefd[1]);
	for (;;) {
		char tmp[256];
		ssize_t n = read(pipefd[0], tmp, sizeof(tmp));

		if (n < 0 && errno == EINTR)
			continue;
		if (n <= 0)
			break;
		for (ssize_t i = 0; i < n && out && got + 1 < outlen; i++)
			out[got++] = tmp[i];
	}
	close(pipefd[0]);
	if (out && outlen) {
		out[got] = 0;
		out[strcspn(out, " \r\n")] = 0;
	}
	while (waitpid(pid, &status, 0) < 0 && errno == EINTR)
		;
	return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

#define TOOL(...) run_tool((const char *const[]){ __VA_ARGS__, NULL }, NULL, 0)

static int create_feth(char *name, size_t len)
{
	const char *const argv[] = { IFCONFIG, "feth", "create", NULL };

	if (run_tool(argv, name, len) || strncmp(name, "feth", 4))
		return -1;
	return 0;
}

static void destroy_pair(const char *host, const char *wire)
{
	if (host[0]) {
		TOOL(IPCONFIG, "set", host, "NONE");
		TOOL(IFCONFIG, host, "destroy");
	}
	if (wire[0])
		TOOL(IFCONFIG, wire, "destroy");
}

static bool has_mac(const char *name, const uint8_t mac[6])
{
	struct ifaddrs *list, *i;
	bool found = false;

	if (getifaddrs(&list))
		return false;
	for (i = list; i && !found; i = i->ifa_next) {
		const struct sockaddr_dl *dl = (const void *)i->ifa_addr;

		found = dl && dl->sdl_family == AF_LINK && dl->sdl_alen == 6 &&
			!strcmp(i->ifa_name, name) && !memcmp(LLADDR(dl), mac, 6);
	}
	freeifaddrs(list);
	return found;
}

/* Removes the pair of a daemon that did not get to do it itself. */
static void remove_leftovers(struct netif_feth *f, const uint8_t mac[6])
{
	char text[64] = "", host[IFNAMSIZ] = "", wire[IFNAMSIZ] = "";

	f->record = open(RECORD, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC,
			 0600);
	if (f->record < 0)
		return;
	if (flock(f->record, LOCK_EX | LOCK_NB)) {
		close(f->record);
		f->record = -1;
		return;
	}
	if (pread(f->record, text, sizeof(text) - 1, 0) <= 0 ||
	    sscanf(text, "%15s %15s", host, wire) != 2 ||
	    strncmp(host, "feth", 4) || strncmp(wire, "feth", 4))
		return;
	/* Other programs make feth devices, too: be sure that it is ours. */
	if (has_mac(host, mac)) {
		netif_say(f->log, "removing %s, left by an earlier run", host);
		destroy_pair(host, wire);
	}
}

static void write_record(struct netif_feth *f)
{
	char text[64];
	int n = snprintf(text, sizeof(text), "%s %s\n", f->host, f->wire);

	if (f->record < 0)
		return;
	if (ftruncate(f->record, 0) || pwrite(f->record, text, n, 0) != n)
		netif_say(f->log, "cannot write %s: %s", RECORD,
			  strerror(errno));
}

static void feth_destroy(struct netif *n)
{
	struct netif_feth *f = (struct netif_feth *)n;

	if (f->bpf >= 0)
		close(f->bpf);
	destroy_pair(f->host, f->wire);
	if (f->record >= 0) {
		ftruncate(f->record, 0);
		close(f->record);
	}
	free(f->buf);
	free(f);
}

static int open_bpf(struct netif_feth *f, char *err, size_t errlen)
{
	u_int buf_len = BPF_BUF_LEN, on = 1, off = 0;
	struct ifreq ifr = {};

	for (int i = 0; i < 256; i++) {
		char path[32];

		snprintf(path, sizeof(path), "/dev/bpf%d", i);
		f->bpf = open(path, O_RDWR | O_NONBLOCK | O_CLOEXEC);
		if (f->bpf >= 0 || errno != EBUSY)
			break;
	}
	if (f->bpf < 0) {
		snprintf(err, errlen, "cannot open a BPF device: %s",
			 strerror(errno));
		return -1;
	}
	ioctl(f->bpf, BIOCSBLEN, &buf_len);
	strlcpy(ifr.ifr_name, f->wire, sizeof(ifr.ifr_name));
	if (ioctl(f->bpf, BIOCSETIF, &ifr) ||
	    ioctl(f->bpf, BIOCIMMEDIATE, &on) ||
	    ioctl(f->bpf, BIOCSHDRCMPLT, &on) ||
	    ioctl(f->bpf, BIOCSSEESENT, &off) ||
	    ioctl(f->bpf, BIOCPROMISC, NULL) ||
	    ioctl(f->bpf, BIOCGBLEN, &buf_len)) {
		snprintf(err, errlen, "cannot configure BPF on %s: %s",
			 f->wire, strerror(errno));
		return -1;
	}
	f->buf_len = buf_len;
	f->buf = malloc(buf_len);
	return f->buf ? 0 : -1;
}

static int feth_fd(struct netif *n)
{
	return ((struct netif_feth *)n)->bpf;
}

/*
 * One read of a BPF device returns everything captured so far, which can be
 * many more frames than the radio's queue takes at once.
 */
static bool feth_read(struct netif *n, int max, netif_tx_cb tx, void *ctx)
{
	struct netif_feth *f = (struct netif_feth *)n;

	if (f->off + sizeof(struct bpf_hdr) > f->got) {
		ssize_t got = read(f->bpf, f->buf, f->buf_len);

		f->got = got > 0 ? (size_t)got : 0;
		f->off = 0;
	}
	while (max > 0 && f->off + sizeof(struct bpf_hdr) <= f->got) {
		const struct bpf_hdr *h = (const void *)(f->buf + f->off);

		if (f->off + h->bh_hdrlen + h->bh_caplen > f->got) {
			f->off = f->got;
			break;
		}
		if (h->bh_caplen == h->bh_datalen &&
		    h->bh_caplen <= NETIF_FRAME_MAX) {
			tx(ctx, f->buf + f->off + h->bh_hdrlen, h->bh_caplen);
			max--;
		}
		f->off += BPF_WORDALIGN(h->bh_hdrlen + h->bh_caplen);
	}
	return f->off + sizeof(struct bpf_hdr) <= f->got;
}

static void feth_input(struct netif *n, const uint8_t *frame, size_t len)
{
	struct netif_feth *f = (struct netif_feth *)n;

	if (f->up && write(f->bpf, frame, len) < 0 && errno != ENOBUFS)
		netif_say(f->log, "writing to %s failed: %s", f->wire,
			  strerror(errno));
}

static void feth_set_link(struct netif *n, bool up)
{
	struct netif_feth *f = (struct netif_feth *)n;

	if (up == f->up)
		return;
	f->up = up;
	/* DHCP restarts on every connection, like plugging in a cable. */
	if (TOOL(IPCONFIG, "set", f->host, up ? "DHCP" : "NONE"))
		netif_say(f->log, "ipconfig could not configure %s", f->host);
	else if (up)
		netif_say(f->log, "requesting an address on %s", f->host);
}

static void feth_status(struct netif *n, char *buf, size_t len)
{
	struct netif_feth *f = (struct netif_feth *)n;
	struct bpf_stat stat = {};

	/* Frames the host sent faster than the radio took them. */
	ioctl(f->bpf, BIOCGSTATS, &stat);
	snprintf(buf, len, "netif=feth\nifname=%s\nhost_queue_dropped=%u\n",
		 f->host, stat.bs_drop);
}

static const struct netif_ops feth_ops = {
	.destroy = feth_destroy,
	.fd = feth_fd,
	.read = feth_read,
	.input = feth_input,
	.set_link = feth_set_link,
	.status = feth_status,
};

struct netif *netif_feth_create(const uint8_t mac[6], netif_log_cb log,
				char *err, size_t errlen)
{
	struct netif_feth *f;
	char addr[18];

	if (geteuid()) {
		snprintf(err, errlen, "the feth backend needs root");
		return NULL;
	}
	f = calloc(1, sizeof(*f));
	if (!f)
		return NULL;
	f->n.ops = &feth_ops;
	f->log = log;
	f->bpf = -1;
	remove_leftovers(f, mac);
	snprintf(addr, sizeof(addr), "%02x:%02x:%02x:%02x:%02x:%02x", mac[0],
		 mac[1], mac[2], mac[3], mac[4], mac[5]);

	if (create_feth(f->host, sizeof(f->host)) ||
	    create_feth(f->wire, sizeof(f->wire))) {
		snprintf(err, errlen, "cannot create a pair of feth interfaces");
		feth_destroy(&f->n);
		return NULL;
	}
	write_record(f);
	if (TOOL(IFCONFIG, f->host, "lladdr", addr) ||
	    TOOL(IFCONFIG, f->host, "peer", f->wire) ||
	    TOOL(IFCONFIG, f->wire, "mtu", "1500", "up") ||
	    TOOL(IFCONFIG, f->host, "mtu", "1500", "up")) {
		snprintf(err, errlen, "cannot set up the feth interface pair");
		feth_destroy(&f->n);
		return NULL;
	}
	if (open_bpf(f, err, errlen)) {
		feth_destroy(&f->n);
		return NULL;
	}
	netif_say(f->log, "network interface %s is ready", f->host);
	return &f->n;
}
