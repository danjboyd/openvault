/*
 * ov_scan: see scan.h. Reads each readable mapping through /proc/self/mem
 * in chunks into a static buffer (so the scan itself allocates nothing it
 * would then find), and compares against the inverted marker byte by byte.
 */
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include "scan.h"

#define CHUNK (1 << 20)
#define MAXN 256
static unsigned char buf[CHUNK + MAXN];

static int
match(const unsigned char *p, const unsigned char *inv, size_t n)
{
	size_t i;

	for (i = 0; i < n; i++)
		if ((unsigned char)~p[i] != inv[i])
			return 0;
	return 1;
}

long
ov_scan(const unsigned char *inv, size_t n)
{
	FILE *maps;
	char line[512], perms[8], path[256];
	unsigned long lo, hi;
	long found = 0;
	int mem;

	if (n == 0 || n > MAXN)
		return -1;
	if ((maps = fopen("/proc/self/maps", "r")) == NULL)
		return -1;
	if ((mem = open("/proc/self/mem", O_RDONLY)) == -1) {
		fclose(maps);
		return -1;
	}
	while (fgets(line, sizeof line, maps) != NULL) {
		unsigned long at;
		size_t carry = 0;

		path[0] = '\0';
		if (sscanf(line, "%lx-%lx %7s %*s %*s %*s %255s",
		    &lo, &hi, perms, path) < 3)
			continue;
		if (perms[0] != 'r' || strcmp(path, "[vvar]") == 0 ||
		    strcmp(path, "[vvar_vclock]") == 0 ||
		    strcmp(path, "[vsyscall]") == 0)
			continue;
		for (at = lo; at < hi; ) {
			size_t want = hi - at < CHUNK ? hi - at : CHUNK;
			ssize_t got = pread(mem, buf + carry, want, (off_t)at);
			size_t len, i;

			if (got <= 0)
				break;
			len = carry + (size_t)got;
			for (i = 0; i + n <= len; i++)
				if (match(buf + i, inv, n))
					found++;
			/* Keep the last n-1 bytes, for a match across chunks. */
			carry = len < n - 1 ? len : n - 1;
			memmove(buf, buf + len - carry, carry);
			at += (unsigned long)got;
		}
	}
	memset(buf, 0, sizeof buf);
	close(mem);
	fclose(maps);
	return found;
}
