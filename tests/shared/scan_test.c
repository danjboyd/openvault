/* Self-test of ov_scan (tests/shared/scan.c): a heap copy of a marker is
 * found, and is gone after it is wiped. Exit 0 on success. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "scan.h"

int
main(void)
{
	unsigned char inv[32];
	volatile unsigned char *copy;
	long before, during, after;
	size_t i;

	for (i = 0; i < sizeof inv; i++)
		inv[i] = (unsigned char)(0x80 | (i * 37 + 11));
	before = ov_scan(inv, sizeof inv);
	if ((copy = malloc(sizeof inv)) == NULL)
		return 2;
	for (i = 0; i < sizeof inv; i++)
		copy[i] = (unsigned char)~inv[i];
	during = ov_scan(inv, sizeof inv);
	for (i = 0; i < sizeof inv; i++)
		copy[i] = 0;
	after = ov_scan(inv, sizeof inv);
	free((void *)copy);
	printf("scan self-test: before %ld, during %ld, after %ld\n",
	    before, during, after);
	return (before == 0 && during >= 1 && after == 0) ? 0 : 1;
}
