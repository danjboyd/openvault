/* Fetch one secret through libvaultclient and print its length and a hash
 * of its bytes (never the bytes). Usage: fetch NAME */
#include <stdio.h>
#include <stdint.h>
#include "vaultclient.h"

static void
show(const uint8_t *p, size_t len, void *ctx)
{
	uint32_t h = 2166136261u;	/* FNV-1a, for the smoke test only */
	size_t i;

	for (i = 0; i < len; i++)
		h = (h ^ p[i]) * 16777619u;
	*(uint32_t *)ctx = h;
	printf("len=%zu\n", len);
}

int
main(int argc, char *argv[])
{
	vault_secret *s = NULL;
	char err[256];
	uint32_t h = 0;
	int rc;

	if (argc != 2) {
		fprintf(stderr, "usage: fetch NAME\n");
		return 2;
	}
	rc = vault_fetch(argv[1], &s, err, sizeof(err));
	if (rc != 0) {
		printf("error %d: %s\n", rc, err);
		return 1;
	}
	if (vault_with_bytes(s, show, &h) != 0)
		return 1;
	printf("fnv=%08x\n", h);
	vault_secret_free(s);
	return 0;
}
