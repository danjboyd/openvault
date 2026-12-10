/*
 * libvaultclient: fetch secrets from the local vault-agent.
 * ISC license. See vaultclient(3).
 *
 * The secret's bytes live in locked, wipe-on-free memory owned by the
 * library. They are reachable only inside vault_with_bytes(); no function
 * returns a pointer to them.
 */
#ifndef VAULTCLIENT_H
#define VAULTCLIENT_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct vault_secret vault_secret;   /* opaque */

/* Positive vault_fetch() results (the vault protocol's error codes). */
#define VAULT_E_BAD_REQUEST	1
#define VAULT_E_DENIED		2	/* not granted to this caller (or no such secret) */
#define VAULT_E_NOT_FOUND	3
#define VAULT_E_SEALED		4
#define VAULT_E_REVOKED		5	/* this host's enrollment was revoked */
#define VAULT_E_UNAVAILABLE	6	/* vault unreachable and nothing cached */
#define VAULT_E_INTERNAL	7

/*
 * Fetch NAME. On success returns 0 and stores a new secret in *OUT, which the
 * caller releases with vault_secret_free(). On failure returns non-zero,
 * leaves *OUT NULL, and writes a NUL-terminated message to ERR (at most
 * ERRLEN bytes; ERR may be NULL). A positive return is the protocol's error
 * code: VAULT_E_DENIED, VAULT_E_REVOKED, ...; -1 is any other failure (the
 * agent can't be reached, a bad name, a malformed reply).
 */
int  vault_fetch(const char *name, vault_secret **out, char *err, size_t errlen);

/*
 * Call FN with the secret's bytes. P and LEN are valid only during the call;
 * FN must not keep them or unwind. Returns 0, or -1 if S is NULL or was
 * fetched by another process (a forked child gets an error, never the
 * bytes; its copy of the buffer reads as zeros).
 */
int  vault_with_bytes(vault_secret *s,
                      void (*fn)(const uint8_t *p, size_t len, void *ctx), void *ctx);

/* Wipe, unlock and free S. Waits for a vault_with_bytes() in progress on
 * another thread, so FN must not free its own S (that deadlocks). S must not
 * be used after this returns. NULL is ignored.
 *
 * Fork: the guard compares process IDs. Don't fork while another thread
 * is inside vault_with_bytes() (the child would inherit its lock), and
 * don't rely on the guard across PID namespaces; fetch again in the child. */
void vault_secret_free(vault_secret *s);    /* wipes, unlocks, frees */

#ifdef __cplusplus
}
#endif

#endif /* VAULTCLIENT_H */
