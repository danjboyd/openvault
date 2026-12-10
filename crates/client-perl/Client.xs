/*
 * Vault::Client: XS over libvaultclient (spec § Client libraries, Perl;
 * docs/m4-plan.md step 5). ISC license.
 *
 * with_bytes lends the callback a reference to a read-only scalar whose
 * buffer IS the library's locked memory (SvLEN 0: Perl never frees or
 * reallocates it, and won't share it copy-on-write). After the callback
 * the scalar is pointed at an empty string, so a kept reference sees
 * nothing. A die in the callback is caught here (G_EVAL) and rethrown
 * after the library call returns: a Perl longjmp never crosses Rust frames.
 */
#define PERL_NO_GET_CONTEXT
#include "EXTERN.h"
#include "perl.h"
#include "XSUB.h"

#include "vaultclient.h"

struct cb_ctx {
	PerlInterpreter	*perl;
	SV		*code;
	SV		*ret;
	SV		*err;
	int		 called;
};

static char empty[] = "";

static void
call_cb(const uint8_t *p, size_t len, void *vctx)
{
	struct cb_ctx *c = vctx;
	dTHXa(c->perl);
	dSP;
	SV *sv, *rv, *got;
	int n;

	c->called = 1;
	sv = newSV_type(SVt_PV);
	SvPV_set(sv, (char *)p);
	SvCUR_set(sv, len);
	SvLEN_set(sv, 0);
	SvPOK_only(sv);
	SvTAINTED_on(sv);
	SvREADONLY_on(sv);
	rv = newRV_inc(sv);	/* we keep our own reference, to detach */

	ENTER;
	SAVETMPS;
	PUSHMARK(SP);
	XPUSHs(sv_2mortal(rv));
	PUTBACK;
	n = call_sv(c->code, G_SCALAR | G_EVAL);
	SPAGAIN;
	got = n == 1 ? POPs : &PL_sv_undef;
	if (SvTRUE(ERRSV))
		c->err = newSVsv(ERRSV);
	else
		c->ret = newSVsv(got);	/* a real copy: SvLEN 0 can't be shared */
	PUTBACK;
	FREETMPS;
	LEAVE;

	/* Detach: anything that kept the reference now sees "". */
	SvREADONLY_off(sv);
	SvPV_set(sv, empty);
	SvCUR_set(sv, 0);
	SvLEN_set(sv, 0);
	SvPOK_only(sv);
	SvREADONLY_on(sv);
	SvREFCNT_dec(sv);
}

MODULE = Vault::Client		PACKAGE = Vault::Client

PROTOTYPES: DISABLE

void
_fetch(name)
	const char *name
    PREINIT:
	vault_secret *s = NULL;
	char err[256];
	int rc;
    PPCODE:
	err[0] = '\0';
	rc = vault_fetch(name, &s, err, sizeof err);
	EXTEND(SP, 3);
	if (rc == 0 && s != NULL) {
		mPUSHu(PTR2UV(s));
		mPUSHi(0);
		mPUSHp("", 0);
	} else {
		mPUSHu(0);
		mPUSHi(rc == 0 ? -1 : rc);
		mPUSHp(err, strlen(err));
	}

SV *
_with_bytes(ptr, code)
	UV ptr
	SV *code
    PREINIT:
	struct cb_ctx c;
	int rc;
    CODE:
	c.perl = my_perl;
	c.code = code;
	c.ret = NULL;
	c.err = NULL;
	c.called = 0;
	rc = vault_with_bytes(INT2PTR(vault_secret *, ptr), call_cb, &c);
	if (c.err != NULL) {
		if (c.ret != NULL)
			SvREFCNT_dec(c.ret);
		croak_sv(sv_2mortal(c.err));
	}
	if (rc != 0 || !c.called) {
		if (c.ret != NULL)
			SvREFCNT_dec(c.ret);
		croak("Vault::Client: secret unavailable (closed, or fetched by another process)");
	}
	RETVAL = c.ret != NULL ? c.ret : newSV(0);
    OUTPUT:
	RETVAL

void
_free(ptr)
	UV ptr
    CODE:
	vault_secret_free(INT2PTR(vault_secret *, ptr));
