/*
 * Vault::Client: XS over libvaultclient (spec § Client libraries, Perl;
 * docs/m4-plan.md step 5). ISC license.
 *
 * with_bytes lends the callback a reference to a read-only scalar whose
 * buffer IS the library's locked memory (SvLEN 0: Perl never frees or
 * reallocates it, and won't share it copy-on-write). After the callback
 * the scalar is pointed at an empty string, so a kept reference sees
 * nothing. A die in the callback is caught here (G_EVAL), and so is any
 * other non-local exit (exit, a die from an overloaded bool, loop control):
 * a JMPENV frame around the call catches the longjmp, the scalar is
 * detached, the library call returns normally, and only then is the die
 * rethrown or the jump resumed. A Perl longjmp never crosses Rust frames.
 */
#define PERL_NO_GET_CONTEXT
#include "EXTERN.h"
#include "perl.h"
#include "XSUB.h"

#include "vaultclient.h"

#ifdef _WIN32
/* Windows has no explicit_bzero; SecureZeroMemory is its non-elided wipe. */
#include <windows.h>
#define explicit_bzero(p, n) SecureZeroMemory((p), (n))
#endif

struct cb_ctx {
#ifdef MULTIPLICITY
	PerlInterpreter	*perl;	/* threaded perls: the calling interpreter */
#endif
	SV		*code;
	SV		*ret;
	SV		*err;
	int		 called;
	int		 jump;	/* JMPENV code to resume after the library call */
};

static char empty[] = "";

static void
call_cb(const uint8_t *p, size_t len, void *vctx)
{
	struct cb_ctx *c = vctx;
#ifdef MULTIPLICITY
	dTHXa(c->perl);
#endif
	dSP;
	SV *sv, *rv;
	int ret;
	dJMPENV;

	c->called = 1;
	sv = newSV_type(SVt_PV);
	SvPV_set(sv, (char *)p);
	SvCUR_set(sv, len);
	SvLEN_set(sv, 0);
	SvPOK_only(sv);
	SvTAINTED_on(sv);
	SvREADONLY_on(sv);
	rv = newRV_inc(sv);	/* we keep our own reference, to detach */

	JMPENV_PUSH(ret);
	if (ret == 0) {
		SV *got, *e;
		int n;

		ENTER;
		SAVETMPS;
		PUSHMARK(SP);
		XPUSHs(sv_2mortal(rv));
		PUTBACK;
		n = call_sv(c->code, G_SCALAR | G_EVAL);
		SPAGAIN;
		got = n == 1 ? POPs : &PL_sv_undef;
		/* No overloaded bool on an exception object: test it plainly. */
		e = ERRSV;
		if (SvROK(e) || (SvPOK(e) && SvCUR(e) > 0) || SvNIOK(e))
			c->err = newSVsv(e);
		else
			c->ret = newSVsv(got);	/* a real copy: SvLEN 0 can't be shared */
		PUTBACK;
		FREETMPS;
		LEAVE;
	} else
		c->jump = ret;	/* the unwinder already left our scopes */
	JMPENV_POP;

	/* Detach: anything that kept the reference now sees "". If the
	 * callback made Perl give the scalar a buffer of its own (it can't
	 * without first clearing READONLY), that buffer holds a copy: wipe
	 * and free it. */
	if (SvLEN(sv) != 0 && SvPVX(sv) != NULL) {
		explicit_bzero(SvPVX(sv), SvLEN(sv));
		Safefree(SvPVX(sv));
	}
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
_fetch(namesv)
	SV *namesv
    PREINIT:
	vault_secret *s = NULL;
	char err[256];
	const char *name;
	STRLEN nlen;
	int rc;
    PPCODE:
	err[0] = '\0';
	name = SvPVbyte(namesv, nlen);
	if (memchr(name, '\0', nlen) != NULL) {
		/* Refuse rather than fetch a truncated name. */
		EXTEND(SP, 3);
		mPUSHu(0);
		mPUSHi(-1);
		mPUSHp("bad secret name", 15);
		XSRETURN(3);
	}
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
_with_bytes(ptr, code, owner)
	UV ptr
	SV *code
	SV *owner
    PREINIT:
	struct cb_ctx c;
	int rc;
    CODE:
#ifdef MULTIPLICITY
	c.perl = aTHX;
#endif
	c.code = code;
	c.ret = NULL;
	c.err = NULL;
	c.called = 0;
	c.jump = 0;
	/* Our own reference to the secret object for the whole call. An exit
	 * in the callback unwinds every Perl scope, which would otherwise drop
	 * the last reference and run DESTROY (and vault_secret_free, on the
	 * lock this thread holds) inside the callback. */
	SvREFCNT_inc_simple_void_NN(owner);
	rc = vault_with_bytes(INT2PTR(vault_secret *, ptr), call_cb, &c);
	if (c.jump != 0) {
		/* exit or another non-local exit in the callback: the library
		 * has let go of the bytes, so resume it now. The reference to
		 * OWNER is left for global destruction to drop: running DESTROY
		 * here, with Perl's stacks already unwound, isn't safe. */
		if (c.ret != NULL)
			SvREFCNT_dec(c.ret);
		if (c.err != NULL)
			SvREFCNT_dec(c.err);
		JMPENV_JUMP(c.jump);
	}
	SvREFCNT_dec(owner);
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
