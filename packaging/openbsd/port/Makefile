# security/openvault. Built and installed on OpenBSD 8.0 from a local
# distfile (packaging/openbsd/README.md). For a release:
#   1. Tag it; set V below.
#   2. make makesum
#   3. make modcargo-gen-crates > crates.inc (keep only the
#      MODCARGO_CRATES lines), add '.include "crates.inc"' before
#      bsd.port.mk, then make makesum again.
#   4. make test; make package; make port-lib-depends-check
#   5. make update-plist, then check pkg/PLIST against the one here.
# The _vaultd uid/gid is 906, as in the installed 0.0.1 packages, so an
# upgrade keeps the user that owns the data directory. It is local (our
# infrastructure/db/user.list), not reserved upstream.

COMMENT =	on-prem post-quantum secrets vault (server and tools)

V =		0.0.2
DIST_TUPLE =	github danjboyd openvault v${V} .
PKGNAME =	openvault-${V}
CATEGORIES =	security

HOMEPAGE =	https://github.com/danjboyd/openvault
MAINTAINER =	OpenVault <noreply@openvault.invalid>

# ISC
PERMIT_PACKAGE =	Yes

WANTLIB +=	${MODCARGO_WANTLIB} c c++abi pthread

MODULES =	devel/cargo
BUILD_DEPENDS =	devel/cmake/core devel/ninja lang/go
# aws-lc-sys builds with cmake, ninja and go (spec decision 2).
RUN_DEPENDS =	net/curl
# openvault-backup-upload sends bundles with curl (N63).

CONFIGURE_STYLE =	cargo
SEPARATE_BUILD =	Yes

MODCARGO_INSTALL =	No
MODCARGO_BUILD_ARGS =	-p openvault-vaultd -p openvault-vaultctl

do-install:
	${INSTALL_PROGRAM} ${MODCARGO_TARGET_DIR}/release/vaultd \
	    ${MODCARGO_TARGET_DIR}/release/vault-collect ${PREFIX}/sbin
	${INSTALL_PROGRAM} ${MODCARGO_TARGET_DIR}/release/vaultctl ${PREFIX}/bin
	${INSTALL_SCRIPT} ${WRKSRC}/packaging/backup-upload.sh \
	    ${PREFIX}/sbin/openvault-backup-upload
.for m in vaultd.8 vault-collect.8 vaultctl.8 policy.conf.5
	${INSTALL_MAN} ${WRKSRC}/docs/man/${m} ${PREFIX}/man/man${m:E}
.endfor
	${INSTALL_DATA_DIR} ${PREFIX}/share/openvault/runbooks
	${INSTALL_DATA} ${WRKSRC}/docs/runbooks/*.md ${PREFIX}/share/openvault/runbooks

.include <bsd.port.mk>
