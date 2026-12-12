# security/openvault: SKELETON, NOT YET BUILT in a ports tree (M9).
# To finish it on an OpenBSD box with /usr/ports:
#   1. Tag a release; set V and the GH_TAGNAME below.
#   2. make makesum
#   3. make modcargo-gen-crates > crates.inc; add ".include "crates.inc""
#      and make makesum again.
#   4. make test; make package; make port-lib-depends-check
#   5. make update-plist, then check pkg/PLIST against the one here.

COMMENT =	on-prem post-quantum secrets vault (server and tools)

V =		0.0.1
DIST_TUPLE =	github danjboyd openvault v${V} .
PKGNAME =	openvault-${V}
CATEGORIES =	security

HOMEPAGE =	https://github.com/danjboyd/openvault
MAINTAINER =	OpenVault <noreply@openvault.invalid>

# ISC
PERMIT_PACKAGE =	Yes

WANTLIB +=	${MODCARGO_WANTLIB} c c++abi m pthread

MODULES =	devel/cargo
BUILD_DEPENDS =	devel/cmake devel/ninja lang/go
# aws-lc-sys builds with cmake, ninja and go (spec decision 2).

CONFIGURE_STYLE =	cargo
SEPARATE_BUILD =	Yes

MODCARGO_INSTALL =	No
MODCARGO_BUILD_ARGS =	-p openvault-vaultd -p openvault-vaultctl

do-install:
	${INSTALL_PROGRAM} ${MODCARGO_TARGET_DIR}/release/vaultd \
	    ${MODCARGO_TARGET_DIR}/release/vault-collect ${PREFIX}/sbin
	${INSTALL_PROGRAM} ${MODCARGO_TARGET_DIR}/release/vaultctl ${PREFIX}/bin
	.for m in vaultd.8 vault-collect.8 vaultctl.8 policy.conf.5
	${INSTALL_MAN} ${WRKSRC}/docs/man/${m} ${PREFIX}/man/man${m:E}
	.endfor
	${INSTALL_DATA_DIR} ${PREFIX}/share/openvault/runbooks
	${INSTALL_DATA} ${WRKSRC}/docs/runbooks/*.md ${PREFIX}/share/openvault/runbooks

.include <bsd.port.mk>
