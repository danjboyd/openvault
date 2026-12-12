# Objective-C client: VClient

`crates/client-objc/` wraps libvaultclient (the C ABI, vaultclient(3)) for
Objective-C with clang, libobjc2 and ARC. It's built and tested against
GNUstep; it uses nothing GNUstep-only, so it should build against Apple's
Foundation too (not yet tested: M7).

## Build

    cargo build --release -p openvault-client-ffi
    OPENVAULT_LIBDIR=$PWD/target/release sh crates/client-objc/build.sh out/

On Linux the library's SONAME is `libvaultclient.so.0`: from a cargo
build, add the link an install would make,
`ln -s libvaultclient.so target/release/libvaultclient.so.0`.

This makes `out/libvclient.so`. Link your program with `-fobjc-arc
-fblocks`, `gnustep-config --objc-flags --base-libs`, `-ldispatch` and
`-lvclient`.

## Use

```objc
#import "VClient.h"

NSError *err = nil;
VSecret *s = [VClient fetch:@"db/password" error:&err];
if (s == nil) {
	NSLog(@"vault: %@ (%ld)", [err localizedDescription], (long)[err code]);
	return;
}
[s withBytes:^(const uint8_t *p, size_t len) {
	db_connect(user, p, len);	/* copy nothing; p is valid only here */
}];
[s wipe];
```

- **`+fetch:error:`** returns a secret, or nil with an `NSError` in
  `VClientErrorDomain`. The code is the protocol's error code when it's
  positive (2 denied, 3 not found, 4 sealed, 5 host revoked, 6 vault
  unavailable, 7 internal), and -1 for a bad name or a broken agent.
- **`+fetch:completion:`** does the same on a background libdispatch
  queue and calls the block there.
- **`-withBytes:`** calls the block with the bytes. They live in locked
  memory that's left out of core dumps, zeroed in a forked child, and
  wiped on release. It returns NO without calling the block if the
  secret was wiped or was fetched by another process. An exception thrown
  by the block propagates once the library has let go of the bytes.
- **`-wipe`** wipes and frees now. Called from inside the block, or from
  another thread during it, it waits for the block to return. `-dealloc`
  also wipes, but wipe as soon as you're done.
- **`-exposeAsStringUnsafe`** returns an NSString for an API that insists
  on one. **This leaves a copy that can't be wiped**: NSString is
  immutable and is freed without being cleared, and the memory-scan test
  finds it. Use it only when there's no other way.

## What it refuses

- `-description` and `-debugDescription` (so `%@` and `NSLog`) print
  `<VSecret: redacted>`.
- `-copy` raises. An archiver (keyed, plain or Distributed Objects) gets
  nil in place of the secret, so an archive never holds it.
- `-init` and `+new` raise: only VClient makes secrets.

## Tests

`tools/m4-suite/run.sh` builds the library and runs
`tests/shared/objc/test.m`: every case in `tests/shared/cases.txt`
against the fake agent, plus the rules above, fork and (on Linux) a scan
of the process's memory for the secret before, during and after use.
