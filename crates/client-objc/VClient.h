/*
 * VClient: Objective-C over libvaultclient (spec § Client libraries,
 * Objective-C; docs/m4-plan.md step 3). ISC license.
 *
 * The secret's bytes stay in the library's locked, wipe-on-release memory.
 * They are lent to a block by -withBytes:; nothing converts them to an
 * NSString or NSData except -exposeAsStringUnsafe.
 */
#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/* NSError domain. The code is the protocol's error code when positive
 * (2 denied, 3 not found, 4 sealed, 5 host revoked, 6 vault unavailable,
 * 7 internal), and -1 for anything else. */
extern NSString *const VClientErrorDomain;

@class VSecret;

@interface VClient : NSObject
/* Fetch NAME; nil and *error on failure. Never an empty secret. */
+ (nullable VSecret *)fetch:(NSString *)name error:(NSError **)error;
/* Fetch on a background queue (libdispatch); COMPLETION runs there. */
+ (void)fetch:(NSString *)name
   completion:(void (^)(VSecret *_Nullable secret, NSError *_Nullable error))completion;
@end

/* No NSCopying, NSCoding or NSSecureCoding: -copy raises, and an archiver
 * gets nil in place of the secret. -description and -debugDescription are
 * redacted. */
@interface VSecret : NSObject
- (instancetype)init NS_UNAVAILABLE;
+ (instancetype)new NS_UNAVAILABLE;

/* Both return @"<VSecret: redacted>". */
- (NSString *)description;
- (NSString *)debugDescription;

/* Call BLOCK with the bytes; they are valid only during the call. Returns
 * NO without calling BLOCK if the secret was wiped or was fetched by
 * another process (fork). An Objective-C exception thrown by BLOCK
 * propagates once the library has let go of the bytes; a C++ exception
 * (Objective-C++) aborts the process. Calling -withBytes: (or
 * -exposeAsStringUnsafe) on the same secret from inside BLOCK raises
 * NSInternalInconsistencyException. */
- (BOOL)withBytes:(void (NS_NOESCAPE ^)(const uint8_t *bytes, size_t len))block;

/* Wipe and release now; from inside -withBytes:, when it returns. Safe to
 * call more than once. -dealloc does the same, but waiting for it is an
 * anti-pattern. */
- (void)wipe;

/* The secret as an NSString (UTF-8), for an API that insists on one.
 * THIS LEAVES AN UNWIPEABLE COPY in ordinary memory: NSString is
 * immutable and is freed without being wiped. Prefer -withBytes:. nil if
 * the secret is wiped or not UTF-8. */
- (nullable NSString *)exposeAsStringUnsafe;
@end

NS_ASSUME_NONNULL_END
