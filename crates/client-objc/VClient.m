/*
 * VClient: see VClient.h. Build with clang, libobjc2 and ARC (-fobjc-arc).
 */
#import "VClient.h"

#include <pthread.h>

#include "vaultclient.h"

NSString *const VClientErrorDomain = @"VClientErrorDomain";

@interface VSecret () {
	vault_secret	*_s;
	pthread_mutex_t	 _mu;
	unsigned	 _busy;
	BOOL		 _wipePending;
}
- (instancetype)initWithHandle:(vault_secret *)s;
@end

@implementation VClient

+ (VSecret *)fetch:(NSString *)name error:(NSError **)error
{
	vault_secret *s = NULL;
	char err[256] = "";
	int rc = vault_fetch([name UTF8String], &s, err, sizeof err);

	if (rc == 0 && s != NULL)
		return [[VSecret alloc] initWithHandle:s];
	if (error != NULL)
		*error = [NSError errorWithDomain:VClientErrorDomain
					     code:(rc > 0 ? rc : -1)
					 userInfo:@{NSLocalizedDescriptionKey:
					     [NSString stringWithUTF8String:err] ?: @"vault error"}];
	return nil;
}

+ (void)fetch:(NSString *)name
   completion:(void (^)(VSecret *, NSError *))completion
{
	NSString *n = [name copy];

	dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
		NSError *e = nil;
		VSecret *s = [VClient fetch:n error:&e];
		completion(s, e);
	});
}

@end

struct block_ctx {
	void		(^block)(const uint8_t *, size_t);
	id		 exception;
	BOOL		 called;
};

static void
call_block(const uint8_t *p, size_t len, void *vctx)
{
	struct block_ctx *c = vctx;

	c->called = YES;
	/* An Objective-C exception must not unwind through Rust frames:
	 * catch it here and rethrow after vault_with_bytes() returns. */
	@try {
		c->block(p, len);
	} @catch (id e) {
		c->exception = e;
	}
}

@implementation VSecret

/* Only VClient makes secrets (NS_UNAVAILABLE may expand to nothing). */
- (instancetype)init
{
	[self doesNotRecognizeSelector:_cmd];
	return nil;
}

+ (instancetype)new
{
	[self doesNotRecognizeSelector:_cmd];
	return nil;
}

- (instancetype)initWithHandle:(vault_secret *)s
{
	if ((self = [super init]) != nil) {
		_s = s;
		pthread_mutex_init(&_mu, NULL);
	}
	return self;
}

- (BOOL)withBytes:(void (NS_NOESCAPE ^)(const uint8_t *, size_t))block
{
	VSecret *keep = self;	/* retained for the whole call */
	struct block_ctx c = { block, nil, NO };
	vault_secret *s;
	int rc;

	pthread_mutex_lock(&_mu);
	s = _s;
	if (s == NULL || _wipePending) {
		pthread_mutex_unlock(&_mu);
		return NO;
	}
	_busy++;
	pthread_mutex_unlock(&_mu);

	rc = vault_with_bytes(s, call_block, &c);

	pthread_mutex_lock(&_mu);
	if (--_busy == 0 && _wipePending) {
		vault_secret_free(_s);
		_s = NULL;
		_wipePending = NO;
	}
	pthread_mutex_unlock(&_mu);
	(void)keep;
	if (c.exception != nil)
		@throw c.exception;
	return rc == 0 && c.called;
}

- (void)wipe
{
	pthread_mutex_lock(&_mu);
	if (_busy > 0) {
		_wipePending = YES;	/* the C library holds the lock: wait */
	} else if (_s != NULL) {
		vault_secret_free(_s);
		_s = NULL;
	}
	pthread_mutex_unlock(&_mu);
}

- (NSString *)exposeAsStringUnsafe
{
	__block NSString *str = nil;

	if (![self withBytes:^(const uint8_t *p, size_t len) {
		str = [[NSString alloc] initWithBytes:p length:len
					     encoding:NSUTF8StringEncoding];
	}])
		return nil;
	return str;
}

/* Archiving (keyed, plain or Distributed Objects) gets nil in place of
 * the secret, so an archive never holds it. No exception is thrown through
 * Foundation's archivers. */
- (id)replacementObjectForKeyedArchiver:(NSKeyedArchiver *)archiver
{
	return nil;
}

- (id)replacementObjectForCoder:(NSCoder *)coder
{
	return nil;
}

- (NSString *)description
{
	return @"<VSecret: redacted>";
}

- (NSString *)debugDescription
{
	return @"<VSecret: redacted>";
}

- (void)dealloc
{
	if (_s != NULL)
		vault_secret_free(_s);
	pthread_mutex_destroy(&_mu);
}

@end
