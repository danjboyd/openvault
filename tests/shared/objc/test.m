/*
 * Objective-C runner of the M4 shared client suite (docs/m4-plan.md):
 * every case in tests/shared/cases.txt, the leak rules, fork and (Linux)
 * the memory scan. Plain test executable (the plan's fallback to XCTest):
 * prints "ok N - ..." / "not ok N - ..." and exits non-zero on failure.
 */
#import <Foundation/Foundation.h>
#import "VClient.h"

#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
#ifdef OV_HAVE_SCAN
#include "scan.h"
#endif

static int n, failed;

static void
check(BOOL ok, NSString *what)
{
	n++;
	if (!ok)
		failed++;
	printf("%sok %d - %s\n", ok ? "" : "not ", n, [what UTF8String]);
}

static NSData *
unhex(NSString *h)
{
	NSMutableData *d = [NSMutableData dataWithCapacity:[h length] / 2];
	const char *p = [h UTF8String];
	unsigned int b;
	size_t i;

	for (i = 0; p[i] != '\0' && p[i + 1] != '\0'; i += 2) {
		uint8_t v;
		sscanf(p + i, "%2x", &b);
		v = (uint8_t)b;
		[d appendBytes:&v length:1];
	}
	return d;
}

int
main(void)
{
	@autoreleasepool {
		NSString *path = [[[NSProcessInfo processInfo] environment]
		    objectForKey:@"OPENVAULT_CASES"];
		NSString *text = [NSString stringWithContentsOfFile:path
		    encoding:NSUTF8StringEncoding error:NULL];
		NSData *inv = nil;
		int ncases = 0;

		/* Shared cases. */
		for (NSString *line in [text componentsSeparatedByString:@"\n"]) {
			NSString *t = [line stringByTrimmingCharactersInSet:
			    [NSCharacterSet whitespaceCharacterSet]];
			if ([t length] == 0 || [t hasPrefix:@"#"])
				continue;
			NSRange tab = [line rangeOfString:@"\t"];
			NSString *name = [line substringToIndex:tab.location];
			if ([name isEqualToString:@"\"\""])
				name = @"";
			NSArray *f = [[[line substringFromIndex:tab.location + 1]
			    componentsSeparatedByCharactersInSet:
			    [NSCharacterSet whitespaceCharacterSet]]
			    filteredArrayUsingPredicate:
			    [NSPredicate predicateWithFormat:@"length > 0"]];
			NSString *kind = f[0];
			NSError *e = nil;
			ncases++;
			if ([kind hasPrefix:@"ok"]) {
				NSData *want;
				BOOL inverted = [kind isEqualToString:@"ok-inverted"];
				if (inverted) {
					want = unhex(f[1]);
					if ([name isEqualToString:@"scan/marker"])
						inv = want;
				} else if ([f[1] isEqualToString:@"repeat"]) {
					NSData *b = unhex(f[2]);
					NSMutableData *m = [NSMutableData data];
					for (int i = 0; i < [f[3] intValue]; i++)
						[m appendData:b];
					want = m;
				} else
					want = unhex(f[1]);
				VSecret *s = [VClient fetch:name error:&e];
				__block BOOL same = NO;
				BOOL ran = [s withBytes:^(const uint8_t *p, size_t len) {
					const uint8_t *w = [want bytes];
					size_t i;
					if (len != [want length])
						return;
					for (i = 0; i < len; i++)
						if ((inverted ? (uint8_t)~p[i] : p[i]) != w[i])
							return;
					same = YES;
				}];
				[s wipe];
				check(s != nil && ran && same,
				    [NSString stringWithFormat:@"case %@", name]);
			} else {
				VSecret *s = [VClient fetch:name error:&e];
				NSInteger want = [kind isEqualToString:@"refused"] ?
				    [f[1] integerValue] : -1;
				check(s == nil && e != nil && [e code] == want,
				    [NSString stringWithFormat:@"case '%@' fails with %ld",
				    name, (long)want]);
			}
		}
		check(ncases >= 20, @"cases file read");

		/* Leak rules. */
		VSecret *s = [VClient fetch:@"app/simple" error:NULL];
		NSString *d1 = [s description], *d2 = [s debugDescription];
		NSString *d3 = [NSString stringWithFormat:@"%@", s];
		check([d1 rangeOfString:@"hunter2"].location == NSNotFound &&
		    [d2 rangeOfString:@"hunter2"].location == NSNotFound &&
		    [d3 rangeOfString:@"redacted"].location != NSNotFound,
		    @"descriptions redacted");
		check(![s conformsToProtocol:@protocol(NSCopying)] &&
		    ![s conformsToProtocol:@protocol(NSCoding)], @"no NSCopying/NSCoding");
		BOOL threw = NO;
		@try { (void)[s copy]; } @catch (id x) { threw = YES; }
		check(threw, @"copy raises");
		NSData *a = [NSKeyedArchiver archivedDataWithRootObject:@[s]];
		NSArray *back = nil;
		@try {
			back = a ? [NSKeyedUnarchiver unarchiveObjectWithData:a] : nil;
		} @catch (id x) {
			back = nil;	/* GNUstep refuses the nil we archived */
		}
		NSData *needle = [@"hunter2" dataUsingEncoding:NSUTF8StringEncoding];
		check(a == nil || ([a rangeOfData:needle options:0
		    range:NSMakeRange(0, [a length])].location == NSNotFound &&
		    ![[back firstObject] isKindOfClass:[VSecret class]]),
		    @"archive never holds the secret");

		threw = NO;
		@try {
			[s withBytes:^(const uint8_t *p, size_t len) {
				[NSException raise:@"Boom" format:@"in block"];
			}];
		} @catch (NSException *x) { threw = [[x name] isEqualToString:@"Boom"]; }
		check(threw, @"exception in the block propagates");
		check([[s exposeAsStringUnsafe] isEqualToString:@"hunter2"],
		    @"escape hatch, still usable after the exception");

		threw = NO;
		@try {
			[s withBytes:^(const uint8_t *p, size_t len) {
				(void)[s exposeAsStringUnsafe];
			}];
		} @catch (NSException *x) {
			threw = [[x name] isEqualToString:NSInternalInconsistencyException];
		}
		check(threw, @"nested withBytes: raises instead of deadlocking");

		/* The block drops the last reference: the secret must outlive it. */
		{
			__block VSecret *only = [VClient fetch:@"app/simple" error:NULL];
			__block BOOL saw = NO;
			[only withBytes:^(const uint8_t *p, size_t len) {
				only = nil;
				saw = len == 7 && memcmp(p, "hunter2", 7) == 0;
			}];
			check(saw && only == nil, @"last reference dropped inside the block");
		}

		__block BOOL inside = NO;
		[s withBytes:^(const uint8_t *p, size_t len) {
			[s wipe];
			inside = len == 7 && memcmp(p, "hunter2", 7) == 0;
		}];
		check(inside, @"wipe inside the block waits for it");
		check(![s withBytes:^(const uint8_t *p, size_t len) {}],
		    @"withBytes after wipe returns NO");
		check([s exposeAsStringUnsafe] == nil, @"escape hatch after wipe is nil");
		[s wipe];

		/* Async fetch on a libdispatch queue. */
		dispatch_semaphore_t sem = dispatch_semaphore_create(0);
		__block BOOL asyncOK = NO;
		[VClient fetch:@"app/simple" completion:^(VSecret *as, NSError *ae) {
			asyncOK = [as withBytes:^(const uint8_t *p, size_t len) {}] && ae == nil;
			[as wipe];
			dispatch_semaphore_signal(sem);
		}];
		dispatch_semaphore_wait(sem, DISPATCH_TIME_FOREVER);
		check(asyncOK, @"fetch:completion: on a background queue");

		/* Fork: the child gets NO, never the bytes. */
		s = [VClient fetch:@"app/simple" error:NULL];
		pid_t pid = fork();
		if (pid == 0) {
			__block int called = 0;
			BOOL r = [s withBytes:^(const uint8_t *p, size_t len) { called = 1; }];
			_exit(r || called ? 1 : 0);
		}
		int st = 0;
		waitpid(pid, &st, 0);
		check(WIFEXITED(st) && WEXITSTATUS(st) == 0, @"forked child refused");
		check([s withBytes:^(const uint8_t *p, size_t len) {}], @"parent keeps its secret");
		[s wipe];

#ifdef OV_HAVE_SCAN
		/* Memory scan; INV is the marker inverted. */
		check(inv != nil && ov_scan([inv bytes], [inv length]) == 0,
		    @"marker absent before the fetch");
		s = [VClient fetch:@"scan/marker" error:NULL];
		__block long during = -1;
		[s withBytes:^(const uint8_t *p, size_t len) {
			during = ov_scan([inv bytes], [inv length]);
		}];
		check(during >= 1, @"scanner sees the locked buffer");
		[s wipe];
		check(ov_scan([inv bytes], [inv length]) == 0, @"marker gone after wipe");
		s = [VClient fetch:@"scan/marker" error:NULL];
		NSString *leak = [s exposeAsStringUnsafe];
		[s wipe];
		check(ov_scan([inv bytes], [inv length]) >= 1,
		    @"scanner finds the unsafe copy (control)");
		(void)leak;
#else
		(void)inv;	/* the scan is Linux-only */
#endif
		printf("1..%d\n", n);
	}
	return failed == 0 ? 0 : 1;
}
