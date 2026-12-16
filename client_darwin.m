#import <Foundation/Foundation.h>
#import <Security/Security.h>

int kms_prefers_chinese(void) {
    @autoreleasepool {
        for (NSString *tag in [NSLocale preferredLanguages]) {
            NSString *language = [[NSLocale componentsFromLocaleIdentifier:tag] objectForKey:NSLocaleLanguageCode];
            if ([language isEqualToString:@"zh"]) return 1;
            if ([language isEqualToString:@"en"]) return 0;
        }
        return 0;
    }
}

@protocol KMSAPI
- (void)ping:(void (^)(BOOL))reply;
- (void)send:(NSData *)data reply:(void (^)(NSData *))reply;
@end

// Pin the peer and complete a non-sensitive round trip before transferring
// any user input. A connection is scoped to exactly one CLI operation.
char *kms_send(const char *json) {
    @autoreleasepool {
        SecCodeRef me = NULL;
        CFDictionaryRef info = NULL;
        if (SecCodeCopySelf(kSecCSDefaultFlags, &me)) return NULL;
        OSStatus status = SecCodeCopySigningInformation(me, kSecCSSigningInformation, &info);
        CFRelease(me);
        if (status != errSecSuccess) return NULL;
        NSDictionary *signing = [(NSDictionary *)info autorelease];
        NSString *team = signing[(id)kSecCodeInfoTeamIdentifier];
        if (team.length != 10) return NULL;
        NSString *service = [NSString stringWithFormat:@"dev.machms.%@.kmsd", team];
        NSXPCConnection *link = [[NSXPCConnection alloc] initWithMachServiceName:[service stringByAppendingString:@".cli"] options:0];
        link.remoteObjectInterface = [NSXPCInterface interfaceWithProtocol:@protocol(KMSAPI)];
        [link setCodeSigningRequirement:[NSString stringWithFormat:
            @"anchor apple generic and certificate leaf[subject.OU] = \"%@\" and identifier \"%@\" and ! (entitlement[\"com.apple.security.get-task-allow\"] exists)", team, service]];
        [link resume];
        dispatch_semaphore_t done = dispatch_semaphore_create(0);
        __block BOOL valid = NO;
        // The copied XPC block owns the buffer even if the caller times out.
        NSMutableData *response = [NSMutableData data];
        id<KMSAPI> api = [link remoteObjectProxyWithErrorHandler:^(NSError *error) {
            dispatch_semaphore_signal(done);
        }];
        [api ping:^(BOOL ok) { valid = ok; dispatch_semaphore_signal(done); }];
        char *out = NULL;
        if (dispatch_semaphore_wait(done, dispatch_time(DISPATCH_TIME_NOW, 5*NSEC_PER_SEC)) == 0 && valid) {
            [api send:[NSData dataWithBytes:json length:strlen(json)] reply:^(NSData *value) {
                if (value.length) [response setData:value];
                dispatch_semaphore_signal(done);
            }];
            if (dispatch_semaphore_wait(done, dispatch_time(DISPATCH_TIME_NOW, 100*NSEC_PER_SEC)) == 0 && response.length) {
                out = strndup(response.bytes, response.length);
                [response resetBytesInRange:NSMakeRange(0, response.length)];
            }
        }
        [link invalidate];
        [link release];
        dispatch_release(done);
        return out;
    }
}
