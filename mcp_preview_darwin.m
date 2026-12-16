#import <Foundation/Foundation.h>
#import <Security/Security.h>

// Match the GUI's verifiedHelper and verifiedProcess requirements. The team
// comes from this running CLI, never from an environment variable or the agent.
int mkms_verify_helper(const char *path, int python, int pid) {
    @autoreleasepool {
        SecCodeRef me = NULL;
        CFDictionaryRef info = NULL;
        if (SecCodeCopySelf(kSecCSDefaultFlags, &me)) return 0;
        OSStatus status = SecCodeCopySigningInformation(me, kSecCSSigningInformation, &info);
        CFRelease(me);
        if (status != errSecSuccess) return 0;
        NSDictionary *signing = [(NSDictionary *)info autorelease];
        NSString *team = signing[(id)kSecCodeInfoTeamIdentifier];
        if (team.length != 10) return 0;
        NSString *policy = [NSString stringWithFormat:
            @"anchor apple generic and certificate leaf[subject.OU] = \"%@\" and identifier \"dev.machms.%@.%@\" and ! (entitlement[\"com.apple.security.get-task-allow\"] exists)",
            team, team, python ? @"python" : @"proxy"];
        SecRequirementRef rule = NULL;
        if (SecRequirementCreateWithString((CFStringRef)policy, 0, &rule)) return 0;
        if (pid > 0) {
            SecCodeRef guest = NULL;
            NSDictionary *attributes = @{(id)kSecGuestAttributePid: @(pid)};
            status = SecCodeCopyGuestWithAttributes(NULL, (CFDictionaryRef)attributes, 0, &guest);
            if (status == errSecSuccess) {
                status = SecCodeCheckValidity(guest, 0, rule);
                CFRelease(guest);
            }
        } else {
            NSURL *url = [NSURL fileURLWithFileSystemRepresentation:path isDirectory:NO relativeToURL:nil];
            SecStaticCodeRef binary = NULL;
            status = SecStaticCodeCreateWithPath((CFURLRef)url, 0, &binary);
            if (status == errSecSuccess) {
                status = SecStaticCodeCheckValidity(binary, 0, rule);
                CFRelease(binary);
            }
        }
        CFRelease(rule);
        return status == errSecSuccess;
    }
}
