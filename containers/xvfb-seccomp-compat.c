/*
 * Compatibility shim for Xorg's privilege-drop no-ops under a seccomp policy
 * that rejects same-UID setuid/setgid.
 *
 * Xorg's Popen()/System() helpers unconditionally call setgid(getgid()) and
 * setuid(getuid()) in the forked helper before exec'ing. OpenShell's native
 * runtime rejects those syscalls, so Xvfb cannot spawn xkbcomp and exits with
 * "XKB: Failed to compile keymap". When the requested ID already matches the
 * process's real/effective ID, the kernel syscall would be a no-op; report
 * success locally instead. Any actual ID change still goes through libc.
 */
#define _GNU_SOURCE

#include <dlfcn.h>
#include <errno.h>
#include <sys/types.h>
#include <unistd.h>

int setuid(uid_t uid)
{
    if (uid == getuid() && uid == geteuid())
        return 0;
    int (*real_setuid)(uid_t) = dlsym(RTLD_NEXT, "setuid");
    if (!real_setuid) {
        errno = ENOSYS;
        return -1;
    }
    return real_setuid(uid);
}

int setgid(gid_t gid)
{
    if (gid == getgid() && gid == getegid())
        return 0;
    int (*real_setgid)(gid_t) = dlsym(RTLD_NEXT, "setgid");
    if (!real_setgid) {
        errno = ENOSYS;
        return -1;
    }
    return real_setgid(gid);
}
