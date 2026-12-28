// SPDX-License-Identifier: GPL-3.0-or-later
// Adapted from vphone-cli's VPhoneGuestComponents/LaunchHook/BootRoot.h (MIT License).
#pragma once

#include <fcntl.h>
#include <limits.h>
#include <os/lock.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <xpc/xpc.h>

// idroid-daemon installs RootHide under this fixed name (valid RootHide XOR checksum 0C).
#define IDROID_ROOTHIDE_ROOT "/private/var/containers/Bundle/Application/.jbroot-000114514191980C"
#define IDROID_ROOTLESS_ROOT "/var/jb"
#define IDROID_BOOTSTRAP_RECORD "/private/var/db/idroid/bootstrap.plist"

// libxpc exports this without declaring it in the SDK.
extern xpc_object_t xpc_create_from_plist(const void *data, size_t length);

// The root of the layout idroid-daemon recorded, or NULL without a usable record.
static const char *idroidRecordedBootRoot(const char *record, const char *rootless, const char *roothide) {
    char data[4096];
    int fd = open(record, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return NULL;
    ssize_t length = read(fd, data, sizeof(data));
    close(fd);
    if (length <= 0 || (size_t)length == sizeof(data))
        return NULL;
    xpc_object_t plist = xpc_create_from_plist(data, (size_t)length);
    if (!plist)
        return NULL;
    const char *root = NULL;
    // A tombstone (`installed` false) is no record even if it keeps a layout.
    if (xpc_get_type(plist) == XPC_TYPE_DICTIONARY &&
        xpc_dictionary_get_value(plist, "installed") != XPC_BOOL_FALSE) {
        const char *layout = xpc_dictionary_get_string(plist, "layout");
        if (layout && strcmp(layout, "rootless") == 0)
            root = rootless;
        else if (layout && strcmp(layout, "roothide") == 0)
            root = roothide;
    }
    xpc_release(plist);
    return root;
}

static int idroidResolveBootRoot(const char *candidate, char root[PATH_MAX]) {
    char library[PATH_MAX];
    struct stat info;
    snprintf(library, sizeof(library), "%s/usr/lib", candidate);
    return stat(library, &info) == 0 && S_ISDIR(info.st_mode) && realpath(candidate, root);
}

// A guest may hold both roots, so the record decides. Without one, a root is
// chosen only when there is no other directory it could be.
static int idroidFindBootRoot(const char *record, const char *rootless, const char *roothide,
                              char root[PATH_MAX], int *fromRecord) {
    const char *recorded = idroidRecordedBootRoot(record, rootless, roothide);
    if (fromRecord)
        *fromRecord = recorded != NULL;
    if (recorded) {
        if (idroidResolveBootRoot(recorded, root))
            return 1;
    } else {
        char other[PATH_MAX];
        int hasRootless = idroidResolveBootRoot(rootless, root);
        if (!idroidResolveBootRoot(roothide, other)) {
            if (hasRootless)
                return 1;
        } else if (!hasRootless || strcmp(root, other) == 0) {
            strlcpy(root, other, PATH_MAX);
            return 1;
        }
    }
    root[0] = '\0';
    return 0;
}

static os_unfair_lock idroidBootRootLock = OS_UNFAIR_LOCK_INIT;
static struct {
    int valid;
    char record[PATH_MAX];
    struct stat identity;
    char root[PATH_MAX];
    char logged[PATH_MAX];
} idroidBootRootState;

static int idroidSameRecord(const struct stat *left, const struct stat *right) {
    return left->st_dev == right->st_dev && left->st_ino == right->st_ino &&
           left->st_size == right->st_size &&
           left->st_mtimespec.tv_sec == right->st_mtimespec.tv_sec &&
           left->st_mtimespec.tv_nsec == right->st_mtimespec.tv_nsec;
}

// Cached bootstrap root lookup; reloads automatically when bootstrap.plist changes.
static int idroidCurrentBootRoot(const char *record, const char *rootless, const char *roothide,
                                 char root[PATH_MAX], int *isNew) {
    struct stat identity, library;
    char probe[PATH_MAX];
    int cached = 0;
    int haveRecord = stat(record, &identity) == 0 && S_ISREG(identity.st_mode);
    if (haveRecord) {
        os_unfair_lock_lock(&idroidBootRootLock);
        if (idroidBootRootState.valid && strcmp(idroidBootRootState.record, record) == 0 &&
            idroidSameRecord(&idroidBootRootState.identity, &identity)) {
            strlcpy(root, idroidBootRootState.root, PATH_MAX);
            cached = 1;
        }
        os_unfair_lock_unlock(&idroidBootRootLock);
        if (cached) {
            snprintf(probe, sizeof(probe), "%s/usr/lib", root);
            cached = stat(probe, &library) == 0 && S_ISDIR(library.st_mode);
        }
    }
    int fromRecord = 0;
    int found = cached || idroidFindBootRoot(record, rootless, roothide, root, &fromRecord);
    os_unfair_lock_lock(&idroidBootRootLock);
    if (!cached) {
        idroidBootRootState.valid = haveRecord && found && fromRecord;
        if (idroidBootRootState.valid) {
            strlcpy(idroidBootRootState.record, record, sizeof(idroidBootRootState.record));
            idroidBootRootState.identity = identity;
            strlcpy(idroidBootRootState.root, root, sizeof(idroidBootRootState.root));
        }
    }
    if (isNew)
        *isNew = found && strcmp(root, idroidBootRootState.logged) != 0;
    if (found)
        strlcpy(idroidBootRootState.logged, root, sizeof(idroidBootRootState.logged));
    os_unfair_lock_unlock(&idroidBootRootLock);
    return found;
}

static int idroidIsBootstrapProgram(const char *path, const char *root) {
    if (!path)
        return 0;
    if (root[0] && strcmp(root, IDROID_ROOTHIDE_ROOT) != 0 && strncmp(path, "/var/jb/", 8) == 0)
        return 1;
    if (strncmp(root, "/private/var/", 13) == 0 && strncmp(path, "/var/", 5) == 0)
        root += 8;
    size_t length = strlen(root);
    return length && strncmp(path, root, length) == 0 && path[length] == '/';
}
