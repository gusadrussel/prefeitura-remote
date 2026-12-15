#ifndef VYNTRA_BUNDLE_GUARD_H
#define VYNTRA_BUNDLE_GUARD_H
#include <windows.h>
#include <stddef.h>

/* A verified build must embed this table and certificate pin in its own
 * independently authenticated image. Never obtain them from the bundle or an
 * untrusted client. This module performs no process creation. */
typedef struct { const wchar_t *path; unsigned char sha256[32]; } VyntraBundleFile;
/* Must be zero-initialized. Keep it open through every use of the bundle. */
typedef struct { HANDLE *handles; size_t count; } VyntraBundleGuard;
int vyntra_bundle_table_valid(const VyntraBundleFile *files, size_t count);
int vyntra_guard_installed_bundle(VyntraBundleGuard *guard, const VyntraBundleFile *files,
                                  size_t count, const unsigned char signer_sha256[32]);
void vyntra_release_bundle(VyntraBundleGuard *guard);
#endif
