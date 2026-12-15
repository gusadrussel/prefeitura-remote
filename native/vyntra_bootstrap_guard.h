#ifndef VYNTRA_BOOTSTRAP_GUARD_H
#define VYNTRA_BOOTSTRAP_GUARD_H
#include <windows.h>
#include <stddef.h>

/* Call only from an independently trusted launcher. The expected file and
 * certificate hashes must be embedded in or provisioned to that launcher by
 * an authenticated mechanism. This guard does not establish its caller's
 * authenticity and never starts a process. Keep the returned handles open
 * throughout any subsequent use of the verified image. Initialize the guard
 * to zero before the first use and release it after success. */
typedef struct { HANDLE handles[40]; size_t count; } VyntraBootstrapGuard;
int vyntra_guard_bootstrap(VyntraBootstrapGuard *guard,
                           const unsigned char expected_sha256[32],
                           const unsigned char signer_cert_sha256[32]);
void vyntra_release_bootstrap(VyntraBootstrapGuard *guard);
#endif
