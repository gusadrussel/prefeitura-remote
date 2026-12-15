#ifndef VYNTRA_RUNTIME_GUARD_H
#define VYNTRA_RUNTIME_GUARD_H

#ifdef _WIN32
#define VYNTRA_EXPORT __declspec(dllexport)
#else
#define VYNTRA_EXPORT
#endif

/* These entry points are called before the SYSTEM worker mutates the install.
 * The table and signer pin are compiled into the DLL by the trusted build. */
VYNTRA_EXPORT int vyntra_verify_update_bundle(void);
VYNTRA_EXPORT int vyntra_verify_guard_image(void);

#endif
