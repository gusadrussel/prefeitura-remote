#ifndef VYNTRA_AUTHENTICODE_H
#define VYNTRA_AUTHENTICODE_H
#include <windows.h>

/* The file must already be opened without write/delete sharing and remain open
 * through use. The digest pins the DER-encoded signing certificate, not a
 * caller-selected trusted publisher. This does not validate the caller itself,
 * any parent directories or the other files loaded by a process. */
int vyntra_verify_pinned_authenticode(HANDLE file, const wchar_t *path,
                                      const unsigned char cert_sha256[32]);
#endif
