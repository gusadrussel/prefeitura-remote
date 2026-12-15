#ifndef VYNTRA_FILE_GUARD_H
#define VYNTRA_FILE_GUARD_H

#include <windows.h>

/* A pinned file is NOT an authorization decision. The caller must establish
 * a trusted expected digest and verify the file and ancestor ACLs before use.
 * The returned handle denies write and delete sharing until it is closed. */
HANDLE vyntra_open_pinned_file(const wchar_t *path, const unsigned char expected_sha256[32]);

#endif
