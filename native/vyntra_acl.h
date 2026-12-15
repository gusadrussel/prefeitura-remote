#ifndef VYNTRA_ACL_H
#define VYNTRA_ACL_H

#include <windows.h>

/* Conservative checks only. A launcher must independently authenticate its
 * own image, pin every ancestor and bundle component, and establish the trust
 * anchor before these functions can contribute to an authorization decision. */
int vyntra_validate_descriptor(PSECURITY_DESCRIPTOR descriptor, int ancestor);
int vyntra_validate_file_acl(HANDLE file, int ancestor, int expect_directory);
HANDLE vyntra_open_guarded_directory(const wchar_t *path, int ancestor);

#endif
