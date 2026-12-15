#include "vyntra_runtime_guard.h"
#include "vyntra_bundle_guard.h"
#include "vyntra_file_guard.h"
#include "vyntra_authenticode.h"
#include "vyntra_acl.h"
#include <windows.h>

#include "vyntra_compiled_bundle_table.h"

extern IMAGE_DOS_HEADER __ImageBase;

VYNTRA_EXPORT int vyntra_verify_update_bundle(void)
{
    VyntraBundleGuard guard = {0};
    int result = vyntra_guard_installed_bundle(
        &guard, vyntra_compiled_files, vyntra_compiled_files_count,
        vyntra_signer_cert_sha256);
    vyntra_release_bundle(&guard);
    return result;
}

VYNTRA_EXPORT int vyntra_verify_guard_image(void)
{
    wchar_t path[MAX_PATH];
    DWORD length = GetModuleFileNameW((HMODULE)&__ImageBase, path, MAX_PATH);
    HANDLE file;
    if (!length || length >= MAX_PATH) return 0;
    file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                       NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (file == INVALID_HANDLE_VALUE) return 0;
    if (!vyntra_validate_file_acl(file, 0, 0) ||
        !vyntra_verify_pinned_authenticode(file, path, vyntra_signer_cert_sha256)) {
        CloseHandle(file);
        return 0;
    }
    CloseHandle(file);
    return 1;
}
