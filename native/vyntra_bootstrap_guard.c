#include "vyntra_bootstrap_guard.h"
#include "vyntra_acl.h"
#include "vyntra_file_guard.h"
#include "vyntra_authenticode.h"
#include <shlobj.h>

static size_t nlength(const wchar_t *s) { size_t n = 0; while (s[n]) ++n; return n; }
static int append(wchar_t *dst, const wchar_t *src)
{
    size_t n = nlength(dst), m = nlength(src);
    if (n + m >= MAX_PATH) return 0;
    for (size_t i = 0; i <= m; ++i) dst[n + i] = src[i];
    return 1;
}

void vyntra_release_bootstrap(VyntraBootstrapGuard *guard)
{
    if (!guard || guard->count > sizeof(guard->handles) / sizeof(guard->handles[0])) return;
    while (guard->count) CloseHandle(guard->handles[--guard->count]);
}

static int hold(VyntraBootstrapGuard *guard, HANDLE handle)
{
    if (!handle || handle == INVALID_HANDLE_VALUE) return 0;
    if (guard->count == sizeof(guard->handles) / sizeof(guard->handles[0])) {
        CloseHandle(handle);
        return 0;
    }
    guard->handles[guard->count++] = handle;
    return 1;
}

int vyntra_guard_bootstrap(VyntraBootstrapGuard *guard,
                           const unsigned char expected_sha256[32],
                           const unsigned char signer_cert_sha256[32])
{
    wchar_t program[MAX_PATH], path[MAX_PATH];
    HANDLE executable;
    int ok = 0;
    program[0] = 0; path[0] = 0;
    /* A live guard must be released by its owner, never overwritten. */
    if (!guard || guard->count || !expected_sha256 || !signer_cert_sha256) return 0;
    if (SHGetFolderPathW(NULL, CSIDL_PROGRAM_FILES, NULL, SHGFP_TYPE_CURRENT, program) != S_OK ||
        nlength(program) < 4 || program[1] != L':' || program[2] != L'\\') return 0;
    path[0] = program[0]; path[1] = L':'; path[2] = L'\\'; path[3] = 0;
    if (!hold(guard, vyntra_open_guarded_directory(path, 1))) goto done;
    for (size_t i = 3, start = 3, n = nlength(program); i <= n; ++i) {
        if (program[i] == L'\\' || program[i] == 0) {
            wchar_t component[MAX_PATH];
            if (i == start || i - start >= MAX_PATH) goto done;
            for (size_t j = 0; j < i - start; ++j) component[j] = program[start + j];
            component[i - start] = 0;
            if ((nlength(path) > 3 && !append(path, L"\\")) || !append(path, component) ||
                !hold(guard, vyntra_open_guarded_directory(path, program[i] != 0))) goto done;
            start = i + 1;
        }
    }
    if (!append(path, L"\\PrefeituraRemoteManaged") ||
        !hold(guard, vyntra_open_guarded_directory(path, 0)) ||
        !append(path, L"\\VyntraBootstrap.exe")) goto done;
    executable = vyntra_open_pinned_file(path, expected_sha256);
    if (!hold(guard, executable)) goto done;
    if (!vyntra_validate_file_acl(executable, 0, 0) ||
        !vyntra_verify_pinned_authenticode(executable, path, signer_cert_sha256)) goto done;
    ok = 1;
done:
    if (!ok) vyntra_release_bootstrap(guard);
    return ok;
}
