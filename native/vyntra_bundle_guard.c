#include "vyntra_bundle_guard.h"
#include "vyntra_acl.h"
#include "vyntra_file_guard.h"
#include "vyntra_authenticode.h"
#include <shlobj.h>

#define LIMIT 4096
#define MAX_HANDLES (LIMIT * 2 + 40)

static size_t length(const wchar_t *s) { size_t n = 0; while (s && s[n]) ++n; return n; }
static int equal(const wchar_t *a, const wchar_t *b)
{ return CompareStringOrdinal(a, -1, b, -1, TRUE) == CSTR_EQUAL; }
static int equal_part(const wchar_t *a, size_t n, const wchar_t *b, size_t m)
{ return n == m && CompareStringOrdinal(a, (int)n, b, (int)m, TRUE) == CSTR_EQUAL; }
static int identical_part(const wchar_t *a, const wchar_t *b, size_t n)
{ for (size_t i = 0; i < n; ++i) if (a[i] != b[i]) return 0; return 1; }
static int append(wchar_t *dst, const wchar_t *src)
{
    size_t n = length(dst), m = length(src);
    if (n + m >= MAX_PATH) return 0;
    for (size_t i = 0; i <= m; ++i) dst[n+i] = src[i];
    return 1;
}

static int valid_component(const wchar_t *name, size_t n)
{
    size_t stem = 0;
    const wchar_t *reserved[] = {L"CON", L"PRN", L"AUX", L"NUL", L"CONIN$", L"CONOUT$"};
    if (!n || n > 200 || name[n-1] == L'.' || name[n-1] == L' ') return 0;
    for (size_t i = 0; i < n; ++i) {
        wchar_t c = name[i];
        if (c < 32 || c > 126 || c == L'/' || c == L'\\' || c == L':' || c == L'<' || c == L'>' ||
            c == L'"' || c == L'|' || c == L'?' || c == L'*') return 0;
    }
    while (stem < n && name[stem] != L'.') ++stem;
    while (stem && name[stem-1] == L' ') --stem;
    for (size_t i = 0; i < sizeof(reserved)/sizeof(reserved[0]); ++i)
        if (equal_part(name, stem, reserved[i], length(reserved[i]))) return 0;
    if (stem == 4 && (equal_part(name, 3, L"COM", 3) || equal_part(name, 3, L"LPT", 3)) &&
        name[3] >= L'1' && name[3] <= L'9') return 0;
    return 1;
}

static int valid_relative(const wchar_t *value)
{
    size_t start = 0, n = length(value), depth = 0;
    if (!n || n >= MAX_PATH - 1) return 0;
    for (size_t i = 0; i <= n; ++i) {
        if (value[i] == L'\\' || value[i] == 0) {
            if (!valid_component(value + start, i - start) || ++depth > 32) return 0;
            start = i + 1;
        }
    }
    return 1;
}

int vyntra_bundle_table_valid(const VyntraBundleFile *files, size_t count)
{
    int helper = 0;
    if (!files || !count || count > LIMIT) return 0;
    for (size_t i = 0; i < count; ++i) {
        if (!valid_relative(files[i].path)) return 0;
        if (equal(files[i].path, L"VyntraUpdater.exe")) ++helper;
        for (size_t j = 0; j < i; ++j) {
            size_t a = length(files[i].path), b = length(files[j].path);
            size_t min = a < b ? a : b;
            if (equal_part(files[i].path, min, files[j].path, min) &&
                (a == b || (a < b ? files[j].path[a] : files[i].path[b]) == L'\\')) return 0;
            for (size_t k = 0; k < min; ++k) {
                if (files[i].path[k] == L'\\' && files[j].path[k] == L'\\' &&
                    equal_part(files[i].path, k, files[j].path, k) &&
                    !identical_part(files[i].path, files[j].path, k)) return 0;
            }
        }
    }
    return helper == 1;
}

void vyntra_release_bundle(VyntraBundleGuard *guard)
{
    if (!guard || !guard->handles) return;
    while (guard->count) CloseHandle(guard->handles[--guard->count]);
    HeapFree(GetProcessHeap(), 0, guard->handles);
    guard->handles = NULL;
}

static int hold(VyntraBundleGuard *guard, HANDLE handle)
{
    if (handle == INVALID_HANDLE_VALUE || !handle) return 0;
    if (guard->count == MAX_HANDLES) { CloseHandle(handle); return 0; }
    guard->handles[guard->count++] = handle;
    return 1;
}

typedef struct {
    VyntraBundleGuard *guard;
    const VyntraBundleFile *files;
    const unsigned char *signer;
    unsigned char *found;
    size_t count, visited;
    int helper_checked;
} Walk;

static int walk(Walk *state, const wchar_t *base, const wchar_t *relative, unsigned depth)
{
    wchar_t query[MAX_PATH];
    WIN32_FIND_DATAW data;
    HANDLE find;
    int good = 0;
    query[0] = 0;
    if (depth > 32 || !append(query, base) || !append(query, L"\\*")) return 0;
    find = FindFirstFileW(query, &data);
    if (find == INVALID_HANDLE_VALUE) return 0;
    do {
        wchar_t current[MAX_PATH], rel[MAX_PATH];
        size_t index = state->count, n;
        int has_child = 0;
        HANDLE pinned;
        current[0] = 0; rel[0] = 0;
        if (equal(data.cFileName, L".") || equal(data.cFileName, L"..")) continue;
        if (++state->visited > LIMIT * 2 || !valid_component(data.cFileName, length(data.cFileName)) ||
            (data.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) goto done;
        if (!append(current, base) || !append(current, L"\\") || !append(current, data.cFileName) ||
            !append(rel, relative) || (*relative && !append(rel, L"\\")) || !append(rel, data.cFileName)) goto done;
        n = length(rel);
        for (size_t i = 0; i < state->count; ++i) {
            size_t m = length(state->files[i].path);
            if (equal(rel, state->files[i].path)) index = i;
            if (m > n && state->files[i].path[n] == L'\\' && equal_part(rel, n, state->files[i].path, n)) has_child = 1;
        }
        if (data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            if (!has_child || index != state->count || !hold(state->guard, vyntra_open_guarded_directory(current, 0)) ||
                !walk(state, current, rel, depth + 1)) goto done;
        } else {
            if (has_child || index == state->count || state->found[index]) goto done;
            pinned = vyntra_open_pinned_file(current, state->files[index].sha256);
            if (!hold(state->guard, pinned)) goto done;
            if (!vyntra_validate_file_acl(pinned, 0, 0)) goto done;
            if (equal(rel, L"VyntraUpdater.exe")) {
                if (!vyntra_verify_pinned_authenticode(pinned, current, state->signer)) goto done;
                state->helper_checked = 1;
            }
            state->found[index] = 1;
        }
    } while (FindNextFileW(find, &data));
    good = GetLastError() == ERROR_NO_MORE_FILES;
done:
    FindClose(find);
    return good;
}

int vyntra_guard_installed_bundle(VyntraBundleGuard *guard, const VyntraBundleFile *files,
                                  size_t count, const unsigned char signer_sha256[32])
{
    wchar_t program[MAX_PATH], parent[MAX_PATH], bundle[MAX_PATH];
    Walk state;
    int good = 0;
    program[0] = 0; parent[0] = 0; bundle[0] = 0;
    if (!guard || guard->handles || !signer_sha256 || !vyntra_bundle_table_valid(files, count)) return 0;
    guard->handles = NULL; guard->count = 0;
    if (SHGetFolderPathW(NULL, CSIDL_PROGRAM_FILES, NULL, SHGFP_TYPE_CURRENT, program) != S_OK ||
        length(program) < 4 || program[1] != L':' || program[2] != L'\\') return 0;
    guard->handles = (HANDLE *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, MAX_HANDLES * sizeof(HANDLE));
    if (!guard->handles) return 0;
    parent[0] = program[0]; parent[1] = L':'; parent[2] = L'\\'; parent[3] = 0;
    if (!hold(guard, vyntra_open_guarded_directory(parent, 1))) goto done;
    for (size_t i = 3, start = 3, n = length(program); i <= n; ++i) {
        if (program[i] == L'\\' || program[i] == 0) {
            wchar_t component[MAX_PATH];
            if (i == start || i - start >= MAX_PATH) goto done;
            for (size_t j = 0; j < i - start; ++j) component[j] = program[start+j];
            component[i-start] = 0;
            if ((length(parent) > 3 && !append(parent, L"\\")) || !append(parent, component) ||
                !hold(guard, vyntra_open_guarded_directory(parent, program[i] != 0))) goto done;
            start = i + 1;
        }
    }
    if (!append(bundle, program) || !append(bundle, L"\\PrefeituraRemoteManaged") ||
        !hold(guard, vyntra_open_guarded_directory(bundle, 0)) || !append(bundle, L"\\VyntraUpdater") ||
        !hold(guard, vyntra_open_guarded_directory(bundle, 0))) goto done;
    state.guard = guard; state.files = files; state.signer = signer_sha256; state.count = count;
    state.visited = 0; state.helper_checked = 0;
    state.found = (unsigned char *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, count);
    if (!state.found) goto done;
    good = walk(&state, bundle, L"", 0) && state.helper_checked;
    for (size_t i = 0; i < count; ++i) if (!state.found[i]) good = 0;
    HeapFree(GetProcessHeap(), 0, state.found);
done:
    if (!good) vyntra_release_bundle(guard);
    return good;
}
