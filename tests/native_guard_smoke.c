/* Integration smoke test for native file pinning; never launches the updater. */
#include "../native/vyntra_file_guard.h"
#include "../native/vyntra_authenticode.h"
#include "../native/vyntra_acl.h"
#include "../native/vyntra_bundle_guard.h"
#include "../native/vyntra_bootstrap_guard.h"
#include <sddl.h>
#ifdef VYNTRA_MINIMAL_CRT
#include <shellapi.h>
#endif

static int parse_hex(const wchar_t *value, unsigned char output[32])
{
    for (int i = 0; i < 64; ++i) {
        wchar_t ch = value[i];
        if (!ch || !((ch >= L'0' && ch <= L'9') || (ch >= L'a' && ch <= L'f'))) return 0;
        unsigned char nibble = (unsigned char)(ch <= L'9' ? ch - L'0' : ch - L'a' + 10);
        if ((i & 1) == 0) output[i / 2] = (unsigned char)(nibble << 4);
        else output[i / 2] |= nibble;
    }
    return value[64] == 0;
}

static int check_descriptor(const wchar_t *sddl, int ancestor, int expected)
{
    PSECURITY_DESCRIPTOR descriptor = NULL;
    int result;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &descriptor, NULL)) return 0;
    result = vyntra_validate_descriptor(descriptor, ancestor);
    LocalFree(descriptor);
    return result == expected;
}

int wmain(int argc, wchar_t **argv)
{
    static const unsigned char sha256_abc[32] = {
        0xba,0x78,0x16,0xbf,0x8f,0x01,0xcf,0xea,0x41,0x41,0x40,0xde,0x5d,0xae,0x22,0x23,
        0xb0,0x03,0x61,0xa3,0x96,0x17,0x7a,0x9c,0xb4,0x10,0xff,0x61,0xf2,0x00,0x15,0xad
    };
    static const unsigned char incorrect[32] = {0};
    static const VyntraBundleFile valid[] = {{L"VyntraUpdater.exe", {0}}, {L"_internal\\python.dll", {0}}};
    static const VyntraBundleFile duplicate[] = {{L"VyntraUpdater.exe", {0}}, {L"vyntraupDater.EXE", {0}}};
    static const VyntraBundleFile conflict[] = {{L"VyntraUpdater.exe", {0}}, {L"_internal", {0}}, {L"_internal\\x.dll", {0}}};
    static const VyntraBundleFile alias[] = {{L"VyntraUpdater.exe", {0}}, {L"_internal\\a.dll", {0}}, {L"_INTERNAL\\b.dll", {0}}};
    static const VyntraBundleFile traversal[] = {{L"VyntraUpdater.exe", {0}}, {L"..\\python.dll", {0}}};
    static const VyntraBundleFile reserved[] = {{L"VyntraUpdater.exe", {0}}, {L"NUL .txt", {0}}};
    VyntraBundleGuard empty = {NULL, 0};
    static VyntraBootstrapGuard bootstrap;
    HANDLE file, other;
    if (argc != 2 && argc != 5) return 2;
    if (vyntra_guard_bootstrap(&bootstrap, NULL, incorrect) || bootstrap.count != 0 ||
        vyntra_guard_bootstrap(&bootstrap, incorrect, NULL) || bootstrap.count != 0 ||
        vyntra_guard_bootstrap(&bootstrap, incorrect, incorrect) || bootstrap.count != 0) return 12;
    if (!vyntra_bundle_table_valid(valid, 2) || vyntra_bundle_table_valid(duplicate, 2) ||
        vyntra_bundle_table_valid(conflict, 3) || vyntra_bundle_table_valid(alias, 3) || vyntra_bundle_table_valid(traversal, 2) ||
        vyntra_bundle_table_valid(reserved, 2) ||
        vyntra_guard_installed_bundle(&empty, NULL, 0, incorrect) || empty.handles != NULL) return 11;
    if (!check_descriptor(L"O:SYD:(A;;FA;;;BA)(A;;FR;;;WD)", 0, 1) ||
        !check_descriptor(L"O:SYD:(A;;FA;;;WD)", 0, 0) ||
        !check_descriptor(L"O:SYD:(A;;0x00000002;;;WD)", 1, 1) ||
        !check_descriptor(L"O:SYD:(A;;0x00000040;;;WD)", 1, 0) ||
        !check_descriptor(L"O:SYD:(D;;FA;;;WD)", 0, 0) ||
        !check_descriptor(L"O:WDD:(A;;FR;;;WD)", 0, 0) ||
        !check_descriptor(L"O:SY", 0, 0)) return 9;
    file = vyntra_open_pinned_file(argv[1], sha256_abc);
    if (file == INVALID_HANDLE_VALUE) return 3;
    /* The fixture is created in the current user's temporary directory.
       Check its real on-disk owner and DACL through GetSecurityInfo, not only
       the synthetic descriptors tested above. A privileged/system temp root
       isn't an appropriate fixture and must fail this smoke test. */
    if (vyntra_validate_file_acl(file, 0, 0)) { CloseHandle(file); return 17; }
    if (vyntra_validate_file_acl(file, 0, 1)) { CloseHandle(file); return 10; }
    if (vyntra_verify_pinned_authenticode(file, argv[1], incorrect)) { CloseHandle(file); return 7; }
    other = CreateFileW(argv[1], GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                        NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (other != INVALID_HANDLE_VALUE) { CloseHandle(other); CloseHandle(file); return 4; }
    if (DeleteFileW(argv[1])) { CloseHandle(file); return 5; }
    other = vyntra_open_pinned_file(argv[1], incorrect);
    if (other != INVALID_HANDLE_VALUE) { CloseHandle(other); CloseHandle(file); return 6; }
    CloseHandle(file);
    if (argc == 5) {
        unsigned char digest[32], signer[32];
        if (!parse_hex(argv[3], digest) || !parse_hex(argv[4], signer)) return 13;
        file = vyntra_open_pinned_file(argv[2], digest);
        if (file == INVALID_HANDLE_VALUE) return 14;
        if (!vyntra_verify_pinned_authenticode(file, argv[2], signer)) { CloseHandle(file); return 15; }
        signer[0] ^= 1;
        if (vyntra_verify_pinned_authenticode(file, argv[2], signer)) { CloseHandle(file); return 16; }
        CloseHandle(file);
    }
    return 0;
}

#ifdef VYNTRA_MINIMAL_CRT
void mainCRTStartup(void)
{
    int argc = 0, result;
    wchar_t **argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    if (!argv) ExitProcess(8);
    result = wmain(argc, argv);
    LocalFree(argv);
    ExitProcess((UINT)result);
}
#endif
