#include "vyntra_acl.h"
#include <aclapi.h>
#include <sddl.h>

/* Match the updater's conservative access rules. A parent may allow unrelated
 * child creation but must not allow a non-trusted identity to remove a child
 * or modify the parent's ownership or ACL. */
#define INSTALL_UNTRUSTED_WRITE (GENERIC_ALL | GENERIC_WRITE | 0x000d0156UL)
#define ANCESTOR_UNTRUSTED_WRITE (GENERIC_ALL | GENERIC_WRITE | 0x000d0140UL)

static int trusted_sid(PSID sid, PSID system, PSID admins, PSID installer)
{
    return sid && IsValidSid(sid) &&
        (EqualSid(sid, system) || EqualSid(sid, admins) || EqualSid(sid, installer));
}

int vyntra_validate_descriptor(PSECURITY_DESCRIPTOR descriptor, int ancestor)
{
    BYTE system_buf[SECURITY_MAX_SID_SIZE], admin_buf[SECURITY_MAX_SID_SIZE];
    DWORD system_size = sizeof(system_buf), admin_size = sizeof(admin_buf);
    PSID system = (PSID)system_buf, admins = (PSID)admin_buf, installer = NULL, owner = NULL;
    PACL dacl = NULL;
    BOOL present = FALSE, defaulted = FALSE;
    DWORD forbidden = ancestor ? ANCESTOR_UNTRUSTED_WRITE : INSTALL_UNTRUSTED_WRITE;
    int allowed = 0;
    if (!descriptor || !IsValidSecurityDescriptor(descriptor)) return 0;
    if (!CreateWellKnownSid(WinLocalSystemSid, NULL, system, &system_size) ||
        !CreateWellKnownSid(WinBuiltinAdministratorsSid, NULL, admins, &admin_size) ||
        !ConvertStringSidToSidW(L"S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464", &installer)) goto done;
    if (!GetSecurityDescriptorOwner(descriptor, &owner, &defaulted) ||
        !trusted_sid(owner, system, admins, installer)) goto done;
    if (!GetSecurityDescriptorDacl(descriptor, &present, &dacl, &defaulted) ||
        !present || !dacl || !IsValidAcl(dacl)) goto done;
    for (DWORD i = 0; i < dacl->AceCount; ++i) {
        ACCESS_ALLOWED_ACE *ace = NULL;
        SID *sid;
        DWORD sid_bytes;
        if (!GetAce(dacl, i, (void **)&ace) || !ace || ace->Header.AceType != ACCESS_ALLOWED_ACE_TYPE ||
            ace->Header.AceSize < FIELD_OFFSET(ACCESS_ALLOWED_ACE, SidStart) + FIELD_OFFSET(SID, SubAuthority)) goto done;
        sid = (SID *)&ace->SidStart;
        sid_bytes = ace->Header.AceSize - FIELD_OFFSET(ACCESS_ALLOWED_ACE, SidStart);
        if (sid->SubAuthorityCount > (sid_bytes - FIELD_OFFSET(SID, SubAuthority)) / sizeof(DWORD) ||
            !IsValidSid((PSID)sid) || GetLengthSid((PSID)sid) > sid_bytes) goto done;
        if (!(ace->Header.AceFlags & INHERIT_ONLY_ACE) &&
            !trusted_sid((PSID)&ace->SidStart, system, admins, installer) && (ace->Mask & forbidden)) goto done;
    }
    allowed = 1;
done:
    if (installer) LocalFree(installer);
    return allowed;
}

int vyntra_validate_file_acl(HANDLE file, int ancestor, int expect_directory)
{
    FILE_ATTRIBUTE_TAG_INFO info;
    PSECURITY_DESCRIPTOR descriptor = NULL;
    int allowed = 0;
    if (!file || file == INVALID_HANDLE_VALUE ||
        !GetFileInformationByHandleEx(file, FileAttributeTagInfo, &info, sizeof(info)) ||
        (info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) ||
        !!(info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != !!expect_directory) return 0;
    if (GetSecurityInfo(file, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                        NULL, NULL, NULL, NULL, &descriptor) != ERROR_SUCCESS) return 0;
    allowed = vyntra_validate_descriptor(descriptor, ancestor);
    LocalFree(descriptor);
    return allowed;
}

HANDLE vyntra_open_guarded_directory(const wchar_t *path, int ancestor)
{
    HANDLE handle;
    if (!path || !*path) return INVALID_HANDLE_VALUE;
    handle = CreateFileW(path, READ_CONTROL | FILE_READ_ATTRIBUTES, FILE_SHARE_READ, NULL, OPEN_EXISTING,
                         FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, NULL);
    if (handle == INVALID_HANDLE_VALUE) return handle;
    if (!vyntra_validate_file_acl(handle, ancestor, 1)) {
        CloseHandle(handle);
        return INVALID_HANDLE_VALUE;
    }
    return handle;
}
