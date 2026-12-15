#include "vyntra_file_guard.h"
#include <bcrypt.h>

/* Hash the same non-inheritable handle that prevents modification/replacement.
 * Open the final reparse point itself and reject directories/reparse points.
 * It is the caller's responsibility to hold/validate ancestor directory handles
 * and reject untrusted ACLs and unexpected files before launching anything. */
HANDLE vyntra_open_pinned_file(const wchar_t *path, const unsigned char expected_sha256[32])
{
    HANDLE file = INVALID_HANDLE_VALUE;
    BCRYPT_ALG_HANDLE algorithm = NULL;
    BCRYPT_HASH_HANDLE hash = NULL;
    unsigned char *object = NULL;
    unsigned char actual[32];
    unsigned char buffer[1024];
    DWORD length = 0, result = 0, count = 0;
    FILE_ATTRIBUTE_TAG_INFO attributes;
    LARGE_INTEGER file_size;
    unsigned int difference = 0;
    int verified = 0;

    if (!path || !*path || !expected_sha256) return INVALID_HANDLE_VALUE;
    file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
                       FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (file == INVALID_HANDLE_VALUE) goto done;
    if (GetFileType(file) != FILE_TYPE_DISK || !GetFileSizeEx(file, &file_size)
        || file_size.QuadPart <= 0 || file_size.QuadPart > (1024LL * 1024 * 1024)) goto done;
    if (!GetFileInformationByHandleEx(file, FileAttributeTagInfo, &attributes, sizeof(attributes))) goto done;
    if (attributes.FileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) goto done;
    if (BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM, NULL, 0) < 0) goto done;
    if (BCryptGetProperty(algorithm, BCRYPT_OBJECT_LENGTH, (PUCHAR)&length, sizeof(length), &result, 0) < 0
        || result != sizeof(length) || length == 0 || length > 1024 * 1024) goto done;
    object = (unsigned char *)HeapAlloc(GetProcessHeap(), 0, length);
    if (!object) goto done;
    if (BCryptCreateHash(algorithm, &hash, object, length, NULL, 0, 0) < 0) goto done;
    do {
        if (!ReadFile(file, buffer, sizeof(buffer), &count, NULL)) goto done;
        if (count && BCryptHashData(hash, buffer, count, 0) < 0) goto done;
    } while (count);
    if (BCryptFinishHash(hash, actual, sizeof(actual), 0) < 0) goto done;
    for (size_t i = 0; i < sizeof(actual); i++) difference |= actual[i] ^ expected_sha256[i];
    if (difference) goto done;
    if (SetFilePointer(file, 0, NULL, FILE_BEGIN) == INVALID_SET_FILE_POINTER && GetLastError() != NO_ERROR) goto done;
    verified = 1;
done:
    if (hash) BCryptDestroyHash(hash);
    if (object) { SecureZeroMemory(object, length); HeapFree(GetProcessHeap(), 0, object); }
    if (algorithm) BCryptCloseAlgorithmProvider(algorithm, 0);
    if (!verified && file != INVALID_HANDLE_VALUE) { CloseHandle(file); file = INVALID_HANDLE_VALUE; }
    return file;
}
