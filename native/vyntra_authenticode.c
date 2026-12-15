#include "vyntra_authenticode.h"
#include <bcrypt.h>
#include <wincrypt.h>
#include <wintrust.h>
#include <softpub.h>

int vyntra_verify_pinned_authenticode(HANDLE file, const wchar_t *path,
                                      const unsigned char cert_sha256[32])
{
    GUID policy = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    WINTRUST_FILE_INFO source;
    WINTRUST_DATA request;
    CRYPT_PROVIDER_DATA *provider;
    CRYPT_PROVIDER_SGNR *signer;
    CRYPT_PROVIDER_CERT *certificate;
    unsigned char actual[32];
    DWORD actual_length = sizeof(actual);
    unsigned int difference = 0;
    int valid = 0;
    LONG status;
    if (file == NULL || file == INVALID_HANDLE_VALUE || !path || !*path || !cert_sha256)
        return 0;
    SecureZeroMemory(&source, sizeof(source));
    SecureZeroMemory(&request, sizeof(request));
    source.cbStruct = sizeof(source);
    source.pcwszFilePath = path;
    source.hFile = file;
    request.cbStruct = sizeof(request);
    request.dwUIChoice = WTD_UI_NONE;
    request.fdwRevocationChecks = WTD_REVOKE_WHOLECHAIN;
    request.dwUnionChoice = WTD_CHOICE_FILE;
    request.pFile = &source;
    request.dwStateAction = WTD_STATEACTION_VERIFY;
    request.dwProvFlags = WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT;
    status = WinVerifyTrust(NULL, &policy, &request);
    if (status == ERROR_SUCCESS && request.hWVTStateData) {
        provider = WTHelperProvDataFromStateData(request.hWVTStateData);
        signer = provider ? WTHelperGetProvSignerFromChain(provider, 0, FALSE, 0) : NULL;
        certificate = signer ? WTHelperGetProvCertFromChain(signer, 0) : NULL;
        if (certificate && certificate->pCert &&
            CryptHashCertificate2(BCRYPT_SHA256_ALGORITHM, 0, NULL,
                                  certificate->pCert->pbCertEncoded,
                                  certificate->pCert->cbCertEncoded, actual, &actual_length) &&
            actual_length == sizeof(actual)) {
            for (size_t i = 0; i < sizeof(actual); i++) difference |= actual[i] ^ cert_sha256[i];
            valid = difference == 0;
        }
    }
    request.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(NULL, &policy, &request);
    return valid;
}
