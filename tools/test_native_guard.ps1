param(
    [Parameter(Mandatory = $true)]
    [string]$Zig
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$nonce = [Guid]::NewGuid().ToString('N')
$testBinary = Join-Path ([IO.Path]::GetTempPath()) ("vyntra-guard-$nonce.exe")
$fixture = Join-Path ([IO.Path]::GetTempPath()) ("vyntra-guard-$nonce.dat")
try {
    if (!(Test-Path -LiteralPath $Zig -PathType Leaf)) { throw 'Zig executable not found.' }
    $windowsHeaders = Join-Path (Split-Path -Parent $Zig) 'lib/libc/include/any-windows-any'
    if (!(Test-Path -LiteralPath $windowsHeaders -PathType Container)) { throw 'Zig Windows headers not found.' }
    [IO.File]::WriteAllBytes($fixture, [byte[]](0x61, 0x62, 0x63))
    & $Zig cc -target x86_64-windows-gnu -std=c11 -Wall -Wextra -Werror -ffreestanding -fno-sanitize=all -O2 -isystem $windowsHeaders `
        -DVYNTRA_MINIMAL_CRT -nostdlib '-Wl,-e,mainCRTStartup' `
        (Join-Path $root 'native/vyntra_file_guard.c') `
        (Join-Path $root 'native/vyntra_authenticode.c') `
        (Join-Path $root 'native/vyntra_acl.c') `
        (Join-Path $root 'native/vyntra_bundle_guard.c') `
        (Join-Path $root 'native/vyntra_bootstrap_guard.c') `
        (Join-Path $root 'tests/native_guard_smoke.c') -lkernel32 -lntdll -lshell32 -lbcrypt -lwintrust -lcrypt32 -ladvapi32 -o $testBinary
    if ($LASTEXITCODE -ne 0) { throw 'Native guard compilation failed.' }
    $signedFixture = Get-Process Code -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Path -Unique | Select-Object -First 1
    $signature = if ($signedFixture) { Get-AuthenticodeSignature -LiteralPath $signedFixture } else { $null }
    if ($signature -and $signature.Status -eq 'Valid' -and $signature.SignatureType -eq 'Authenticode' -and $signature.SignerCertificate) {
        $hasher = [Security.Cryptography.SHA256]::Create()
        try { $signerHash = [BitConverter]::ToString($hasher.ComputeHash($signature.SignerCertificate.RawData)).Replace('-', '').ToLowerInvariant() }
        finally { $hasher.Dispose() }
        $fileHash = (Get-FileHash -LiteralPath $signedFixture -Algorithm SHA256).Hash.ToLowerInvariant()
        & $testBinary $fixture $signedFixture $fileHash $signerHash
        $signedTested = $true
    } else {
        & $testBinary $fixture
        $signedTested = $false
    }
    if ($LASTEXITCODE -ne 0) { throw "Native guard test failed (exit $LASTEXITCODE)." }
    Write-Output "Native file hash, sharing, unsigned-file rejection and security descriptor checks passed; signed-file test executed: $signedTested. No privileged component was started."
}
finally {
    Remove-Item -LiteralPath $testBinary, $fixture -Force -ErrorAction SilentlyContinue
}
