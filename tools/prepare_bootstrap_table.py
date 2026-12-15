"""Generate a native bundle table for an independently trusted build.

This is build-time preparation, not a provisioner or a trusted launcher. The
caller must compile the generated header into a bootstrapper whose own origin,
loader dependencies and installation ACLs are authenticated independently.
Never activate a privileged task solely because this tool completed.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import os
from pathlib import Path
import re
import stat
import subprocess

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding

from agent.bootstrap_inventory import _parse, make_inventory


def _local_input_path(path, *, directory):
    """Reject reparse points in all components, including parents of inputs.

    These path checks do not lock the tree; exclusive trusted build staging is
    still mandatory. Windows network shares are not suitable build roots.
    """
    path = Path(path)
    if '..' in path.parts:
        raise ValueError('Caminho de entrada contém travessia')
    path = path.absolute()
    if os.name == 'nt' and (len(path.drive) != 2 or path.drive[1] != ':'):
        raise ValueError('A entrada deve estar em unidade local')
    for component in reversed((path, *path.parents)):
        info = component.lstat()
        if stat.S_ISLNK(info.st_mode) or getattr(info, 'st_file_attributes', 0) & 0x400:
            raise ValueError('Entrada ou diretório ancestral é um reparse point')
        if component != path and not stat.S_ISDIR(info.st_mode):
            raise ValueError('Diretório ancestral inválido')
    if directory and not stat.S_ISDIR(info.st_mode):
        raise ValueError('Diretório de entrada inválido')
    if not directory and not stat.S_ISREG(info.st_mode):
        raise ValueError('Arquivo de entrada inválido')
    return path


def _certificate_pin(certificate_der, expected_sha256):
    if (not isinstance(certificate_der, bytes) or not 1 <= len(certificate_der) <= 65536
            or not isinstance(expected_sha256, str) or not re.fullmatch(r'[0-9a-fA-F]{64}', expected_sha256)):
        raise ValueError('Certificado ou impressão digital inválida')
    try:
        certificate = x509.load_der_x509_certificate(certificate_der)
    except ValueError:
        raise ValueError('Certificado DER inválido') from None
    if certificate.public_bytes(Encoding.DER) != certificate_der:
        raise ValueError('Certificado DER não canônico')
    actual = hashlib.sha256(certificate_der).hexdigest()
    if not hmac.compare_digest(actual, expected_sha256.lower()):
        raise ValueError('Impressão do certificado não corresponde à referência independente')
    return actual


def _authenticode_signer_sha256(executable):
    """Ask Windows for Authenticode trust and the SHA-256 of the signer DER."""
    if os.name != 'nt':
        raise RuntimeError('Validação Authenticode exige Windows')
    powershell = Path(os.environ['SystemRoot']) / 'System32/WindowsPowerShell/v1.0/powershell.exe'
    script = ("$s=Get-AuthenticodeSignature -LiteralPath $env:VYNTRA_VERIFY_FILE; "
              "if ($s.Status -ne 'Valid' -or $s.SignatureType -ne 'Authenticode' -or -not $s.SignerCertificate) { exit 1 }; "
              "$h=[Security.Cryptography.SHA256]::Create(); "
              "try { [BitConverter]::ToString($h.ComputeHash($s.SignerCertificate.RawData)).Replace('-','').ToLowerInvariant() } "
              "finally { $h.Dispose() }")
    result = subprocess.run([str(powershell), '-NoLogo', '-NoProfile', '-NonInteractive', '-Command', script],
                            env=dict(os.environ, VYNTRA_VERIFY_FILE=str(executable)), capture_output=True,
                            text=True, timeout=60, creationflags=subprocess.CREATE_NO_WINDOW)
    digest = result.stdout.strip()
    if result.returncode or not re.fullmatch(r'[0-9a-f]{64}', digest):
        raise ValueError('Assinatura Authenticode do auxiliar não foi confirmada')
    return digest


def _native_path(name):
    # The C validator currently deliberately permits only ASCII and paths
    # shorter than MAX_PATH. Reject anything it would not be able to validate.
    parts = name.split('/')
    if len(name) >= 259 or any(len(part) > 200 for part in parts):
        raise ValueError('Caminho excede o limite do verificador nativo')
    if any(ord(ch) < 32 or ord(ch) > 126 for ch in name):
        raise ValueError('Caminho contém caracteres não suportados pelo verificador nativo')
    return name.replace('/', '\\\\')


def _c_bytes(hex_digest):
    return ', '.join('0x' + hex_digest[index:index + 2] for index in range(0, 64, 2))


def prepare_table(bundle, certificate_der, expected_cert_sha256):
    """Return deterministic C header bytes after authenticating build inputs.

    The bundle must be a trusted, isolated build tree. This verification does
    not validate installed ACLs or prevent a malicious administrator changing
    build inputs concurrently, and must not be used as an activation decision.
    """
    bundle = _local_input_path(bundle, directory=True)
    pin = _certificate_pin(certificate_der, expected_cert_sha256)
    inventory = make_inventory(bundle)
    files = _parse(inventory, hashlib.sha256(inventory).hexdigest())
    signer = _authenticode_signer_sha256(bundle / 'VyntraUpdater.exe')
    if not hmac.compare_digest(signer, pin):
        raise ValueError('Certificado do auxiliar diverge da referência independente')
    # Catch ordinary changes during certificate verification. The build tree
    # itself still requires exclusive administrative control.
    if make_inventory(bundle) != inventory:
        raise ValueError('Arquivos do auxiliar mudaram durante a verificação')
    lines = ['/* Generated from authenticated build inputs; do not edit. */',
             '#ifndef VYNTRA_COMPILED_BUNDLE_TABLE_H', '#define VYNTRA_COMPILED_BUNDLE_TABLE_H',
             '#include "vyntra_bundle_guard.h"', 'static const VyntraBundleFile vyntra_compiled_files[] = {']
    for name in sorted(files):
        lines.append('    {L"' + _native_path(name) + '", {' + _c_bytes(files[name]) + '}},')
    lines.extend(['};', 'static const size_t vyntra_compiled_files_count = '
                  'sizeof(vyntra_compiled_files) / sizeof(vyntra_compiled_files[0]);',
                  'static const unsigned char vyntra_signer_cert_sha256[32] = {' + _c_bytes(pin) + '};',
                  '#endif', ''])
    return '\n'.join(lines).encode('ascii')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bundle', required=True, type=Path, help='Bundle isolado do auxiliar já assinado')
    parser.add_argument('--certificate-der', required=True, type=Path, help='Certificado público do assinante em DER')
    parser.add_argument('--certificate-sha256', required=True, help='SHA-256 DER recebido por canal independente')
    parser.add_argument('--output', required=True, type=Path, help='Novo header C; não sobrescreve')
    args = parser.parse_args(argv)
    try:
        certificate_path = _local_input_path(args.certificate_der, directory=False)
        with certificate_path.open('rb') as source:
            certificate = source.read(65537)
        output = prepare_table(args.bundle, certificate, args.certificate_sha256)
        with args.output.open('xb') as target:
            target.write(output)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        parser.exit(1, f'Não foi possível preparar a tabela ({type(error).__name__}).\n')
    print('Tabela preparada; a confiança do carregador e sua instalação ainda exigem validação independente.')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
