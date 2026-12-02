"""Sign release metadata locally; never download or install an update.

The operator supplies an Ed25519 PEM private key, a local package and release metadata.
The signed metadata records the size and SHA-256 of the bytes read from the package.
"""

import argparse
import base64
from getpass import getpass
import hashlib
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, load_pem_private_key

from agent.update_manifest import MAX_PACKAGE_BYTES, canonical_bytes, verify_manifest


MAX_PRIVATE_KEY_BYTES = 64 * 1024


def package_metadata(path: Path) -> tuple[int, str]:
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as source:
        while chunk := source.read(1024 * 1024):
            size += len(chunk)
            if size > MAX_PACKAGE_BYTES:
                raise ValueError("Pacote excede o limite")
            digest.update(chunk)
    if not size:
        raise ValueError("Pacote vazio")
    return size, digest.hexdigest()


def sign_manifest(metadata: dict, private_key_pem: bytes, *, password: bytes | None = None,
                  now=None) -> bytes:
    """Return a verified signed envelope using the supplied local key and metadata."""
    if not isinstance(private_key_pem, bytes) or not 1 <= len(private_key_pem) <= MAX_PRIVATE_KEY_BYTES:
        raise ValueError("Chave privada inválida")
    private_key = load_pem_private_key(private_key_pem, password=password)
    if not isinstance(private_key, Ed25519PrivateKey):
        raise ValueError("A chave privada deve ser Ed25519")
    signature = private_key.sign(canonical_bytes(metadata))
    envelope = {"signed": metadata, "signature": base64.b64encode(signature).decode("ascii")}
    raw = canonical_bytes(envelope)
    public_key = private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    verify_manifest(raw, public_key=public_key, expected_platform=metadata.get("platform"),
                    expected_channel=metadata.get("channel"), now=now)
    return raw


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--private-key", type=Path, required=True, help="Arquivo PEM privado Ed25519")
    parser.add_argument("--encrypted-key", action="store_true", help="Solicitar senha do PEM sem exibi-la")
    parser.add_argument("--package", type=Path, required=True, help="Pacote local a identificar no manifesto")
    parser.add_argument("--output", type=Path, required=True, help="Novo arquivo de manifesto")
    parser.add_argument("--version", required=True)
    parser.add_argument("--platform", required=True)
    parser.add_argument("--channel", required=True)
    parser.add_argument("--issued-at", required=True, help="UTC no formato AAAA-MM-DDTHH:MM:SSZ")
    parser.add_argument("--expires-at", required=True, help="UTC no formato AAAA-MM-DDTHH:MM:SSZ")
    args = parser.parse_args(argv)
    try:
        size, digest = package_metadata(args.package)
        metadata = {"version": args.version, "platform": args.platform, "channel": args.channel,
                    "size": size, "sha256": digest, "issued_at": args.issued_at,
                    "expires_at": args.expires_at}
        password = getpass("Senha da chave PEM: ").encode("utf-8") if args.encrypted_key else None
        with args.private_key.open("rb") as source:
            key = source.read(MAX_PRIVATE_KEY_BYTES + 1)
        raw = sign_manifest(metadata, key, password=password)
        # Exclusive creation refuses existing files and links to existing files.
        with args.output.open("xb") as output:
            output.write(raw)
    except (OSError, ValueError, TypeError) as error:
        parser.exit(1, f"Não foi possível criar o manifesto ({type(error).__name__}).\n")
    print("Manifesto assinado criado.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
