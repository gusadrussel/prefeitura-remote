"""Create an offline-root-signed update policy; never provision or install it."""
import argparse
import base64
from getpass import getpass
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, load_pem_private_key

from agent.update_key_policy import _DOMAIN, verify_policy, verify_transition
from agent.update_manifest import canonical_bytes
from tools.sign_update_manifest import MAX_PRIVATE_KEY_BYTES


def sign_policy(fields, root_pem, *, previous_raw=None, password=None):
    """Sign and self-verify a sequential transition under the offline root."""
    if not isinstance(root_pem, bytes) or not 1 <= len(root_pem) <= MAX_PRIVATE_KEY_BYTES:
        raise ValueError('Chave privada raiz inválida')
    root = load_pem_private_key(root_pem, password=password)
    if not isinstance(root, Ed25519PrivateKey):
        raise ValueError('A raiz deve ser uma chave Ed25519')
    root_public = root.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    previous = verify_policy(previous_raw, root_key=root_public) if previous_raw is not None else None
    signature = root.sign(_DOMAIN + canonical_bytes(fields))
    raw = canonical_bytes({'signed': fields, 'signature': base64.b64encode(signature).decode('ascii')})
    verify_transition(raw, root_key=root_public, previous=previous)
    return raw


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root-private-key', type=Path, required=True)
    parser.add_argument('--encrypted-key', action='store_true')
    parser.add_argument('--active-public-key', type=Path, required=True, help='Chave pública Ed25519 em 32 bytes')
    parser.add_argument('--previous-policy', type=Path, help='Política anterior, obrigatória após geração 1')
    parser.add_argument('--generation', type=int, required=True)
    parser.add_argument('--revoke-key', action='append', default=[], help='SHA-256 da chave pública revogada; repetível')
    parser.add_argument('--revoke-version', action='append', default=[], help='Versão revogada; repetível')
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        with args.root_private_key.open('rb') as source:
            root_pem = source.read(MAX_PRIVATE_KEY_BYTES + 1)
        with args.active_public_key.open('rb') as source:
            active = source.read(33)
        if len(active) != 32:
            raise ValueError('Chave pública ativa deve ter 32 bytes')
        previous = None
        if args.previous_policy is not None:
            with args.previous_policy.open('rb') as source:
                previous = source.read(65537)
        fields = {'generation': args.generation, 'active_key': base64.b64encode(active).decode('ascii'),
                  'revoked_keys': args.revoke_key, 'revoked_versions': args.revoke_version}
        password = getpass('Senha da chave raiz: ').encode('utf-8') if args.encrypted_key else None
        result = sign_policy(fields, root_pem, previous_raw=previous, password=password)
        with args.output.open('xb') as output:
            output.write(result)
    except (OSError, ValueError, TypeError) as error:
        parser.exit(1, f'Não foi possível criar a política ({type(error).__name__}).\n')
    print('Política assinada criada.')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
