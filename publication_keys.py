"""Generate a new encrypted Ed25519 publication key pair outside the checkout."""

import argparse
from getpass import getpass
import hashlib
from pathlib import Path
import sys

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey



def fingerprint(key):
    return hashlib.sha256(key.public_bytes_raw()).hexdigest()


def _external(path, folder):
    resolved = path.resolve()
    if (path.is_symlink() or resolved.is_relative_to(Path(__file__).resolve().parent)
            or resolved.is_relative_to(folder.resolve())):
        raise ValueError("Keep publication keys outside the checkout and output directory")
    return resolved


def load_trusted(path, folder):
    try:
        key = serialization.load_pem_public_key(_external(path, folder).read_bytes())
    except (TypeError, UnsupportedAlgorithm) as exc:
        raise ValueError("Invalid publication public key") from exc
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("Expected an Ed25519 publication public key")
    return key


def unlock(private, trusted, folder):
    if private is None or trusted is None:
        raise ValueError("Supply both --signing-key and --trusted-key")
    pinned = load_trusted(trusted, folder)
    pem = _external(private, folder).read_bytes()
    if not pem.startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----"):
        raise ValueError("Expected an encrypted PKCS8 publication key")
    password = getpass("Publication key passphrase: ")
    try:
        key = serialization.load_pem_private_key(pem, password.encode())
    except (ValueError, TypeError, UnsupportedAlgorithm) as exc:
        raise ValueError("Unable to unlock publication key") from exc
    if not isinstance(key, Ed25519PrivateKey) or key.public_key() != pinned:
        raise ValueError("Signing key does not match trusted publication key")
    return key


def main():
    from checkpoint import generate_checkpoint_key

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--key-dir", required=True, type=Path,
                        help="New private directory under an existing protected parent")
    target = parser.parse_args().key_dir
    try:
        if target.resolve().is_relative_to(Path(__file__).resolve().parent):
            raise ValueError("Choose a location outside the checkout")
        password = getpass("New publication passphrase (12+ characters): ")
        if password != getpass("Confirm publication passphrase: "):
            raise ValueError("Passphrases differ")
        target.mkdir(mode=0o700)
        public = target / "publisher.pub"
        generate_checkpoint_key(target / "publisher.pem", public, password)
        print("Publication public key SHA-256", fingerprint(serialization.load_pem_public_key(public.read_bytes())))
        return 0
    except (ValueError, OSError, EOFError) as exc:
        print(f"Key generation failed. {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
