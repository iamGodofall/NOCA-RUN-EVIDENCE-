"""Ed25519 key management and manifest signing."""
from pathlib import Path
import os
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat


def generate_keypair(private_path: str, public_path: str) -> None:
    private_target, public_target = Path(private_path), Path(public_path)
    if private_target.resolve() == public_target.resolve():
        raise ValueError("private and public key paths must be different")
    private = Ed25519PrivateKey.generate()
    public = private.public_key()
    private_bytes = private.private_bytes(
        Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    public_data = public.public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
    created_private = False
    try:
        fd = os.open(private_target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        created_private = True
        with os.fdopen(fd, "wb") as stream:
            stream.write(private_bytes)
        fd = os.open(public_target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
        with os.fdopen(fd, "wb") as stream:
            stream.write(public_data)
    except Exception:
        if created_private:
            try:
                private_target.unlink()
            except OSError:
                pass
        raise


def load_private(path: str) -> Ed25519PrivateKey:
    key = serialization.load_pem_private_key(Path(path).read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("private key must be Ed25519")
    return key


def load_public(path: str) -> Ed25519PublicKey:
    key = serialization.load_pem_public_key(Path(path).read_bytes())
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("public key must be Ed25519")
    return key


def public_bytes(key: Ed25519PublicKey) -> bytes:
    return key.public_bytes(Encoding.Raw, PublicFormat.Raw)


def fingerprint(key: Ed25519PublicKey) -> str:
    import hashlib
    return hashlib.sha256(public_bytes(key)).hexdigest()


def sign_manifest(manifest: dict, private_key: Ed25519PrivateKey) -> str:
    from .canonical import canonical_json
    return private_key.sign(canonical_json(manifest)).hex()
