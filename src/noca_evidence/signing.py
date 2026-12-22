"""Ed25519 key management and manifest signing."""
from pathlib import Path
import os
import stat

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

MAX_KEY_FILE_BYTES = 64 * 1024


def _read_key_file(path: str | os.PathLike[str], *, private: bool) -> bytes:
    target = Path(path)
    if os.name == "nt" and target.is_symlink():
        raise ValueError("key file must not be a symbolic link")

    flags = (
        os.O_RDONLY
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    try:
        if os.name == "nt":
            if private:
                from .windows_acl import open_private_file_fd
                descriptor = open_private_file_fd(target)
            else:
                from .windows_acl import open_regular_file_fd
                descriptor = open_regular_file_fd(target)
        else:
            descriptor = os.open(target, flags)
    except OSError:
        raise ValueError("key file is unavailable or is a symbolic link") from None

    try:
        metadata_before = os.fstat(descriptor)
        if not stat.S_ISREG(metadata_before.st_mode):
            raise ValueError("key file must be a regular file")
        if metadata_before.st_size > MAX_KEY_FILE_BYTES:
            raise ValueError(f"key file exceeds the {MAX_KEY_FILE_BYTES}-byte limit")
        if private and os.name != "nt" and metadata_before.st_mode & 0o077:
            raise ValueError("private key file permissions must not grant group or other access")
        if private and os.name == "nt":
            from .windows_acl import validate_private_file_fd
            validate_private_file_fd(descriptor)

        change_time_before = None
        if os.name == "nt":
            from .windows_acl import get_file_change_time_fd
            change_time_before = get_file_change_time_fd(descriptor)

        change_time_after = None
        with os.fdopen(descriptor, "rb", closefd=True) as stream:
            descriptor = -1
            raw = stream.read(MAX_KEY_FILE_BYTES + 1)
            metadata_after = os.fstat(stream.fileno())
            if len(raw) > MAX_KEY_FILE_BYTES:
                raise ValueError(f"key file exceeds the {MAX_KEY_FILE_BYTES}-byte limit")
            if private and os.name != "nt" and metadata_after.st_mode & 0o077:
                raise ValueError("private key file permissions changed during reading")
            if private and os.name == "nt":
                from .windows_acl import validate_private_file_fd
                validate_private_file_fd(stream.fileno())

            path_after = os.stat(target, follow_symlinks=False)
            if stat.S_ISLNK(path_after.st_mode) or not stat.S_ISREG(path_after.st_mode):
                raise ValueError("key file path changed to a symbolic link or non-regular file")
            if os.name == "nt":
                from .windows_acl import get_file_change_time_fd
                change_time_after = get_file_change_time_fd(stream.fileno())

        if os.name == "nt" and change_time_before != change_time_after:
            raise ValueError("key file changed or was replaced while being read")

        def identity(metadata: os.stat_result) -> tuple[int, int, int, int, int, int | None]:
            # Windows st_ctime_ns is the creation time, not the POSIX change time.
            change_time = metadata.st_ctime_ns if os.name != "nt" else None
            return (
                metadata.st_dev,
                metadata.st_ino,
                metadata.st_mode,
                metadata.st_size,
                metadata.st_mtime_ns,
                change_time,
            )

        if (
            identity(metadata_before) != identity(metadata_after)
            or identity(metadata_after) != identity(path_after)
            or len(raw) != metadata_after.st_size
        ):
            raise ValueError("key file changed or was replaced while being read")
        return raw
    except OSError:
        raise ValueError("key file could not be read consistently") from None
    finally:
        if descriptor >= 0:
            os.close(descriptor)


def _write_exclusive(path: Path, data: bytes, *, private: bool = False) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    if private and os.name == "nt":
        from .windows_acl import create_private_file_fd
        descriptor = create_private_file_fd(path)
    elif private:
        descriptor = os.open(path, flags, 0o600)
    else:
        descriptor = os.open(path, flags, 0o644)
    try:
        with os.fdopen(descriptor, "wb", closefd=True) as stream:
            descriptor = -1
            written = stream.write(data)
            if written != len(data):
                raise OSError("short write while creating key file")
            stream.flush()
            os.fsync(stream.fileno())
    except Exception:
        try:
            path.unlink()
        except OSError:
            pass
        raise
    finally:
        if descriptor >= 0:
            os.close(descriptor)


def _fsync_directory(path: Path) -> None:
    if os.name == "nt":
        return
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    descriptor = os.open(path, flags)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def generate_keypair(private_path: str, public_path: str) -> None:
    private_target, public_target = Path(private_path), Path(public_path)
    if private_target.resolve() == public_target.resolve():
        raise ValueError("private and public key paths must be different")
    private = Ed25519PrivateKey.generate()
    public = private.public_key()
    private_bytes = private.private_bytes(
        Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    public_data = public.public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)

    created: list[Path] = []
    try:
        _write_exclusive(private_target, private_bytes, private=True)
        created.append(private_target)
        _write_exclusive(public_target, public_data)
        created.append(public_target)
        parents = {path.parent.resolve() for path in created}
        for parent in parents:
            _fsync_directory(parent)
    except Exception:
        for path in reversed(created):
            try:
                path.unlink()
            except OSError:
                pass
        raise


def load_private(path: str) -> Ed25519PrivateKey:
    key = serialization.load_pem_private_key(_read_key_file(path, private=True), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("private key must be Ed25519")
    return key


def load_public(path: str) -> Ed25519PublicKey:
    key = serialization.load_pem_public_key(_read_key_file(path, private=False))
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
