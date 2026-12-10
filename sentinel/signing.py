import base64
import binascii
import errno
import os
import stat
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from .safeio import atomic_write

MAX_KEY_BYTES = 64 * 1024
MAX_SIGNATURE_BYTES = 16 * 1024
MAX_SIGNED_INPUT_BYTES = 100 * 1024 * 1024


def _read_regular_bytes(path: str, max_bytes: int) -> bytes:
    target = Path(path).expanduser()
    if target.is_symlink():
        raise ValueError(f"refusing to read symlink: {target}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(target, flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError(f"refusing to read symlink: {target}") from exc
        raise
    fd_owned = True
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ValueError(f"refusing to read non-regular file: {target}")
        if info.st_size > max_bytes:
            raise ValueError(f"refusing to read file larger than {max_bytes} bytes: {target}")
        stream = os.fdopen(fd, "rb")
        fd_owned = False
        with stream:
            data = stream.read(max_bytes + 1)
    except Exception:
        if fd_owned:
            try:
                os.close(fd)
            except OSError:
                pass
        raise
    if len(data) > max_bytes:
        raise ValueError(f"refusing to read file larger than {max_bytes} bytes: {target}")
    return data


def _same_path(first: Path, second: Path) -> bool:
    if first.resolve() == second.resolve():
        return True
    try:
        return first.exists() and second.exists() and first.samefile(second)
    except OSError:
        return False


def generate(private_path: str, public_path: str) -> None:
    private_target = Path(private_path).expanduser()
    public_target = Path(public_path).expanduser()
    if private_target.resolve() == public_target.resolve():
        raise ValueError("private and public key paths must be different")
    for target in (private_target, public_target):
        if target.exists() or target.is_symlink():
            raise FileExistsError(f"refusing to overwrite existing key path: {target}")
    private = Ed25519PrivateKey.generate()
    public = private.public_key()
    atomic_write(private_path, private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()), 0o600, overwrite=False)
    atomic_write(public_path, public.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo), 0o644, overwrite=False)


def sign(input_path: str, signature_path: str, private_path: str) -> None:
    sig_target = Path(signature_path).expanduser()
    input_target = Path(input_path).expanduser()
    private_target = Path(private_path).expanduser()
    if _same_path(sig_target, input_target) or _same_path(sig_target, private_target):
        raise ValueError("signature output must not overwrite input or private key")
    private = serialization.load_pem_private_key(_read_regular_bytes(private_path, MAX_KEY_BYTES), password=None)
    if not isinstance(private, Ed25519PrivateKey):
        raise ValueError("private key must be an Ed25519 key")
    payload = _read_regular_bytes(input_path, MAX_SIGNED_INPUT_BYTES)
    atomic_write(signature_path, (base64.b64encode(private.sign(payload)).decode() + "\n").encode(), 0o600)


def verify(input_path: str, signature_path: str, public_path: str) -> bool:
    try:
        public = serialization.load_pem_public_key(_read_regular_bytes(public_path, MAX_KEY_BYTES))
        if not isinstance(public, Ed25519PublicKey):
            return False
        signature_text = _read_regular_bytes(signature_path, MAX_SIGNATURE_BYTES).decode("utf-8").strip()
        signature = base64.b64decode(signature_text, validate=True)
        public.verify(signature, _read_regular_bytes(input_path, MAX_SIGNED_INPUT_BYTES))
        return True
    except (InvalidSignature, ValueError, TypeError, OSError, binascii.Error, UnicodeDecodeError):
        return False
