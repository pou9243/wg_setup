"""Cryptographic key generation, atomic 0700/0600 file I/O, snapshots, and key redaction."""

from __future__ import annotations

import base64
import binascii
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timezone
import errno
import os
from pathlib import Path
import re
import secrets
import stat

from .models import (
    ConflictError,
    DRY_RUN_KEY_PLACEHOLDER,
    ExecutionError,
    NOT_STORED_SECRET_VALUE,
    REDACTED_VALUE,
    ValidationError,
    WgEnvironmentError,
    _has_control_char,
    validate_interface_name,
    validate_output_path_syntax,
)
from .system import CommandRunner

_WG_KEY_RE = re.compile(r"[A-Za-z0-9+/]{43}=", re.ASCII)
_TEMP_PREFIX_RE = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.+-]{0,63}", re.ASCII)
_ARCHIVE_TIMESTAMP_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", re.ASCII)
_SECRET_LINE_RE = re.compile(
    r"^([ \t]*(?:PrivateKey|PresharedKey)[ \t]*=[ \t]*)(.*)$",
    re.IGNORECASE | re.ASCII,
)
_CRLF_SPLIT_RE = re.compile(r"([^\r\n]*)(\r\n|\r|\n|$)")
_PRESERVED_KEY_PLACEHOLDERS = frozenset({NOT_STORED_SECRET_VALUE, DRY_RUN_KEY_PLACEHOLDER})

_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)

__all__ = [
    "is_valid_wg_key",
    "generate_private_key",
    "derive_public_key",
    "generate_preshared_key",
    "ensure_secure_dir",
    "validate_output_target",
    "atomic_write_secure_file",
    "read_secure_file",
    "create_temp_secure_file",
    "temp_secure_file",
    "secure_copy_file",
    "snapshot_config_dir",
    "restore_config_snapshot",
    "archive_config_dir",
    "redact_config_text",
]


def is_valid_wg_key(key: str) -> bool:
    """Return True if key is a canonical RFC 4648 32-byte Base64 WireGuard key."""
    if not isinstance(key, str) or len(key) != 44:
        return False
    if _WG_KEY_RE.fullmatch(key) is None:
        return False
    try:
        raw = base64.b64decode(key.encode("ascii"), validate=True)
    except (binascii.Error, ValueError, UnicodeEncodeError):
        return False
    if len(raw) != 32:
        return False
    return base64.b64encode(raw).decode("ascii") == key


def generate_private_key(runner: CommandRunner) -> str:
    """Generate and validate a WireGuard private key via ``wg genkey``."""
    failed = False
    try:
        result = runner.run(["wg", "genkey"], check=True, redact_input=True)
    except WgEnvironmentError:
        raise
    except ExecutionError:
        failed = True

    if failed or result.returncode != 0:
        raise ExecutionError("Failed to generate WireGuard private key.")

    key = result.stdout.rstrip("\r\n")
    if not is_valid_wg_key(key):
        raise ExecutionError("Generated WireGuard private key failed validation.")
    return key


def derive_public_key(runner: CommandRunner, private_key: str) -> str:
    """Derive and validate a WireGuard public key from a private key via ``wg pubkey``."""
    if not isinstance(private_key, str) or not is_valid_wg_key(private_key):
        raise ValidationError("Invalid WireGuard private key format.")

    failed = False
    try:
        result = runner.run(
            ["wg", "pubkey"],
            input_text=f"{private_key}\n",
            check=True,
            redact_input=True,
        )
    except WgEnvironmentError:
        raise
    except ExecutionError:
        failed = True

    if failed or result.returncode != 0:
        raise ExecutionError("Failed to derive WireGuard public key.")

    public_key = result.stdout.rstrip("\r\n")
    if not is_valid_wg_key(public_key):
        raise ExecutionError("Derived WireGuard public key failed validation.")
    return public_key


def generate_preshared_key(runner: CommandRunner) -> str:
    """Generate and validate a WireGuard preshared key via ``wg genpsk``."""
    failed = False
    try:
        result = runner.run(["wg", "genpsk"], check=True, redact_input=True)
    except WgEnvironmentError:
        raise
    except ExecutionError:
        failed = True

    if failed or result.returncode != 0:
        raise ExecutionError("Failed to generate WireGuard preshared key.")

    psk = result.stdout.rstrip("\r\n")
    if not is_valid_wg_key(psk):
        raise ExecutionError("Generated WireGuard preshared key failed validation.")
    return psk


def _validate_path_raw(path: Path | str, *, label: str) -> str:
    """Validate that path is a non-empty string or Path without control characters."""
    if isinstance(path, str):
        raw_str = path
    elif isinstance(path, Path):
        raw_str = str(path)
    else:
        raise ValidationError(f"Invalid {label}: expected a string or Path.")

    if not raw_str or not raw_str.strip():
        raise ValidationError(f"Invalid {label}: must not be empty or whitespace only.")
    if _has_control_char(raw_str):
        raise ValidationError(f"Invalid {label}: contains forbidden control characters.")
    return raw_str


def _open_and_verify_dir_fd(dir_path: Path, *, mode: int | None = None) -> None:
    """Verify dir_path is a real directory (not a symlink) and optionally fchmod it."""
    try:
        lst = os.lstat(dir_path)
    except FileNotFoundError:
        raise
    except NotADirectoryError as exc:
        raise ValidationError("Path ancestor is not a directory.") from exc
    except OSError as exc:
        if exc.errno in (errno.ENOTDIR, errno.ELOOP):
            raise ValidationError("Path component is a symlink or not a directory.") from exc
        raise ExecutionError(f"Failed to inspect directory: {exc}") from exc

    if stat.S_ISLNK(lst.st_mode) or not stat.S_ISDIR(lst.st_mode):
        raise ValidationError("Refusing symlink or non-directory path.")

    try:
        fd = os.open(dir_path, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR, errno.EISDIR, errno.ENXIO):
            raise ValidationError("Refusing symlink or non-directory path.") from exc
        raise ExecutionError(f"Failed to open directory: {exc}") from exc

    try:
        fst = os.fstat(fd)
        if not stat.S_ISDIR(fst.st_mode) or fst.st_ino != lst.st_ino or fst.st_dev != lst.st_dev:
            raise ValidationError("Directory changed or failed verification.")
        if mode is not None:
            os.fchmod(fd, mode)
    except OSError as exc:
        raise ExecutionError(f"Failed to verify or chmod directory: {exc}") from exc
    finally:
        os.close(fd)


def _verify_dir_chain_from_anchor(anchor_path: Path, target: Path) -> None:
    """Verify anchor_path and all existing components down to target.parent are non-symlinks."""
    anchor_abs = Path(os.path.abspath(anchor_path))
    target_abs = Path(os.path.abspath(target))
    try:
        rel = target_abs.relative_to(anchor_abs)
    except ValueError as exc:
        raise ValidationError("Directory path must reside within anchor directory.") from exc

    cur = anchor_abs
    try:
        _open_and_verify_dir_fd(cur, mode=None)
    except FileNotFoundError:
        return

    for part in rel.parts[:-1]:
        cur = cur / part
        try:
            _open_and_verify_dir_fd(cur, mode=None)
        except FileNotFoundError:
            return


def ensure_secure_dir(
    path: Path | str,
    *,
    mode: int = 0o700,
    anchor: Path | None = None,
) -> Path:
    """Ensure directory exists as a non-symlink directory with strict permissions."""
    raw_str = _validate_path_raw(path, label="directory path")
    target = Path(os.path.normpath(raw_str))

    if anchor is not None:
        anchor_raw = _validate_path_raw(anchor, label="anchor directory")
        anchor_path = Path(os.path.normpath(anchor_raw))
        _verify_dir_chain_from_anchor(anchor_path, target)

    try:
        _open_and_verify_dir_fd(target, mode=mode)
        return target
    except FileNotFoundError:
        pass

    # Walk upwards to the deepest existing ancestor without modifying its permissions.
    to_create: list[Path] = []
    cur = target
    while True:
        try:
            _open_and_verify_dir_fd(cur, mode=None)
            break
        except FileNotFoundError:
            to_create.append(cur)
            parent = cur.parent
            if parent == cur:
                raise ValidationError("Invalid directory path: root directory does not exist.")
            cur = parent

    for new_dir in reversed(to_create):
        try:
            os.mkdir(new_dir, mode)
        except FileExistsError:
            _open_and_verify_dir_fd(new_dir, mode=mode)
            continue
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                raise ValidationError("Invalid directory path: cannot create directory safely.") from exc
            raise ExecutionError(f"Failed to create directory: {exc}") from exc
        _open_and_verify_dir_fd(new_dir, mode=mode)

    return target


def _paths_for_containment(path: Path) -> tuple[Path, Path]:
    """Return (abspath, resolve(strict=False)) for cross-checking containment."""
    try:
        return (Path(os.path.abspath(path)), path.resolve(strict=False))
    except (OSError, RuntimeError) as exc:
        raise ValidationError("Invalid path: path resolution failed.") from exc


def _assert_outside_config_dir(target: Path, config_dir: Path) -> None:
    """Reject targets equal to or inside config_dir using abspath/resolve cross-checks."""
    t_abs, t_res = _paths_for_containment(target)
    c_abs, c_res = _paths_for_containment(config_dir)
    for t_cand in (t_abs, t_res):
        for c_cand in (c_abs, c_res):
            if t_cand == c_cand or t_cand.is_relative_to(c_cand):
                raise ConflictError("Output path must not target or reside inside config directory.")


def _assert_inside_config_dir(target: Path, config_dir: Path) -> None:
    """Require target to be strictly inside config_dir (excluding equal path)."""
    t_abs, t_res = _paths_for_containment(target)
    c_abs, c_res = _paths_for_containment(config_dir)
    inside_abs = t_abs != c_abs and t_abs.is_relative_to(c_abs)
    inside_res = t_res != c_res and t_res.is_relative_to(c_res)
    if not (inside_abs and inside_res):
        raise ConflictError("Managed file target must reside strictly inside config directory.")


def _inspect_target_regular(target: Path, *, missing_parent_is_conflict: bool) -> bool:
    """Return True if target exists as a regular file, False if missing, or raise."""
    try:
        lst = os.lstat(target)
    except FileNotFoundError:
        return False
    except NotADirectoryError as exc:
        if missing_parent_is_conflict:
            raise ConflictError("Target parent path is not a directory.") from exc
        raise ValidationError("Target parent path is not a directory.") from exc
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValidationError("Refusing to access symlink target.") from exc
        raise ExecutionError(f"Failed to inspect target file: {exc}") from exc

    if not stat.S_ISREG(lst.st_mode):
        raise ValidationError("Refusing symlink, directory, FIFO, socket, or special file target.")
    return True


def _validate_output_target_with_state(
    path: str | Path,
    *,
    config_dir: Path | None = None,
    force: bool = False,
) -> tuple[Path, bool]:
    """Validate external output path and return (Path, existed_as_regular_file)."""
    if isinstance(path, str):
        raw_str = path
    elif isinstance(path, Path):
        raw_str = str(path)
    else:
        raise ValidationError("Invalid output path: expected a string or Path.")

    validate_output_path_syntax(raw_str)
    target = Path(raw_str)

    try:
        existed_regular = _inspect_target_regular(target, missing_parent_is_conflict=True)
    except ExecutionError:
        if config_dir is not None:
            cfg_raw = _validate_path_raw(config_dir, label="config directory")
            _assert_outside_config_dir(target, Path(cfg_raw))
        raise

    parent = target.parent
    try:
        parent_st = os.stat(parent)
    except FileNotFoundError as exc:
        raise ConflictError("Output parent directory does not exist.") from exc
    except NotADirectoryError as exc:
        raise ConflictError("Output parent path is not a directory.") from exc
    except OSError as exc:
        raise ConflictError(f"Cannot access output parent directory: {exc}") from exc

    if not stat.S_ISDIR(parent_st.st_mode):
        raise ConflictError("Output parent path is not a directory.")

    if config_dir is not None:
        cfg_raw = _validate_path_raw(config_dir, label="config directory")
        _assert_outside_config_dir(target, Path(cfg_raw))

    if existed_regular and not force:
        raise ConflictError("Output file already exists. Use --force to overwrite.")

    return target, existed_regular


def validate_output_target(
    path: str | Path,
    *,
    config_dir: Path | None = None,
    force: bool = False,
) -> Path:
    """Validate an external output file target without creating directories or files."""
    target, _ = _validate_output_target_with_state(path, config_dir=config_dir, force=force)
    return target


def _safe_unlink_regular(path: Path, *, ignore_missing: bool = True) -> None:
    """Unlink a regular file only after confirming lstat S_ISREG."""
    try:
        lst = os.lstat(path)
    except FileNotFoundError:
        if ignore_missing:
            return
        raise
    if not stat.S_ISREG(lst.st_mode):
        raise ValidationError("Refusing to unlink non-regular file or symlink.")
    os.unlink(path)


def _write_fd_all_and_sync(
    fd: int,
    content: str,
    *,
    mode: int,
    do_truncate: bool,
) -> None:
    """Verify fd is regular, force fchmod(mode), optionally truncate, write UTF-8, and fsync."""
    fst = os.fstat(fd)
    if not stat.S_ISREG(fst.st_mode):
        raise ValidationError("Refusing to write to non-regular file.")

    os.fchmod(fd, mode)
    if do_truncate:
        os.ftruncate(fd, 0)

    encoded = content.encode("utf-8")
    view = memoryview(encoded)
    written = 0
    while written < len(encoded):
        chunk_written = os.write(fd, view[written:])
        if chunk_written <= 0:
            raise ExecutionError("Short write while writing secure file.")
        written += chunk_written
    os.fsync(fd)


def _create_exclusive_temp_and_write(
    directory: Path,
    temp_name: str,
    content: str,
    *,
    mode: int = 0o600,
) -> Path:
    """Create a new 0600 temp file exclusively via O_NOFOLLOW|O_NONBLOCK, fchmod, and fsync."""
    tmp_path = directory / temp_name
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW | _O_NONBLOCK
    try:
        fd = os.open(tmp_path, flags, 0o600)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.EISDIR, errno.ENXIO):
            raise ValidationError("Refusing unsafe temporary file target.") from exc
        raise ExecutionError(f"Failed to create temporary secure file: {exc}") from exc

    try:
        _write_fd_all_and_sync(fd, content, mode=mode, do_truncate=False)
    except BaseException as exc:
        try:
            os.close(fd)
        finally:
            try:
                _safe_unlink_regular(tmp_path)
            except (OSError, ValidationError):
                pass
        if isinstance(exc, OSError):
            raise ExecutionError(f"Failed to write temporary secure file: {exc}") from exc
        raise
    else:
        os.close(fd)
    return tmp_path


def atomic_write_secure_file(
    path: str | Path,
    content: str,
    *,
    mode: int = 0o600,
    force: bool = False,
    allow_overwrite: bool = False,
    config_dir: Path | None = None,
    check_managed_dir: bool = False,
) -> Path:
    """Write UTF-8 content securely with 0600 permissions, O_NOFOLLOW, and fchmod."""
    if not isinstance(content, str):
        raise ValidationError("Invalid file content: expected a string.")

    if not allow_overwrite:
        target, existed_before = _validate_output_target_with_state(
            path,
            config_dir=config_dir,
            force=force,
        )
        flags = os.O_WRONLY | os.O_CREAT | _O_NOFOLLOW | _O_NONBLOCK | (0 if force else os.O_EXCL)
        try:
            fd = os.open(target, flags, mode)
        except OSError as exc:
            if exc.errno == errno.EEXIST:
                raise ConflictError("Output file already exists. Use --force to overwrite.") from exc
            if exc.errno in (errno.ELOOP, errno.EISDIR, errno.ENXIO):
                raise ValidationError(
                    "Refusing symlink, directory, FIFO, socket, or special file target."
                ) from exc
            if exc.errno in (errno.ENOENT, errno.ENOTDIR):
                raise ConflictError("Output parent directory does not exist.") from exc
            raise ExecutionError(f"Failed to open output file for writing: {exc}") from exc

        created_new = (not force) or (not existed_before)
        try:
            _write_fd_all_and_sync(fd, content, mode=mode, do_truncate=True)
        except ValidationError:
            os.close(fd)
            raise
        except BaseException as exc:
            os.close(fd)
            if created_new:
                try:
                    _safe_unlink_regular(target)
                except (OSError, ValidationError):
                    pass
            if isinstance(exc, OSError):
                raise ExecutionError(f"Failed to write secure file: {exc}") from exc
            raise
        else:
            os.close(fd)
        return target

    # allow_overwrite=True: atomic temp-file write + os.replace inside a 0700 parent dir.
    raw_str = _validate_path_raw(path, label="output path")
    validate_output_path_syntax(raw_str)
    target = Path(raw_str)

    anchor_dir: Path | None = None
    if check_managed_dir:
        if config_dir is None:
            raise ValidationError("config_dir is required when check_managed_dir is True.")
        cfg_raw = _validate_path_raw(config_dir, label="config directory")
        cfg_path = Path(os.path.normpath(cfg_raw))
        try:
            _open_and_verify_dir_fd(cfg_path, mode=None)
        except FileNotFoundError:
            pass
        _assert_inside_config_dir(target, cfg_path)
        anchor_dir = cfg_path

    parent_dir = ensure_secure_dir(target.parent, mode=0o700, anchor=anchor_dir)
    _inspect_target_regular(target, missing_parent_is_conflict=False)

    temp_name = f".{target.name}.{secrets.token_hex(8)}.tmp"
    tmp_path = _create_exclusive_temp_and_write(parent_dir, temp_name, content, mode=mode)
    try:
        _inspect_target_regular(target, missing_parent_is_conflict=False)
        try:
            os.replace(tmp_path, target)
        except OSError as exc:
            if exc.errno in (errno.EISDIR, errno.ENOTDIR, errno.ELOOP):
                raise ValidationError("Refusing to overwrite non-regular target.") from exc
            raise ExecutionError(f"Failed to atomically replace target file: {exc}") from exc

        try:
            dir_fd = os.open(parent_dir, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW)
            try:
                os.fsync(dir_fd)
            except OSError as exc:
                if exc.errno != errno.EINVAL:
                    raise
            finally:
                os.close(dir_fd)
        except OSError as exc:
            raise ExecutionError(f"Failed to sync parent directory: {exc}") from exc
    except BaseException:
        try:
            _safe_unlink_regular(tmp_path)
        except (OSError, ValidationError):
            pass
        raise

    return target


def read_secure_file(path: Path | str) -> str:
    """Read UTF-8 text from a regular file securely, propagating FileNotFoundError."""
    raw_str = _validate_path_raw(path, label="file path")
    validate_output_path_syntax(raw_str)
    target = Path(raw_str)

    try:
        lst = os.lstat(target)
    except FileNotFoundError:
        raise
    except NotADirectoryError as exc:
        raise ValidationError("Target parent path is not a directory.") from exc
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            raise ValidationError("Refusing to read symlink or invalid path.") from exc
        raise ExecutionError(f"Failed to inspect file: {exc}") from exc
    if not stat.S_ISREG(lst.st_mode):
        raise ValidationError("Refusing to read symlink, directory, FIFO, or special file.")

    flags = os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK
    try:
        fd = os.open(target, flags)
    except FileNotFoundError:
        raise
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.EISDIR, errno.ENXIO):
            raise ValidationError("Refusing to read symlink, directory, FIFO, or special file.") from exc
        raise ExecutionError(f"Failed to open file for reading: {exc}") from exc

    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode) or fst.st_ino != lst.st_ino or fst.st_dev != lst.st_dev:
            raise ValidationError("Refusing to read non-regular or replaced file.")
        chunks: list[bytes] = []
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            chunks.append(chunk)
        raw_bytes = b"".join(chunks)
    except OSError as exc:
        raise ExecutionError(f"Failed to read file: {exc}") from exc
    finally:
        os.close(fd)

    try:
        return raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ExecutionError("Failed to decode file as UTF-8.") from exc


def create_temp_secure_file(
    directory: Path | str,
    prefix: str,
    content: str,
    *,
    suffix: str = ".tmp",
    mode: int = 0o600,
) -> Path:
    """Create a 0600 non-.conf random temporary file inside a 0700 directory."""
    if not isinstance(prefix, str) or _has_control_char(prefix):
        raise ValidationError("Invalid temporary file prefix.")
    if ".." in prefix or _TEMP_PREFIX_RE.fullmatch(prefix) is None:
        raise ValidationError("Invalid temporary file prefix format.")

    if not isinstance(suffix, str) or _has_control_char(suffix):
        raise ValidationError("Invalid temporary file suffix.")
    if any(ch.isspace() for ch in suffix) or "/" in suffix or "\\" in suffix or ".." in suffix:
        raise ValidationError("Invalid temporary file suffix characters.")
    if suffix.lower().endswith(".conf"):
        raise ValidationError("Temporary file suffix must not end with '.conf'.")

    if not isinstance(content, str):
        raise ValidationError("Invalid temporary file content: expected a string.")

    sec_dir = ensure_secure_dir(directory, mode=0o700)
    temp_name = f".{prefix}.{secrets.token_hex(8)}{suffix}"
    if temp_name.lower().endswith(".conf"):
        raise ValidationError("Temporary file name must not end with '.conf'.")
    return _create_exclusive_temp_and_write(sec_dir, temp_name, content, mode=mode)


@contextmanager
def temp_secure_file(
    directory: Path | str,
    prefix: str,
    content: str,
    *,
    suffix: str = ".tmp",
    mode: int = 0o600,
) -> Iterator[Path]:
    """Context manager creating a 0600 non-.conf temp file and unlinking it in finally."""
    tmp_path = create_temp_secure_file(
        directory,
        prefix,
        content,
        suffix=suffix,
        mode=mode,
    )
    try:
        yield tmp_path
    finally:
        try:
            _safe_unlink_regular(tmp_path)
        except (OSError, ValidationError):
            pass


def secure_copy_file(
    src: Path | str,
    dst: Path | str,
    *,
    mode: int = 0o600,
    force: bool = False,
    allow_overwrite: bool = False,
) -> Path:
    """Copy a regular UTF-8 file securely without shutil.copy/copy2."""
    content = read_secure_file(src)
    return atomic_write_secure_file(
        dst,
        content,
        mode=mode,
        force=force,
        allow_overwrite=allow_overwrite,
    )


def _list_regular_conf_names(directory: Path) -> list[str]:
    """Return sorted *.conf entry names in a verified non-symlink directory."""
    _open_and_verify_dir_fd(directory, mode=None)
    with os.scandir(directory) as entries:
        return sorted(entry.name for entry in entries if entry.name.endswith(".conf"))


def snapshot_config_dir(config_dir: Path, dst_dir: Path, iface: str) -> Path:
    """Snapshot <iface>.conf and clients/*.conf into a 0700 directory with 0600 files."""
    valid_iface = validate_interface_name(iface)
    cfg_raw = _validate_path_raw(config_dir, label="config directory")
    dst_raw = _validate_path_raw(dst_dir, label="snapshot directory")

    cfg_path = Path(os.path.normpath(cfg_raw))
    dst_candidate = Path(os.path.normpath(dst_raw))

    cfg_abs, cfg_res = _paths_for_containment(cfg_path)
    dst_abs, dst_res = _paths_for_containment(dst_candidate)
    if dst_abs == cfg_abs or dst_res == cfg_res:
        raise ConflictError("Snapshot directory must not be the config directory itself.")

    cfg_clients_abs, cfg_clients_res = _paths_for_containment(cfg_path / "clients")
    if dst_abs == cfg_clients_abs or dst_res == cfg_clients_res:
        raise ConflictError("Snapshot directory must not be the clients directory.")

    cfg_exists = True
    try:
        _open_and_verify_dir_fd(cfg_path, mode=None)
    except FileNotFoundError:
        cfg_exists = False

    conf_name = f"{valid_iface}.conf"
    conf_text: str | None = None
    src_clients_exists = False
    client_contents: dict[str, str] = {}

    if cfg_exists:
        try:
            conf_text = read_secure_file(cfg_path / conf_name)
        except FileNotFoundError:
            conf_text = None

        src_clients = cfg_path / "clients"
        try:
            client_names = _list_regular_conf_names(src_clients)
            src_clients_exists = True
        except FileNotFoundError:
            client_names = []

        for name in client_names:
            client_contents[name] = read_secure_file(src_clients / name)

    dst_path = ensure_secure_dir(dst_candidate, mode=0o700)
    if conf_text is not None:
        atomic_write_secure_file(
            dst_path / conf_name,
            conf_text,
            mode=0o600,
            allow_overwrite=True,
            config_dir=dst_path,
            check_managed_dir=True,
        )

    if src_clients_exists:
        dst_clients = ensure_secure_dir(dst_path / "clients", mode=0o700, anchor=dst_path)
        for name, client_text in client_contents.items():
            atomic_write_secure_file(
                dst_clients / name,
                client_text,
                mode=0o600,
                allow_overwrite=True,
                config_dir=dst_path,
                check_managed_dir=True,
            )

    return dst_path


def restore_config_snapshot(snapshot_dir: Path, config_dir: Path, iface: str) -> None:
    """Restore <iface>.conf and clients/*.conf from snapshot while preserving backups/other ifaces."""
    valid_iface = validate_interface_name(iface)
    snap_raw = _validate_path_raw(snapshot_dir, label="snapshot directory")
    snap_path = Path(os.path.normpath(snap_raw))

    try:
        _open_and_verify_dir_fd(snap_path, mode=None)
    except FileNotFoundError as exc:
        raise ExecutionError("Snapshot directory does not exist.") from exc

    cfg_path = ensure_secure_dir(config_dir, mode=0o700)

    conf_name = f"{valid_iface}.conf"
    target_conf = cfg_path / conf_name
    try:
        snap_conf_text = read_secure_file(snap_path / conf_name)
    except FileNotFoundError:
        _safe_unlink_regular(target_conf, ignore_missing=True)
    else:
        atomic_write_secure_file(
            target_conf,
            snap_conf_text,
            mode=0o600,
            allow_overwrite=True,
            config_dir=cfg_path,
            check_managed_dir=True,
        )

    snap_clients_dir = snap_path / "clients"
    snap_clients: dict[str, str] = {}
    snap_clients_exists = True
    try:
        snap_client_names = _list_regular_conf_names(snap_clients_dir)
    except FileNotFoundError:
        snap_clients_exists = False
        snap_client_names = []

    for name in snap_client_names:
        snap_clients[name] = read_secure_file(snap_clients_dir / name)

    cfg_clients_dir = cfg_path / "clients"
    if snap_clients_exists:
        ensure_secure_dir(cfg_clients_dir, mode=0o700, anchor=cfg_path)
        for name, text in snap_clients.items():
            atomic_write_secure_file(
                cfg_clients_dir / name,
                text,
                mode=0o600,
                allow_overwrite=True,
                config_dir=cfg_path,
                check_managed_dir=True,
            )

    try:
        existing_names = _list_regular_conf_names(cfg_clients_dir)
    except FileNotFoundError:
        return

    for existing_name in existing_names:
        if existing_name not in snap_clients:
            _safe_unlink_regular(cfg_clients_dir / existing_name, ignore_missing=True)

    if not snap_clients_exists:
        try:
            with os.scandir(cfg_clients_dir) as entries:
                is_empty = next(entries, None) is None
            if is_empty:
                os.rmdir(cfg_clients_dir)
        except OSError:
            pass


def archive_config_dir(
    config_dir: Path,
    iface: str,
    *,
    timestamp: str | None = None,
) -> Path:
    """Archive <iface>.conf and clients/*.conf under backups/<iface>-<ts>/ without removing originals."""
    valid_iface = validate_interface_name(iface)
    cfg_raw = _validate_path_raw(config_dir, label="config directory")
    cfg_path = Path(os.path.normpath(cfg_raw))

    try:
        _open_and_verify_dir_fd(cfg_path, mode=None)
    except FileNotFoundError as exc:
        raise ConflictError("Config directory does not exist for archiving.") from exc

    if timestamp is None:
        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    else:
        if (
            not isinstance(timestamp, str)
            or _has_control_char(timestamp)
            or ".." in timestamp
            or _ARCHIVE_TIMESTAMP_RE.fullmatch(timestamp) is None
        ):
            raise ValidationError("Invalid archive timestamp format.")
        ts = timestamp

    backups_dir = ensure_secure_dir(cfg_path / "backups", mode=0o700, anchor=cfg_path)
    base_name = f"{valid_iface}-{ts}"

    archive_dir: Path | None = None
    for idx in range(10000):
        candidate_name = base_name if idx == 0 else f"{base_name}-{idx}"
        candidate_path = backups_dir / candidate_name
        try:
            os.mkdir(candidate_path, 0o700)
        except FileExistsError:
            continue
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                raise ValidationError("Invalid backups directory path.") from exc
            raise ExecutionError(f"Failed to create archive directory: {exc}") from exc
        _open_and_verify_dir_fd(candidate_path, mode=0o700)
        archive_dir = candidate_path
        break

    if archive_dir is None:
        raise ExecutionError("Failed to allocate unique archive directory name.")

    try:
        return snapshot_config_dir(cfg_path, archive_dir, valid_iface)
    except BaseException:
        try:
            os.rmdir(archive_dir)
        except OSError:
            pass
        raise


def redact_config_text(text: str, *, placeholder: str = REDACTED_VALUE) -> str:
    """Mask PrivateKey/PresharedKey lines unless value exactly matches non-secret placeholders."""
    if not isinstance(text, str):
        raise ValidationError("Invalid config text: expected a string.")
    if not isinstance(placeholder, str):
        raise ValidationError("Invalid redaction placeholder: expected a string.")
    if not text:
        return text

    output_chunks: list[str] = []
    for raw_match in _CRLF_SPLIT_RE.finditer(text):
        if not raw_match.group(0):
            continue
        line, eol = raw_match.group(1), raw_match.group(2)
        match = _SECRET_LINE_RE.match(line)
        if match is not None and match.group(2) not in _PRESERVED_KEY_PLACEHOLDERS:
            output_chunks.append(f"{match.group(1)}{placeholder}{eol}")
        else:
            output_chunks.append(raw_match.group(0))

    return "".join(output_chunks)
