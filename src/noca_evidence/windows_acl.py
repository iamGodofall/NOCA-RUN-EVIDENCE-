"""Windows private-file ACL enforcement.

Private files are protected by a protected DACL granting full access only to
the file owner and LocalSystem. Broad principals, inherited allow entries,
null DACLs and unknown ACE types are rejected.
"""
from __future__ import annotations

import ctypes
import os
from ctypes import wintypes
from pathlib import Path


_SE_FILE_OBJECT = 1
_OWNER_SECURITY_INFORMATION = 0x00000001
_DACL_SECURITY_INFORMATION = 0x00000004
_PROTECTED_DACL_SECURITY_INFORMATION = 0x80000000
_TOKEN_QUERY = 0x0008
_TOKEN_INFORMATION_CLASS_OWNER = 4
_FILE_READ_ATTRIBUTES = 0x0080
_READ_CONTROL = 0x00020000
_WRITE_DAC = 0x00040000
_FILE_SHARE_ALL = 0x00000007
_CREATE_NEW = 1
_OPEN_EXISTING = 3
_FILE_ATTRIBUTE_NORMAL = 0x80
_FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000
_FILE_ATTRIBUTE_REPARSE_POINT = 0x00000400
_FILE_ATTRIBUTE_DIRECTORY = 0x00000010
_FILE_TYPE_DISK = 0x0001
_ACL_SIZE_INFORMATION_CLASS = 2
_INHERITED_ACE = 0x10
_INHERITANCE_FLAGS = 0x0F
_SE_DACL_PROTECTED = 0x1000
_ACE_OBJECT_TYPE_PRESENT = 0x01
_ACE_INHERITED_OBJECT_TYPE_PRESENT = 0x02
_FILE_READ_DATA = 0x0001
_GENERIC_READ = 0x80000000
_GENERIC_WRITE = 0x40000000

_ALLOWED_ACE_TYPES = frozenset({0})
_DENIED_ACE_TYPES = frozenset({1})




class _SECURITY_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("nLength", wintypes.DWORD),
        ("lpSecurityDescriptor", ctypes.c_void_p),
        ("bInheritHandle", wintypes.BOOL),
    ]


class _TOKEN_OWNER_STRUCT(ctypes.Structure):
    _fields_ = [("Owner", ctypes.c_void_p)]


class _ACE_HEADER(ctypes.Structure):
    _fields_ = [
        ("AceType", wintypes.BYTE),
        ("AceFlags", wintypes.BYTE),
        ("AceSize", wintypes.WORD),
    ]


class _ACL_SIZE_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("AceCount", wintypes.DWORD),
        ("AclBytesInUse", wintypes.DWORD),
        ("AclBytesFree", wintypes.DWORD),
    ]


class _FILETIME(ctypes.Structure):
    _fields_ = [("dwLowDateTime", wintypes.DWORD), ("dwHighDateTime", wintypes.DWORD)]


class _FILE_BASIC_INFO(ctypes.Structure):
    _fields_ = [
        ("CreationTime", ctypes.c_longlong),
        ("LastAccessTime", ctypes.c_longlong),
        ("LastWriteTime", ctypes.c_longlong),
        ("ChangeTime", ctypes.c_longlong),
        ("FileAttributes", wintypes.DWORD),
    ]


class _BY_HANDLE_FILE_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("dwFileAttributes", wintypes.DWORD),
        ("ftCreationTime", _FILETIME),
        ("ftLastAccessTime", _FILETIME),
        ("ftLastWriteTime", _FILETIME),
        ("dwVolumeSerialNumber", wintypes.DWORD),
        ("nFileSizeHigh", wintypes.DWORD),
        ("nFileSizeLow", wintypes.DWORD),
        ("nNumberOfLinks", wintypes.DWORD),
        ("nFileIndexHigh", wintypes.DWORD),
        ("nFileIndexLow", wintypes.DWORD),
    ]


def _apis():
    if os.name != "nt":
        raise RuntimeError("Windows ACL APIs are only available on Windows")

    advapi = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)

    advapi.OpenProcessToken.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.HANDLE),
    ]
    advapi.OpenProcessToken.restype = wintypes.BOOL
    advapi.GetTokenInformation.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    ]
    advapi.GetTokenInformation.restype = wintypes.BOOL
    advapi.GetSecurityInfo.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
    ]
    advapi.GetSecurityInfo.restype = wintypes.DWORD
    advapi.GetSecurityDescriptorDacl.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(wintypes.BOOL),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(wintypes.BOOL),
    ]
    advapi.GetSecurityDescriptorDacl.restype = wintypes.BOOL
    advapi.GetSecurityDescriptorControl.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(wintypes.WORD),
        ctypes.POINTER(wintypes.DWORD),
    ]
    advapi.GetSecurityDescriptorControl.restype = wintypes.BOOL
    advapi.GetAclInformation.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.c_int,
    ]
    advapi.GetAclInformation.restype = wintypes.BOOL
    advapi.GetAce.argtypes = [
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    advapi.GetAce.restype = wintypes.BOOL
    advapi.EqualSid.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    advapi.EqualSid.restype = wintypes.BOOL
    advapi.IsValidSid.argtypes = [ctypes.c_void_p]
    advapi.IsValidSid.restype = wintypes.BOOL
    advapi.ConvertStringSidToSidW.argtypes = [
        wintypes.LPCWSTR,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    advapi.ConvertStringSidToSidW.restype = wintypes.BOOL
    advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(wintypes.DWORD),
    ]
    advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL
    advapi.SetSecurityInfo.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
    ]
    advapi.SetSecurityInfo.restype = wintypes.DWORD

    kernel.GetCurrentProcess.argtypes = []
    kernel.GetCurrentProcess.restype = wintypes.HANDLE
    kernel.GetFileType.argtypes = [wintypes.HANDLE]
    kernel.GetFileType.restype = wintypes.DWORD
    kernel.GetFileInformationByHandle.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(_BY_HANDLE_FILE_INFORMATION),
    ]
    kernel.GetFileInformationByHandle.restype = wintypes.BOOL
    kernel.GetFileInformationByHandleEx.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
    ]
    kernel.GetFileInformationByHandleEx.restype = wintypes.BOOL
    kernel.CreateFileW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    ]
    kernel.CreateFileW.restype = wintypes.HANDLE
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel.CloseHandle.restype = wintypes.BOOL
    kernel.LocalFree.argtypes = [ctypes.c_void_p]
    kernel.LocalFree.restype = ctypes.c_void_p

    return advapi, kernel


def _current_token_owner_sid(advapi, kernel):
    """Return TOKEN_OWNER, the SID Windows assigns as the default file owner."""
    token = wintypes.HANDLE()
    if not advapi.OpenProcessToken(kernel.GetCurrentProcess(), _TOKEN_QUERY, ctypes.byref(token)):
        raise ValueError("current Windows token owner could not be read")
    try:
        needed = wintypes.DWORD()
        advapi.GetTokenInformation(
            token, _TOKEN_INFORMATION_CLASS_OWNER, None, 0, ctypes.byref(needed)
        )
        if needed.value < ctypes.sizeof(_TOKEN_OWNER_STRUCT):
            raise ValueError("current Windows token owner could not be read")
        buffer = ctypes.create_string_buffer(needed.value)
        if not advapi.GetTokenInformation(
            token, _TOKEN_INFORMATION_CLASS_OWNER, buffer, needed.value, ctypes.byref(needed)
        ):
            raise ValueError("current Windows token owner could not be read")
        owner_sid = ctypes.cast(
            buffer, ctypes.POINTER(_TOKEN_OWNER_STRUCT)
        ).contents.Owner
        if not owner_sid or not advapi.IsValidSid(owner_sid):
            raise ValueError("current Windows token owner SID is invalid")
        return buffer, ctypes.c_void_p(owner_sid)
    finally:
        kernel.CloseHandle(token)

def _sid_from_string(advapi, value: str):
    sid = ctypes.c_void_p()
    if not advapi.ConvertStringSidToSidW(value, ctypes.byref(sid)):
        raise ValueError("Windows security principal could not be resolved")
    return sid


def _file_identity(kernel, handle) -> tuple[int, int, int]:
    if kernel.GetFileType(handle) != _FILE_TYPE_DISK:
        raise ValueError("Windows handle must refer to a regular disk file")
    info = _BY_HANDLE_FILE_INFORMATION()
    if not kernel.GetFileInformationByHandle(handle, ctypes.byref(info)):
        raise ValueError("Windows file identity could not be checked")
    if info.dwFileAttributes & (_FILE_ATTRIBUTE_REPARSE_POINT | _FILE_ATTRIBUTE_DIRECTORY):
        raise ValueError("private file must be a regular non-reparse file")
    return (
        int(info.dwVolumeSerialNumber),
        int(info.nFileIndexHigh),
        int(info.nFileIndexLow),
    )


def _file_change_time(kernel, handle) -> int:
    """Return the Windows handle-level FILE_BASIC_INFO.ChangeTime value."""
    info = _FILE_BASIC_INFO()
    if not kernel.GetFileInformationByHandleEx(
        handle,
        0,  # FileBasicInfo
        ctypes.byref(info),
        ctypes.sizeof(info),
    ):
        raise ValueError("Windows file change time could not be checked")
    return int(info.ChangeTime)


def get_file_change_time_fd(descriptor: int) -> int:
    """Read FILE_BASIC_INFO.ChangeTime from an open regular disk-file descriptor."""
    if os.name != "nt":
        raise RuntimeError("Windows file change-time APIs are only available on Windows")

    import msvcrt

    try:
        handle = wintypes.HANDLE(msvcrt.get_osfhandle(descriptor))
    except OSError:
        raise ValueError("Windows file change time could not be checked") from None
    _, kernel = _apis()
    _check_regular_handle(kernel, handle)
    return _file_change_time(kernel, handle)


def _check_regular_handle(kernel, handle) -> None:
    _file_identity(kernel, handle)


def _validate_handle(handle) -> None:
    advapi, kernel = _apis()
    owner = ctypes.c_void_p()
    descriptor = ctypes.c_void_p()
    token_owner_buffer = None
    system_sid = None
    owner_rights_sid = None
    status = advapi.GetSecurityInfo(
        handle,
        _SE_FILE_OBJECT,
        _OWNER_SECURITY_INFORMATION | _DACL_SECURITY_INFORMATION,
        ctypes.byref(owner),
        None,
        None,
        None,
        ctypes.byref(descriptor),
    )
    if status != 0 or not descriptor.value:
        raise ValueError("private file security descriptor could not be read")

    try:
        control = wintypes.WORD()
        revision = wintypes.DWORD()
        if not advapi.GetSecurityDescriptorControl(
            descriptor, ctypes.byref(control), ctypes.byref(revision)
        ):
            raise ValueError("private file security descriptor control flags could not be read")
        if not control.value & _SE_DACL_PROTECTED:
            raise ValueError("private file DACL must be protected from inherited grants")

        token_owner_buffer, token_owner_sid = _current_token_owner_sid(advapi, kernel)
        if not advapi.EqualSid(owner, token_owner_sid):
            raise ValueError("private file owner must match the process token's default owner SID")

        present = wintypes.BOOL()
        dacl = ctypes.c_void_p()
        defaulted = wintypes.BOOL()
        if not advapi.GetSecurityDescriptorDacl(
            descriptor, ctypes.byref(present), ctypes.byref(dacl), ctypes.byref(defaulted)
        ):
            raise ValueError("private file DACL could not be read")
        if not present.value or not dacl.value:
            raise ValueError("private file must have an explicit non-null DACL")

        system_sid = _sid_from_string(advapi, "S-1-5-18")
        owner_rights_sid = _sid_from_string(advapi, "S-1-3-4")

        size_info = _ACL_SIZE_INFORMATION()
        if not advapi.GetAclInformation(
            dacl, ctypes.byref(size_info), ctypes.sizeof(size_info), _ACL_SIZE_INFORMATION_CLASS
        ):
            raise ValueError("private file DACL entries could not be read")

        owner_read_access = False
        for index in range(size_info.AceCount):
            ace_pointer = ctypes.c_void_p()
            if not advapi.GetAce(dacl, index, ctypes.byref(ace_pointer)) or not ace_pointer.value:
                raise ValueError("private file DACL entry could not be read")
            address = ace_pointer.value
            header = ctypes.cast(ace_pointer, ctypes.POINTER(_ACE_HEADER)).contents
            ace_type = int(header.AceType)

            if header.AceFlags & (_INHERITED_ACE | _INHERITANCE_FLAGS):
                raise ValueError("private file DACL must not contain inherited or inheritable entries")
            if ace_type in _DENIED_ACE_TYPES:
                continue
            if ace_type not in _ALLOWED_ACE_TYPES:
                raise ValueError("private file DACL contains an unsupported access entry")
            sid_offset = 8
            if header.AceSize < sid_offset + 8:
                raise ValueError("private file DACL contains a malformed access entry")
            mask = ctypes.c_uint32.from_address(address + 4).value
            ace_sid = ctypes.c_void_p(address + sid_offset)
            if not advapi.IsValidSid(ace_sid):
                raise ValueError("private file DACL contains an invalid security principal")

            is_system = bool(advapi.EqualSid(ace_sid, system_sid))
            is_owner_rights = bool(advapi.EqualSid(ace_sid, owner_rights_sid))
            if not (is_system or is_owner_rights):
                raise ValueError("private file ACL must grant access only to its owner and SYSTEM")
            if is_owner_rights and mask & (_FILE_READ_DATA | _GENERIC_READ):
                owner_read_access = True

        if not owner_read_access:
            raise ValueError("private file DACL does not grant read access to its owner")
    finally:
        if owner_rights_sid:
            kernel.LocalFree(owner_rights_sid)
        if system_sid:
            kernel.LocalFree(system_sid)
        if descriptor:
            kernel.LocalFree(descriptor)
        # Keep the token-owner SID buffer alive until after EqualSid has finished.
        _ = token_owner_buffer


def _apply_owner_system_dacl(handle) -> None:
    """Apply and verify the protected owner/SYSTEM DACL on an open handle."""
    advapi, kernel = _apis()
    descriptor = ctypes.c_void_p()
    try:
        if not advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW(
            "D:P(A;;FA;;;SY)(A;;FA;;;OW)",
            1,
            ctypes.byref(descriptor),
            None,
        ):
            raise ValueError("owner-only Windows DACL could not be created")
        present = wintypes.BOOL()
        dacl = ctypes.c_void_p()
        defaulted = wintypes.BOOL()
        if not advapi.GetSecurityDescriptorDacl(
            descriptor, ctypes.byref(present), ctypes.byref(dacl), ctypes.byref(defaulted)
        ) or not present.value or not dacl.value:
            raise ValueError("owner-only Windows DACL could not be read")
        status = advapi.SetSecurityInfo(
            handle,
            _SE_FILE_OBJECT,
            _DACL_SECURITY_INFORMATION | _PROTECTED_DACL_SECURITY_INFORMATION,
            None,
            None,
            dacl,
            None,
        )
        if status != 0:
            raise ValueError("owner-only Windows DACL could not be applied")
        _validate_handle(handle)
    finally:
        if descriptor:
            kernel.LocalFree(descriptor)



def open_regular_file_fd(path: str | os.PathLike[str]) -> int:
    """Open a regular file by handle without following a final Windows reparse point."""
    if os.name != "nt":
        return os.open(path, os.O_RDONLY | getattr(os, "O_BINARY", 0))

    import msvcrt

    target = Path(path)
    _, kernel = _apis()
    invalid_handle = ctypes.c_void_p(-1).value
    handle = kernel.CreateFileW(
        str(target),
        _GENERIC_READ,
        _FILE_SHARE_ALL,
        None,
        _OPEN_EXISTING,
        _FILE_FLAG_OPEN_REPARSE_POINT,
        None,
    )
    if handle == invalid_handle:
        error = ctypes.get_last_error()
        raise OSError(error, ctypes.FormatError(error), str(target))

    try:
        _check_regular_handle(kernel, handle)
        descriptor = msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
        handle = invalid_handle
        return descriptor
    except (OSError, ValueError, TypeError):
        raise ValueError("file must be a regular non-reparse file") from None
    finally:
        if handle != invalid_handle:
            kernel.CloseHandle(handle)



def open_private_file_fd(path: str | os.PathLike[str]) -> int:
    """Open a private file without following reparse points, then verify its DACL."""
    if os.name != "nt":
        return os.open(path, os.O_RDONLY | getattr(os, "O_BINARY", 0))

    target = Path(path)
    _, kernel = _apis()
    invalid_handle = ctypes.c_void_p(-1).value
    handle = kernel.CreateFileW(
        str(target),
        _GENERIC_READ,
        _FILE_SHARE_ALL,
        None,
        _OPEN_EXISTING,
        _FILE_FLAG_OPEN_REPARSE_POINT,
        None,
    )
    if handle == invalid_handle:
        raise ValueError("private file is unavailable")
    try:
        _check_regular_handle(kernel, handle)
        _validate_handle(handle)
        import msvcrt
        descriptor = msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
        handle = invalid_handle
        return descriptor
    except (OSError, ValueError, TypeError):
        raise ValueError("private file ACL must grant access only to its owner and SYSTEM") from None
    finally:
        if handle != invalid_handle:
            kernel.CloseHandle(handle)


def open_private_file_append_fd(path: str | os.PathLike[str]) -> int:
    """Open an existing owner/SYSTEM-only journal for append without following reparse points."""
    if os.name != "nt":
        flags = (
            os.O_WRONLY
            | os.O_APPEND
            | getattr(os, "O_BINARY", 0)
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_NONBLOCK", 0)
        )
        return os.open(path, flags)

    import msvcrt

    target = Path(path)
    _, kernel = _apis()
    invalid_handle = ctypes.c_void_p(-1).value
    handle = kernel.CreateFileW(
        str(target),
        _GENERIC_WRITE | _READ_CONTROL | _FILE_READ_ATTRIBUTES,
        _FILE_SHARE_ALL,
        None,
        _OPEN_EXISTING,
        _FILE_FLAG_OPEN_REPARSE_POINT,
        None,
    )
    if handle == invalid_handle:
        error = ctypes.get_last_error()
        raise OSError(error, ctypes.FormatError(error), str(target))

    try:
        _check_regular_handle(kernel, handle)
        _validate_handle(handle)
        descriptor = msvcrt.open_osfhandle(
            handle,
            os.O_WRONLY | os.O_APPEND | os.O_BINARY,
        )
        handle = invalid_handle
        return descriptor
    except (OSError, ValueError, TypeError):
        raise ValueError(
            "capture journal must be a regular disk file with an owner/SYSTEM-only DACL"
        ) from None
    finally:
        if handle != invalid_handle:
            kernel.CloseHandle(handle)


def create_private_file_fd(path: str | os.PathLike[str]) -> int:
    """Create a new private file with a protected owner/SYSTEM DACL before writing."""
    if os.name != "nt":
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
        return os.open(path, flags, 0o600)

    import msvcrt

    advapi, kernel = _apis()
    invalid_handle = ctypes.c_void_p(-1).value
    descriptor = ctypes.c_void_p()
    if not advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW(
        "D:P(A;;FA;;;SY)(A;;FA;;;OW)",
        1,
        ctypes.byref(descriptor),
        None,
    ):
        raise ValueError("owner-only Windows DACL could not be created")
    security_attributes = _SECURITY_ATTRIBUTES(
        ctypes.sizeof(_SECURITY_ATTRIBUTES),
        descriptor,
        False,
    )
    handle = kernel.CreateFileW(
        str(Path(path)),
        _GENERIC_WRITE | _READ_CONTROL | _FILE_READ_ATTRIBUTES,
        _FILE_SHARE_ALL,
        ctypes.byref(security_attributes),
        _CREATE_NEW,
        _FILE_ATTRIBUTE_NORMAL | _FILE_FLAG_OPEN_REPARSE_POINT,
        None,
    )
    if handle == invalid_handle:
        error = ctypes.get_last_error()
        kernel.LocalFree(descriptor)
        if error in (80, 183):
            raise FileExistsError(error, ctypes.FormatError(error), str(path))
        raise OSError(error, ctypes.FormatError(error), str(path))

    try:
        _check_regular_handle(kernel, handle)
        _validate_handle(handle)
        file_descriptor = msvcrt.open_osfhandle(handle, os.O_WRONLY | os.O_BINARY)
        handle = invalid_handle
        return file_descriptor
    except (OSError, ValueError, TypeError):
        # Do not unlink by pathname while the original handle is open. The
        # pathname might have been replaced after CreateFileW, and deleting it
        # here would risk removing an unrelated file. Leave the empty,
        # exclusively-created file for operator cleanup instead.
        raise ValueError("new private file could not be secured with an owner/SYSTEM DACL") from None
    finally:
        if handle != invalid_handle:
            kernel.CloseHandle(handle)
        kernel.LocalFree(descriptor)


def validate_private_file_fd(descriptor: int) -> None:
    """Reject a Windows file handle whose DACL grants access beyond owner/SYSTEM."""
    if os.name != "nt":
        return
    try:
        import msvcrt
        handle = wintypes.HANDLE(msvcrt.get_osfhandle(descriptor))
        _, kernel = _apis()
        _check_regular_handle(kernel, handle)
        _validate_handle(handle)
    except (OSError, ValueError, TypeError):
        raise ValueError("private file ACL must grant access only to its owner and SYSTEM") from None


def validate_private_file(path: str | os.PathLike[str]) -> None:
    """Open a path without following reparse points and validate its ACL."""
    if os.name != "nt":
        return
    descriptor = open_private_file_fd(path)
    try:
        validate_private_file_fd(descriptor)
    finally:
        os.close(descriptor)




def restrict_private_file(path: str | os.PathLike[str]) -> None:
    """Replace a Windows file DACL with owner/SYSTEM-only protected access."""
    if os.name != "nt":
        return
    target = Path(path)
    _, kernel = _apis()
    invalid_handle = ctypes.c_void_p(-1).value
    handle = kernel.CreateFileW(
        str(target),
        _READ_CONTROL | _WRITE_DAC | _FILE_READ_ATTRIBUTES,
        _FILE_SHARE_ALL,
        None,
        _OPEN_EXISTING,
        _FILE_FLAG_OPEN_REPARSE_POINT,
        None,
    )
    if handle == invalid_handle:
        raise ValueError("private file ACL could not be set")
    try:
        _check_regular_handle(kernel, handle)
        _apply_owner_system_dacl(handle)
    finally:
        kernel.CloseHandle(handle)
