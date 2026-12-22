"""Fail-closed HTTP reverse proxy with digest-only NOCA capture.

The proxy buffers bounded request and response entities in memory so the
capture record is fsynced before a response is released to the caller. It
preserves response bytes and SSE framing, but does not preserve time-to-first-
byte streaming. No payload or HTTP header is written to the journal.
"""
from __future__ import annotations

import hmac
import http.client
import http.server
import ipaddress
import json
import os
import re
from collections import deque
import socket
import stat
import ssl
import threading
import traceback
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit

from .collector import BodyDigest, CaptureJournal, StreamingBodyDigest


_DEFAULT_METHODS = frozenset({"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"})
_HOP_BY_HOP = frozenset({
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "proxy-connection", "te", "trailer", "transfer-encoding", "upgrade",
})
_SAFE_RESPONSE_HEADERS = frozenset({
    "content-type", "content-encoding", "content-disposition",
    "cache-control", "etag", "last-modified", "accept-ranges",
    "content-range", "vary", "retry-after", "www-authenticate",
    "expires", "date",
})
_SAFE_RESPONSE_X_HEADERS = frozenset({
    "x-request-id",
    "x-ratelimit-limit",
    "x-ratelimit-remaining",
    "x-ratelimit-reset",
    "x-ratelimit-used",
    "x-ratelimit-resource",
})
_SENSITIVE_REQUEST_HEADERS = frozenset({
    "api-key",
    "cf-connecting-ip",
    "cookie",
    "fastly-client-ip",
    "forwarded",
    "true-client-ip",
    "x-access-token",
    "x-api-key",
    "x-api-secret",
    "x-auth-token",
    "x-authentication-token",
    "x-authenticated-email",
    "x-authenticated-groups",
    "x-authenticated-user",
    "x-client-ip",
    "x-client-secret",
    "x-client-token",
    "x-envoy-external-address",
    "x-forwarded-client-cert",
    "x-forwarded-email",
    "x-forwarded-for",
    "x-forwarded-groups",
    "x-forwarded-host",
    "x-forwarded-port",
    "x-forwarded-proto",
    "x-forwarded-protocol",
    "x-forwarded-scheme",
    "x-forwarded-server",
    "x-forwarded-uid",
    "x-forwarded-user",
    "x-goog-api-key",
    "x-ms-token-aad-access-token",
    "x-noca-task-id",
    "x-original-forwarded-for",
    "x-original-host",
    "x-original-uri",
    "x-original-url",
    "x-real-ip",
    "x-remote-addr",
    "x-remote-groups",
    "x-remote-uid",
    "x-remote-user",
    "x-rewrite-url",
    "x-run-id",
    "x-session-token",
    "x-task-id",
    "x-user-email",
    "x-user-id",
    "x-user-name",
    "x-vault-token",
    "x-amz-security-token",
    "x-csrf-token",
    "x-xsrf-token",
})
_SENSITIVE_REQUEST_PREFIXES = (
    "x-authenticated-",
    "x-envoy-",
    "x-forwarded-",
    "x-remote-",
)


def _is_sensitive_request_header(name: str) -> bool:
    lowered = name.lower()
    return lowered in _SENSITIVE_REQUEST_HEADERS or lowered.startswith(
        _SENSITIVE_REQUEST_PREFIXES
    )
_ENV_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_HEADER_TOKEN = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_HEADER_VALUE = re.compile(r"[ \t\x21-\x7e\x80-\xff]*")


def _env_name(value: Any, field: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or not _ENV_NAME.fullmatch(value):
        raise ValueError(f"{field} must name an environment variable")
    return value


def _regular_file_path(value: Any, field: str, *, private: bool = False) -> Path:
    if not isinstance(value, str) or not value:
        raise ValueError(f"{field} must be a file path")
    path = Path(value).expanduser()
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"{field} must be a regular non-symlink file")
    try:
        metadata = path.stat()
    except OSError:
        raise ValueError(f"{field} is not accessible") from None
    if not stat.S_ISREG(metadata.st_mode):
        raise ValueError(f"{field} must be a regular file")
    if private and os.name != "nt" and metadata.st_mode & 0o077:
        raise ValueError(f"{field} permissions must not grant group or other access")
    if private and os.name == "nt":
        from .windows_acl import validate_private_file
        try:
            validate_private_file(path)
        except ValueError:
            raise ValueError(f"{field} ACL must grant access only to its owner and SYSTEM") from None
    return path.resolve()


def _secret_file(value: Any, field: str) -> Path | None:
    if value is None:
        return None
    if not isinstance(value, str) or not value:
        raise ValueError(f"{field} must be a credential file path")
    path = Path(value).expanduser()
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"{field} must be a regular non-symlink file")
    try:
        metadata = path.stat()
    except OSError:
        raise ValueError(f"{field} is not accessible") from None
    if not stat.S_ISREG(metadata.st_mode):
        raise ValueError(f"{field} must be a regular file")
    if os.name != "nt" and metadata.st_mode & 0o077:
        raise ValueError(f"{field} permissions must not grant group or other access")
    if os.name == "nt":
        from .windows_acl import validate_private_file
        try:
            validate_private_file(path)
        except ValueError:
            raise ValueError(f"{field} ACL must grant access only to its owner and SYSTEM") from None
    return path.resolve()


def _read_secret_file(path: Path) -> str:
    """Read a bounded credential snapshot and fail closed on metadata drift."""
    flags = (
        os.O_RDONLY
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    try:
        if os.name == "nt":
            from .windows_acl import open_private_file_fd
            descriptor = open_private_file_fd(path)
        else:
            descriptor = os.open(path, flags)
    except (OSError, ValueError):
        return ""

    try:
        with os.fdopen(descriptor, "rb", closefd=True) as stream:
            descriptor = -1
            before = os.fstat(stream.fileno())
            if not stat.S_ISREG(before.st_mode):
                return ""
            if os.name != "nt" and before.st_mode & 0o077:
                return ""

            change_time_before = None
            if os.name == "nt":
                from .windows_acl import get_file_change_time_fd
                change_time_before = get_file_change_time_fd(stream.fileno())

            raw = stream.read(4097)
            if len(raw) > 4096:
                return ""
            after = os.fstat(stream.fileno())
            if os.name != "nt" and after.st_mode & 0o077:
                return ""
            if os.name == "nt":
                from .windows_acl import validate_private_file_fd
                validate_private_file_fd(stream.fileno())

            try:
                path_after = os.stat(path, follow_symlinks=False)
            except OSError:
                return ""
            if stat.S_ISLNK(path_after.st_mode) or not stat.S_ISREG(path_after.st_mode):
                return ""

            change_time_after = None
            if os.name == "nt":
                from .windows_acl import get_file_change_time_fd
                change_time_after = get_file_change_time_fd(stream.fileno())

        def identity(metadata: os.stat_result) -> tuple[int, int, int, int, int, int | None]:
            # Windows st_ctime_ns is creation time. Use the handle-level value instead.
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
            identity(before) != identity(after)
            or identity(after) != identity(path_after)
            or len(raw) != after.st_size
            or (os.name == "nt" and change_time_before != change_time_after)
        ):
            return ""
        value = raw.decode("utf-8", errors="strict")
    except (OSError, UnicodeDecodeError, ValueError):
        return ""
    finally:
        if descriptor >= 0:
            os.close(descriptor)

    if value.endswith("\r\n"):
        value = value[:-2]
    elif value.endswith("\n"):
        value = value[:-1]
    if not value or any(char.isspace() or ord(char) < 32 or ord(char) == 127 for char in value):
        return ""
    return value


def _valid_tls_server_name(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        if len(value) > 253 or value.endswith(".") or not value:
            return False
        labels = value.split(".")
        return all(
            len(label) <= 63
            and re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?", label) is not None
            for label in labels
        )


def _positive_int(value: Any, field: str, *, minimum: int = 1, maximum: int = 1024 * 1024 * 1024) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
        raise ValueError(f"{field} must be an integer from {minimum} to {maximum}")
    return value


def _safe_prefix(value: Any) -> str:
    if not isinstance(value, str) or not value.startswith("/") or value == "/" or value.endswith("/"):
        raise ValueError("route prefix must be an absolute non-root path without a trailing slash")
    if "?" in value or "#" in value or "\\" in value or _CONTROL.search(value):
        raise ValueError("route prefix contains a forbidden character")
    if any(segment in (".", "..") for segment in value.split("/")):
        raise ValueError("route prefix must not contain dot segments")
    return value


@dataclass(frozen=True)
class ProxyRoute:
    name: str
    prefix: str
    upstream_url: str
    capture_type: str
    strip_prefix: bool
    allowed_methods: frozenset[str]
    target_label: str | None
    tls_ca_file: Path | None
    tls_server_name: str | None
    connect_host: str | None
    require_bearer_env: str | None
    require_bearer_file: Path | None
    upstream_bearer_env: str | None
    upstream_bearer_file: Path | None
    forward_authorization: bool

    @classmethod
    def from_dict(cls, value: Any) -> "ProxyRoute":
        if not isinstance(value, dict):
            raise ValueError("each proxy route must be an object")
        allowed = {
            "name", "prefix", "upstream_url", "capture_type", "strip_prefix",
            "allowed_methods", "target_label", "tls_ca_file", "tls_server_name",
            "connect_host", "require_bearer_env", "require_bearer_file",
            "upstream_bearer_env", "upstream_bearer_file", "forward_authorization",
        }
        extra = set(value) - allowed
        missing = {"name", "prefix", "upstream_url", "capture_type"} - set(value)
        if extra:
            raise ValueError("unknown proxy route fields: " + ", ".join(sorted(extra)))
        if missing:
            raise ValueError("missing proxy route fields: " + ", ".join(sorted(missing)))

        name = value["name"]
        if not isinstance(name, str) or not re.fullmatch(r"[a-z][a-z0-9_-]{0,39}", name):
            raise ValueError("route name must use 1-40 lowercase letters, digits, underscores or hyphens")
        prefix = _safe_prefix(value["prefix"])
        upstream_url = value["upstream_url"]
        if not isinstance(upstream_url, str) or len(upstream_url) > 2048:
            raise ValueError("upstream_url must be a non-empty HTTP(S) URL")
        parsed = urlsplit(upstream_url)
        if (
            parsed.scheme not in ("http", "https") or not parsed.hostname
            or parsed.username is not None or parsed.password is not None
            or parsed.query or parsed.fragment
        ):
            raise ValueError("upstream_url must be absolute HTTP(S), without credentials, query or fragment")
        try:
            _ = parsed.port
        except ValueError:
            raise ValueError("upstream_url has an invalid port") from None
        if parsed.scheme == "http":
            try:
                if not ipaddress.ip_address(parsed.hostname).is_loopback:
                    raise ValueError("plain HTTP upstreams are restricted to loopback addresses")
            except ValueError as exc:
                if "plain HTTP upstreams" in str(exc):
                    raise
                if parsed.hostname.lower() != "localhost":
                    raise ValueError("plain HTTP upstreams are restricted to loopback addresses") from None

        capture_type = value["capture_type"]
        if capture_type not in ("controller_exchange", "model_exchange"):
            raise ValueError("capture_type must be controller_exchange or model_exchange")
        strip_prefix = value.get("strip_prefix", True)
        if not isinstance(strip_prefix, bool):
            raise ValueError("strip_prefix must be a boolean")
        methods_value = value.get("allowed_methods", sorted(_DEFAULT_METHODS))
        if (
            not isinstance(methods_value, list) or not methods_value
            or any(not isinstance(x, str) or x not in _DEFAULT_METHODS for x in methods_value)
            or len(set(methods_value)) != len(methods_value)
        ):
            raise ValueError("allowed_methods must be a non-empty list of supported HTTP methods")
        target_label = value.get("target_label")
        if target_label is not None and (
            not isinstance(target_label, str) or not target_label or len(target_label) > 128
            or _CONTROL.search(target_label)
        ):
            raise ValueError("target_label must be a non-empty safe string of at most 128 characters")

        tls_ca_file = value.get("tls_ca_file")
        if tls_ca_file is not None:
            tls_ca_file = _regular_file_path(tls_ca_file, "tls_ca_file")

        tls_server_name = value.get("tls_server_name")
        if tls_server_name is not None:
            if (
                not isinstance(tls_server_name, str)
                or not tls_server_name
                or _CONTROL.search(tls_server_name)
                or not _valid_tls_server_name(tls_server_name)
            ):
                raise ValueError("tls_server_name must be a valid DNS name or IP address")
            if parsed.scheme != "https":
                raise ValueError("tls_server_name is only valid for HTTPS upstreams")

        connect_host = value.get("connect_host")
        if connect_host is not None:
            if not isinstance(connect_host, str):
                raise ValueError("connect_host must be a loopback IP address")
            try:
                if not ipaddress.ip_address(connect_host).is_loopback:
                    raise ValueError("connect_host is restricted to loopback addresses")
            except ValueError:
                raise ValueError("connect_host must be a loopback IP address") from None
            if parsed.scheme != "https" or tls_server_name is None:
                raise ValueError("connect_host requires HTTPS and an explicit tls_server_name")

        require_bearer_env = _env_name(value.get("require_bearer_env"), "require_bearer_env")
        require_bearer_file = _secret_file(value.get("require_bearer_file"), "require_bearer_file")
        upstream_bearer_env = _env_name(value.get("upstream_bearer_env"), "upstream_bearer_env")
        upstream_bearer_file = _secret_file(value.get("upstream_bearer_file"), "upstream_bearer_file")
        if require_bearer_env and require_bearer_file:
            raise ValueError("configure only one of require_bearer_env or require_bearer_file")
        if upstream_bearer_env and upstream_bearer_file:
            raise ValueError("configure only one of upstream_bearer_env or upstream_bearer_file")
        forward_authorization = value.get("forward_authorization", False)
        if not isinstance(forward_authorization, bool):
            raise ValueError("forward_authorization must be a boolean")
        if (upstream_bearer_env or upstream_bearer_file) and forward_authorization:
            raise ValueError("set forward_authorization=false when an upstream bearer credential is configured")

        return cls(
            name=name,
            prefix=prefix,
            upstream_url=upstream_url.rstrip("/"),
            capture_type=capture_type,
            strip_prefix=strip_prefix,
            allowed_methods=frozenset(methods_value),
            target_label=target_label,
            tls_ca_file=tls_ca_file,
            tls_server_name=tls_server_name,
            connect_host=connect_host,
            require_bearer_env=require_bearer_env,
            require_bearer_file=require_bearer_file,
            upstream_bearer_env=upstream_bearer_env,
            upstream_bearer_file=upstream_bearer_file,
            forward_authorization=forward_authorization,
        )


@dataclass(frozen=True)
class CaptureProxyConfig:
    listen_host: str
    listen_port: int
    tls_certificate: Path | None
    tls_private_key: Path | None
    max_request_bytes: int
    max_response_bytes: int
    timeout_seconds: float
    max_concurrent_requests: int
    max_active_connections: int
    max_total_buffer_bytes: int
    routes: tuple[ProxyRoute, ...]

    @classmethod
    def from_dict(cls, value: Any) -> "CaptureProxyConfig":
        if not isinstance(value, dict):
            raise ValueError("proxy configuration must be an object")
        allowed = {
            "listen_host", "listen_port", "tls_certificate", "tls_private_key",
            "max_request_bytes", "max_response_bytes", "timeout_seconds",
            "max_concurrent_requests", "max_active_connections",
            "max_total_buffer_bytes", "routes",
        }
        extra = set(value) - allowed
        if extra:
            raise ValueError("unknown proxy configuration fields: " + ", ".join(sorted(extra)))
        host = value.get("listen_host", "127.0.0.1")
        if not isinstance(host, str) or not host or _CONTROL.search(host):
            raise ValueError("listen_host must be a valid host string")
        port = _positive_int(value.get("listen_port", 8091), "listen_port", minimum=0, maximum=65535)
        cert = value.get("tls_certificate")
        key = value.get("tls_private_key")
        if (cert is None) != (key is None):
            raise ValueError("tls_certificate and tls_private_key must be supplied together")
        if cert is not None:
            cert = _regular_file_path(cert, "tls_certificate")
            key = _regular_file_path(key, "tls_private_key", private=True)

        try:
            address = ipaddress.ip_address(host)
            loopback = address.is_loopback
        except ValueError:
            loopback = host.lower() == "localhost"
        raw_routes = value.get("routes")
        if not isinstance(raw_routes, list) or not raw_routes:
            raise ValueError("routes must be a non-empty array")
        routes = tuple(ProxyRoute.from_dict(item) for item in raw_routes)
        prefixes = [route.prefix for route in routes]
        names = [route.name for route in routes]
        if len(set(prefixes)) != len(prefixes) or len(set(names)) != len(names):
            raise ValueError("proxy route names and prefixes must be unique")
        if not loopback and (
            cert is None
            or any(route.require_bearer_env is None and route.require_bearer_file is None for route in routes)
        ):
            raise ValueError("non-loopback listeners require TLS and bearer authentication on every route")

        timeout = value.get("timeout_seconds", 180.0)
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not 0 < timeout <= 3600:
            raise ValueError("timeout_seconds must be greater than 0 and no more than 3600")
        concurrent = _positive_int(value.get("max_concurrent_requests", 2), "max_concurrent_requests", maximum=64)
        active_connections = _positive_int(
            value.get("max_active_connections", 16),
            "max_active_connections",
            maximum=256,
        )
        if active_connections < concurrent:
            raise ValueError("max_active_connections must be at least max_concurrent_requests")
        request_limit = _positive_int(value.get("max_request_bytes", 32 * 1024 * 1024), "max_request_bytes")
        response_limit = _positive_int(value.get("max_response_bytes", 64 * 1024 * 1024), "max_response_bytes")
        buffer_budget = _positive_int(
            value.get("max_total_buffer_bytes", 1024 * 1024 * 1024),
            "max_total_buffer_bytes",
            maximum=2 * 1024 * 1024 * 1024,
        )
        # Reserve a conservative 2x allowance for immutable copies while
        # converting bounded bytearrays into bytes objects for HTTP delivery.
        worst_case_buffer = 2 * concurrent * (request_limit + response_limit)
        if worst_case_buffer > buffer_budget:
            raise ValueError(
                "configured request/response limits and concurrency exceed max_total_buffer_bytes"
            )
        return cls(
            listen_host=host,
            listen_port=port,
            tls_certificate=cert,
            tls_private_key=key,
            max_request_bytes=request_limit,
            max_response_bytes=response_limit,
            timeout_seconds=float(timeout),
            max_concurrent_requests=concurrent,
            max_active_connections=active_connections,
            max_total_buffer_bytes=buffer_budget,
            routes=tuple(sorted(routes, key=lambda route: len(route.prefix), reverse=True)),
        )

    def validate_runtime(self) -> None:
        """Validate certificate material and upstream trust bundles before serving."""
        if self.tls_certificate and self.tls_private_key:
            certificate = _regular_file_path(str(self.tls_certificate), "tls_certificate")
            private_key = _regular_file_path(
                str(self.tls_private_key), "tls_private_key", private=True
            )
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            try:
                context.load_cert_chain(
                    certfile=str(certificate),
                    keyfile=str(private_key),
                )
            except (OSError, ssl.SSLError, ValueError):
                raise ValueError("listener certificate and private key could not be loaded or do not match") from None

        for route in self.routes:
            if urlsplit(route.upstream_url).scheme == "https":
                ca_file = (
                    _regular_file_path(str(route.tls_ca_file), "tls_ca_file")
                    if route.tls_ca_file else None
                )
                try:
                    context = ssl.create_default_context(
                        cafile=str(ca_file) if ca_file else None
                    )
                    context.minimum_version = ssl.TLSVersion.TLSv1_2
                except (OSError, ssl.SSLError, ValueError):
                    raise ValueError(f"upstream CA bundle for route {route.name} could not be loaded") from None

    @classmethod
    def load(cls, path: str | os.PathLike[str]) -> "CaptureProxyConfig":
        from .core import load_json
        raw = load_json(str(path))
        return cls.from_dict(raw)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(
        self,
        host: str,
        port: int,
        *,
        context: ssl.SSLContext,
        timeout: float,
        connect_host: str | None = None,
        server_hostname: str | None = None,
    ):
        super().__init__(host, port=port, context=context, timeout=timeout)
        self._connect_host = connect_host or host
        self._server_hostname_override = server_hostname

    def connect(self) -> None:
        sock = self._create_connection(
            (self._connect_host, self.port), self.timeout, self.source_address
        )
        self.sock = self._context.wrap_socket(
            sock, server_hostname=self._server_hostname_override or self.host
        )


def _safe_request_path(raw_target: str) -> tuple[str, str]:
    if not isinstance(raw_target, str) or not raw_target.startswith("/") or raw_target.startswith("//"):
        raise ValueError("origin-form request target required")
    if _CONTROL.search(raw_target) or "\\" in raw_target:
        raise ValueError("request path contains a forbidden character")
    parsed = urlsplit(raw_target)
    decoded = parsed.path
    for _ in range(5):
        next_decoded = unquote(decoded)
        if next_decoded == decoded:
            break
        decoded = next_decoded
        if "\\" in decoded or _CONTROL.search(decoded):
            raise ValueError("decoded request path is invalid")
        if any(part in (".", "..") for part in decoded.split("/")):
            raise ValueError("request path contains a dot segment")
    else:
        if unquote(decoded) != decoded:
            raise ValueError("request path has excessive nested percent-encoding")
    if (
        not decoded.startswith("/")
        or "//" in decoded
        or "\\" in decoded
        or "?" in decoded
        or "#" in decoded
        or _CONTROL.search(decoded)
    ):
        raise ValueError("decoded request path is invalid")
    if any(part in (".", "..") for part in decoded.split("/")):
        raise ValueError("request path contains a dot segment")
    return parsed.path, parsed.query


def _route_for(config: CaptureProxyConfig, request_path: str) -> ProxyRoute | None:
    for route in config.routes:
        if request_path == route.prefix or request_path.startswith(route.prefix + "/"):
            return route
    return None


def _resolve_upstream_address(host: str, port: int, *, allow_loopback: bool) -> str:
    """Resolve once, reject forbidden address classes, and return a pinned IP."""
    try:
        records = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError:
        raise OSError("upstream hostname resolution failed") from None
    addresses = list(dict.fromkeys(record[4][0] for record in records))
    if not addresses:
        raise OSError("upstream hostname resolved to no stream addresses")
    for address in addresses:
        try:
            parsed_address = ipaddress.ip_address(address)
        except ValueError:
            raise OSError("upstream hostname returned an invalid address") from None
        if allow_loopback:
            permitted = parsed_address.is_loopback
        else:
            permitted = parsed_address.is_global
        if not permitted:
            raise OSError("upstream hostname resolved outside its permitted address scope")
    return addresses[0]


def _upstream_target(route: ProxyRoute, request_path: str, query: str) -> tuple[str, int | None, bool, str]:
    parsed = urlsplit(route.upstream_url)
    route_path = request_path[len(route.prefix):] if route.strip_prefix else request_path
    if not route_path:
        route_path = "/"
    base_path = parsed.path.rstrip("/")
    path = (base_path + route_path) or "/"
    if not path.startswith("/"):
        path = "/" + path
    if query:
        path += "?" + query
    return parsed.hostname or "", parsed.port, parsed.scheme == "https", path


def _parse_upstream_content_length(
    values: list[str],
    *,
    has_transfer_encoding: bool = False,
) -> int | None:
    """Parse upstream response framing without accepting ambiguous lengths."""
    if values and has_transfer_encoding:
        raise http.client.HTTPException("conflicting upstream response framing")
    if not values:
        return None
    if len(values) != 1:
        raise http.client.HTTPException("ambiguous upstream Content-Length")
    raw_value = values[0].strip(" \t")
    if not raw_value.isascii() or not raw_value.isdigit():
        raise http.client.HTTPException("invalid upstream Content-Length")
    try:
        return int(raw_value, 10)
    except ValueError:
        raise http.client.HTTPException("invalid upstream Content-Length") from None


def _bearer_matches(
    header: str | None,
    environment_name: str | None,
    secret_file: Path | None,
) -> bool:
    if environment_name:
        expected = os.environ.get(environment_name, "")
        if not expected or "\r" in expected or "\n" in expected:
            return False
    elif secret_file:
        expected = _read_secret_file(secret_file)
        if not expected:
            return False
    else:
        return False
    if not header or not header.startswith("Bearer "):
        return False
    supplied = header[7:]
    return hmac.compare_digest(supplied.encode("utf-8"), expected.encode("utf-8"))


class _ThreadingHTTPServer(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False
    request_queue_size = 64

    def __init__(self, server_address, request_handler_class, *, max_active_connections: int):
        self._connection_slots = threading.BoundedSemaphore(max_active_connections)
        super().__init__(server_address, request_handler_class)

    def process_request(self, request, client_address):
        if not self._connection_slots.acquire(blocking=False):
            self.rejected_connections += 1
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._connection_slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._connection_slots.release()


def create_capture_proxy_server(
    config: CaptureProxyConfig,
    journal: CaptureJournal,
) -> _ThreadingHTTPServer:
    """Create, but do not start, the HTTP server. Exposed for deterministic tests."""
    config.validate_runtime()
    semaphore = threading.BoundedSemaphore(config.max_concurrent_requests)

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "NOCA-Run-Evidence-Proxy"
        sys_version = ""

        def setup(self) -> None:
            super().setup()
            self.connection.settimeout(config.timeout_seconds)

        def log_message(self, fmt: str, *args: Any) -> None:
            # Never emit URLs, query strings, headers, request bodies or errors.
            return

        def handle_expect_100(self) -> bool:
            try:
                request_path, _ = _safe_request_path(self.path)
                route = _route_for(config, request_path)
            except ValueError:
                route = None
                request_path = "/"
            if route is not None:
                if not self._record_not_attempted(route, request_path):
                    self._respond_json(503, {"error": "evidence_commit_failed", "outcome": "unknown"})
                    return False
            self._respond_json(417, {"error": "expect_continue_not_supported"})
            return False

        def do_GET(self) -> None:
            self._proxy()

        def do_HEAD(self) -> None:
            self._proxy()

        def do_POST(self) -> None:
            self._proxy()

        def do_PUT(self) -> None:
            self._proxy()

        def do_PATCH(self) -> None:
            self._proxy()

        def do_DELETE(self) -> None:
            self._proxy()

        def do_OPTIONS(self) -> None:
            self._proxy()

        def do_CONNECT(self) -> None:
            self._respond_json(405, {"error": "method_not_allowed"})

        def _respond_json(self, status: int, payload: dict[str, Any]) -> None:
            body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Connection", "close")
            self.end_headers()
            self.close_connection = True
            if self.command != "HEAD":
                try:
                    self.wfile.write(body)
                except (BrokenPipeError, ConnectionResetError):
                    pass

        def _correlation_id(self) -> str | None:
            values = self.headers.get_all("X-Request-ID") or []
            if len(values) != 1:
                return None
            value = values[0]
            if value and len(value) <= 256 and not _CONTROL.search(value):
                return value
            return None

        def _record_not_attempted(self, route: ProxyRoute, request_path: str) -> bool:
            try:
                journal.append_exchange(
                    capture_type=route.capture_type,
                    boundary=route.name,
                    method=self.command,
                    path=request_path,
                    request_body=None,
                    response_body=None,
                    outcome="not_attempted",
                    target_label=route.target_label,
                    correlation_id=self._correlation_id(),
                )
                return True
            except Exception:
                return False

        def _proxy(self) -> None:
            try:
                request_path, query = _safe_request_path(self.path)
            except ValueError:
                self._respond_json(400, {"error": "invalid_request_target"})
                return

            if request_path == "/health":
                try:
                    remote_is_loopback = ipaddress.ip_address(self.client_address[0]).is_loopback
                except ValueError:
                    remote_is_loopback = False
                if not remote_is_loopback:
                    self._respond_json(404, {"error": "route_not_found"})
                    return
                self._respond_json(200, {
                    "status": "ok",
                    "routes": [route.name for route in config.routes],
                    "capture": "digest_only",
                    "response_delivery": "buffered_before_release",
                    "rejected_connections": server.rejected_connections,
                    "diagnostic_records_retained": len(server.diagnostics),
                    "diagnostic_retention_limit": server.diagnostics.maxlen,
                })
                return

            route = _route_for(config, request_path)
            if route is None:
                self._respond_json(404, {"error": "route_not_found"})
                return
            if self.command not in route.allowed_methods:
                if not self._record_not_attempted(route, request_path):
                    self._respond_json(503, {"error": "evidence_commit_failed", "outcome": "unknown"})
                    return
                self._respond_json(405, {"error": "method_not_allowed"})
                return

            host_headers = self.headers.get_all("Host") or []
            if len(host_headers) > 1 or (
                self.request_version == "HTTP/1.1"
                and (len(host_headers) != 1 or not host_headers[0].strip())
            ):
                if not self._record_not_attempted(route, request_path):
                    self._respond_json(503, {"error": "evidence_commit_failed", "outcome": "unknown"})
                    return
                self._respond_json(400, {"error": "invalid_host_header"})
                return

            connection_tokens = {
                token.strip().lower()
                for header_value in (self.headers.get_all("Connection") or [])
                for token in header_value.split(",")
                if token.strip()
            }
            if self.headers.get("Upgrade") or "upgrade" in connection_tokens:
                if not self._record_not_attempted(route, request_path):
                    self._respond_json(503, {"error": "evidence_commit_failed", "outcome": "unknown"})
                    return
                self._respond_json(501, {"error": "protocol_upgrade_not_supported"})
                return

            authorization_headers = self.headers.get_all("Authorization") or []
            if len(authorization_headers) > 1:
                if not self._record_not_attempted(route, request_path):
                    self._respond_json(503, {"error": "evidence_commit_failed", "outcome": "unknown"})
                    return
                self._respond_json(401, {"error": "unauthorized"})
                return

            if self.headers.get_all("Expect"):
                if not self._record_not_attempted(route, request_path):
                    self._respond_json(503, {"error": "evidence_commit_failed", "outcome": "unknown"})
                    return
                self._respond_json(417, {"error": "expectation_not_supported"})
                return

            if (route.require_bearer_env or route.require_bearer_file) and not _bearer_matches(
                authorization_headers[0] if authorization_headers else None,
                route.require_bearer_env,
                route.require_bearer_file,
            ):
                if not self._record_not_attempted(route, request_path):
                    self._respond_json(503, {"error": "evidence_commit_failed", "outcome": "unknown"})
                    return
                self._respond_json(401, {"error": "unauthorized"})
                return

            transfer_encoding_headers = self.headers.get_all("Transfer-Encoding") or []
            if transfer_encoding_headers:
                if not self._record_not_attempted(route, request_path):
                    self._respond_json(503, {"error": "evidence_commit_failed", "outcome": "unknown"})
                    return
                self._respond_json(501, {"error": "transfer_encoding_not_supported"})
                return
            lengths = self.headers.get_all("Content-Length") or []
            if len(lengths) > 1:
                if not self._record_not_attempted(route, request_path):
                    self._respond_json(503, {"error": "evidence_commit_failed", "outcome": "unknown"})
                    return
                self._respond_json(400, {"error": "ambiguous_content_length"})
                return
            if lengths:
                raw_length = lengths[0].strip()
                if not raw_length.isascii() or not raw_length.isdigit():
                    body_length = -1
                else:
                    try:
                        body_length = int(raw_length, 10)
                    except ValueError:
                        body_length = -1
            else:
                body_length = 0
            if body_length < 0:
                if not self._record_not_attempted(route, request_path):
                    self._respond_json(503, {"error": "evidence_commit_failed", "outcome": "unknown"})
                    return
                self._respond_json(400, {"error": "invalid_content_length"})
                return
            if body_length > config.max_request_bytes:
                if not self._record_not_attempted(route, request_path):
                    self._respond_json(503, {"error": "evidence_commit_failed", "outcome": "unknown"})
                    return
                self._respond_json(413, {"error": "request_body_too_large"})
                return
            if not semaphore.acquire(timeout=0.1):
                if not self._record_not_attempted(route, request_path):
                    self._respond_json(503, {"error": "evidence_commit_failed", "outcome": "unknown"})
                    return
                self._respond_json(503, {"error": "capture_gateway_busy"})
                return

            started_ns = time.monotonic_ns()
            request_body: bytes | None = None
            response_digest: BodyDigest | None = None
            response_accumulator: StreamingBodyDigest | None = None
            response_captured_bytes = 0
            status_code: int | None = None
            response_started = False
            upstream_attempted = False
            response_headers: list[tuple[str, str]] = []
            response_payload: bytes | None = None
            response_too_large = False
            response_incomplete = False
            expected_response_bytes: int | None = None
            upstream_error = False
            connection: http.client.HTTPConnection | None = None
            try:
                if body_length:
                    collected = bytearray()
                    remaining = body_length
                    while remaining:
                        chunk = self.rfile.read(min(64 * 1024, remaining))
                        if not chunk:
                            raise ConnectionError("incomplete request body")
                        collected.extend(chunk)
                        remaining -= len(chunk)
                    request_body = bytes(collected)
                    collected.clear()
                elif lengths:
                    request_body = b""

                host, port, is_https, target = _upstream_target(route, request_path, query)
                parsed_upstream = urlsplit(route.upstream_url)
                effective_port = port or (443 if is_https else 80)
                if route.connect_host:
                    # Explicit loopback pinning is reserved for controlled local
                    # TLS deployments and tests with a separately configured SNI.
                    resolved_address = route.connect_host
                else:
                    resolved_address = _resolve_upstream_address(
                        host, effective_port, allow_loopback=not is_https
                    )
                if is_https:
                    tls_context = ssl.create_default_context(
                        cafile=str(route.tls_ca_file) if route.tls_ca_file else None
                    )
                    tls_context.minimum_version = ssl.TLSVersion.TLSv1_2
                    connection = _PinnedHTTPSConnection(
                        host,
                        effective_port,
                        context=tls_context,
                        timeout=config.timeout_seconds,
                        connect_host=resolved_address,
                        server_hostname=route.tls_server_name,
                    )
                else:
                    connection = http.client.HTTPConnection(
                        resolved_address, effective_port, timeout=config.timeout_seconds
                    )

                incoming_connection_tokens = {
                    token.strip().lower()
                    for header_value in (self.headers.get_all("Connection") or [])
                    for token in header_value.split(",")
                    if token.strip()
                }
                blocked = set(
                    _HOP_BY_HOP
                    | _SENSITIVE_REQUEST_HEADERS
                    | incoming_connection_tokens
                    | {"host", "content-length"}
                )
                if not route.forward_authorization:
                    blocked.add("authorization")
                outbound_headers: dict[str, str] = {}
                for key, value in self.headers.items():
                    if (
                        key.lower() not in blocked
                        and not _is_sensitive_request_header(key)
                    ):
                        outbound_headers[key] = value
                outbound_headers["Host"] = parsed_upstream.netloc
                outbound_headers["Connection"] = "close"
                if request_body is not None:
                    outbound_headers["Content-Length"] = str(len(request_body))
                if route.upstream_bearer_env or route.upstream_bearer_file:
                    upstream_bearer = (
                        os.environ.get(route.upstream_bearer_env, "")
                        if route.upstream_bearer_env
                        else _read_secret_file(route.upstream_bearer_file)
                    )
                    if not upstream_bearer or "\r" in upstream_bearer or "\n" in upstream_bearer:
                        raise RuntimeError("configured upstream credential is unavailable")
                    outbound_headers["Authorization"] = "Bearer " + upstream_bearer

                upstream_attempted = True
                connection.request(
                    self.command,
                    target,
                    body=request_body,
                    headers=outbound_headers,
                )
                upstream = connection.getresponse()
                status_code = upstream.status
                response_started = True
                response_accumulator = StreamingBodyDigest()
                response_buffer = bytearray()
                upstream_headers = upstream.getheaders()
                upstream_headers_by_name: dict[str, list[str]] = {}
                for header_name, header_value in upstream_headers:
                    upstream_headers_by_name.setdefault(header_name.lower(), []).append(header_value)
                content_lengths = [
                    value
                    for key, value in upstream_headers
                    if key.lower() == "content-length"
                ]
                expected_response_bytes = _parse_upstream_content_length(
                    content_lengths,
                    has_transfer_encoding=bool(upstream_headers_by_name.get("transfer-encoding")),
                )
                response_headers = [
                    (key, value)
                    for key, value in upstream_headers
                    if key.lower() not in _HOP_BY_HOP
                    and key.lower() not in {
                        token.strip().lower()
                        for header_value in (upstream_headers_by_name.get("connection", []))
                        for token in header_value.split(",")
                        if token.strip()
                    }
                    and key.lower() != "content-length"
                ]
                response_has_body = self.command != "HEAD" and status_code not in (101, 204, 205, 304)
                while response_has_body:
                    remaining_capture = config.max_response_bytes - response_captured_bytes
                    read_size = min(64 * 1024, max(1, remaining_capture + 1))
                    chunk = upstream.read(read_size)
                    if not chunk:
                        break
                    if len(chunk) > remaining_capture:
                        if remaining_capture > 0:
                            prefix = chunk[:remaining_capture]
                            response_accumulator.update(prefix)
                            response_captured_bytes += len(prefix)
                        response_too_large = True
                        response_incomplete = True
                        response_buffer.clear()
                        break
                    response_accumulator.update(chunk)
                    response_captured_bytes += len(chunk)
                    response_buffer.extend(chunk)
                if (
                    response_has_body
                    and expected_response_bytes is not None
                    and response_captured_bytes != expected_response_bytes
                ):
                    response_incomplete = True
                response_digest = response_accumulator.finish()
                response_payload = bytes(response_buffer) if not response_incomplete else None
                response_buffer.clear()
            except (OSError, http.client.HTTPException, ssl.SSLError, socket.timeout, TimeoutError, ConnectionError) as exc:
                frame = traceback.extract_tb(exc.__traceback__)[-1]
                server.diagnostics.append({
                    "route": route.name,
                    "error_type": type(exc).__name__,
                    "location": f"{Path(frame.filename).name}:{frame.lineno}:{frame.name}",
                })
                if response_started and response_accumulator is not None:
                    # IncompleteRead keeps the bytes received in its partial
                    # attribute. Include only the still-permitted prefix.
                    partial = getattr(exc, "partial", b"")
                    if isinstance(partial, bytes) and partial:
                        remaining_capture = config.max_response_bytes - response_captured_bytes
                        if remaining_capture > 0:
                            prefix = partial[:remaining_capture]
                            response_accumulator.update(prefix)
                            response_captured_bytes += len(prefix)
                        if len(partial) > remaining_capture:
                            response_too_large = True
                    response_digest = response_accumulator.finish()
                    response_incomplete = True
                    response_payload = None
                else:
                    upstream_error = True
            except Exception as exc:
                # Record only the exception class and source location. Never
                # log a URL, header, body, token, full path or exception text.
                frame = traceback.extract_tb(exc.__traceback__)[-1]
                server.diagnostics.append({
                    "route": route.name,
                    "error_type": type(exc).__name__,
                    "location": f"{Path(frame.filename).name}:{frame.lineno}:{frame.name}",
                })
                if response_started and response_accumulator is not None:
                    response_digest = response_accumulator.finish()
                    response_incomplete = True
                    response_payload = None
                else:
                    upstream_error = True
            finally:
                if connection is not None:
                    try:
                        connection.close()
                    except OSError:
                        pass

            # Keep the in-flight slot until buffered request/response bytes
            # have been journaled and released to the caller. Releasing here
            # would let completed-but-undelivered responses exceed the memory
            # budget based on max_concurrent_requests.
            elapsed_ns = time.monotonic_ns() - started_ns
            try:
                if not response_started or status_code is None or response_digest is None:
                    journal.append_exchange(
                        capture_type=route.capture_type,
                        boundary=route.name,
                        method=self.command,
                        path=request_path,
                        request_body=request_body if upstream_attempted else None,
                        response_body=None,
                        outcome="transport_error" if upstream_attempted else "not_attempted",
                        target_label=route.target_label,
                        correlation_id=self._correlation_id(),
                        elapsed_ns=elapsed_ns,
                    )
                    request_body = None
                    semaphore.release()
                    self._respond_json(
                        502 if upstream_attempted else 400,
                        {
                            "error": "upstream_exchange_failed" if upstream_attempted else "request_not_forwarded",
                            "outcome": "transport_error" if upstream_attempted else "not_attempted",
                        },
                    )
                    return

                outcome = "response_incomplete" if response_incomplete else "response_received"
                journal.append_exchange(
                    capture_type=route.capture_type,
                    boundary=route.name,
                    method=self.command,
                    path=request_path,
                    request_body=request_body,
                    response_body=response_digest,
                    outcome=outcome,
                    status_code=status_code,
                    target_label=route.target_label,
                    correlation_id=self._correlation_id(),
                    elapsed_ns=elapsed_ns,
                )
            except Exception:
                request_body = None
                response_payload = None
                semaphore.release()
                self._respond_json(503, {"error": "evidence_commit_failed", "outcome": "unknown"})
                return

            if 100 <= status_code < 200 or (300 <= status_code < 400 and status_code != 304):
                if status_code == 101:
                    blocked_error = "upstream_protocol_upgrade_blocked"
                elif 100 <= status_code < 200:
                    blocked_error = "upstream_informational_response_blocked"
                else:
                    blocked_error = "upstream_redirect_blocked"
                request_body = None
                response_payload = None
                semaphore.release()
                self._respond_json(502, {
                    "error": blocked_error,
                    "upstream_status": status_code,
                    "outcome": "response_received",
                })
                return

            if response_incomplete:
                request_body = None
                response_payload = None
                semaphore.release()
                self._respond_json(502, {
                    "error": (
                        "upstream_response_exceeds_capture_limit"
                        if response_too_large else "upstream_response_incomplete"
                    ),
                    "upstream_status": status_code,
                    "captured_response_bytes": response_digest.byte_count,
                    "outcome": "response_incomplete",
                })
                return

            try:
                self.send_response(status_code)
                for key, value in response_headers:
                    # Header values from an upstream are untrusted. Reject control
                    # characters rather than allowing response splitting.
                    if (
                        not _HEADER_TOKEN.fullmatch(key)
                        or not _HEADER_VALUE.fullmatch(value)
                    ):
                        continue
                    response_header_name = key.lower()
                    if (
                        response_header_name in _SAFE_RESPONSE_HEADERS
                        or response_header_name in _SAFE_RESPONSE_X_HEADERS
                    ):
                        self.send_header(key, value)
                if status_code not in (204, 304, 205):
                    delivered_length = (
                        expected_response_bytes
                        if self.command == "HEAD" and expected_response_bytes is not None
                        else len(response_payload or b"")
                    )
                    self.send_header("Content-Length", str(delivered_length))
                self.send_header("Connection", "close")
                self.end_headers()
                self.close_connection = True
                if self.command != "HEAD" and response_payload:
                    try:
                        self.wfile.write(response_payload)
                    except (BrokenPipeError, ConnectionResetError):
                        pass
            finally:
                request_body = None
                response_payload = None
                semaphore.release()

    server = _ThreadingHTTPServer(
        (config.listen_host, config.listen_port),
        Handler,
        max_active_connections=config.max_active_connections,
    )
    # Diagnostic retention is intentionally bounded. Each item contains only
    # route name, exception class and source location.
    server.diagnostics = deque(maxlen=128)
    server.rejected_connections = 0
    if config.tls_certificate and config.tls_private_key:
        try:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            context.load_cert_chain(
                str(config.tls_certificate),
                str(config.tls_private_key),
            )
            server.socket = context.wrap_socket(server.socket, server_side=True)
        except BaseException:
            server.server_close()
            raise
    return server


def serve_capture_proxy(
    config: CaptureProxyConfig,
    journal_path: str | os.PathLike[str],
    *,
    collector_id: str | None = None,
) -> None:
    """Run the configured capture gateway until interrupted."""
    journal = CaptureJournal(journal_path, collector_id=collector_id)
    # Do not clean up a failed startup by unlinking the journal pathname.
    # The path might have been replaced after exclusive creation. Leave the
    # empty owner-only file for operator review instead of risking deletion of
    # an unrelated file.
    server = create_capture_proxy_server(config, journal)
    try:
        print(json.dumps({
            "ready": True,
            "listen_host": config.listen_host,
            "listen_port": server.server_address[1],
            "tls": config.tls_certificate is not None,
            "route_names": [route.name for route in config.routes],
            "journal": str(journal.path),
            "collector_id": journal.collector_id,
            "max_active_connections": config.max_active_connections,
            "max_concurrent_requests": config.max_concurrent_requests,
            "max_total_buffer_bytes": config.max_total_buffer_bytes,
        }))
        server.serve_forever(poll_interval=0.2)
    finally:
        # serve_forever runs on this thread. Calling shutdown() here after
        # Ctrl+C would wait on the same thread and deadlock.
        server.server_close()
