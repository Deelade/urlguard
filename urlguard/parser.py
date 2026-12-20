"""Offline URL parsing for urlguard. No network calls are made."""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit

from .models import ParsedURL, UrlError, defang_host, defang_url

SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.\-]*://")
HOST_FORBIDDEN_RE = re.compile(r"[\s/\\@?#]")


def _registered_domain(labels: tuple[str, ...]) -> str:
    """Simple heuristic: the last two labels, no public suffix list."""
    if len(labels) >= 2:
        return ".".join(labels[-2:])
    return labels[0] if labels else ""


def _is_ip_host(host: str, labels: tuple[str, ...]) -> bool:
    candidate = host.strip("[]")
    try:
        ipaddress.ip_address(candidate)
        return True
    except ValueError:
        pass
    return bool(labels) and all(label.isdigit() for label in labels)


def _parse_port(text: str) -> int:
    if not text.isdigit():
        raise UrlError(f"invalid port: {text[:20]}")
    value = int(text)
    if value < 1 or value > 65535:
        raise UrlError(f"port out of range: {value}")
    return value


def _split_host_port(hostport: str) -> tuple[str, int | None]:
    if hostport.startswith("["):
        end = hostport.find("]")
        if end == -1:
            raise UrlError("unclosed IPv6 host bracket")
        host = hostport[1:end]
        rest = hostport[end + 1:]
        if rest.startswith(":"):
            port = _parse_port(rest[1:]) if rest[1:] else None
        elif rest:
            raise UrlError("unexpected characters after IPv6 host bracket")
        else:
            port = None
        return host, port
    if hostport.count(":") >= 2:
        # Bare IPv6 address without brackets, for example ::1 or 2001:db8::1
        return hostport, None
    if ":" in hostport:
        host, _, port_text = hostport.rpartition(":")
        if port_text == "":
            return host, None
        return host, _parse_port(port_text)
    return hostport, None


def parse_url(raw: str) -> ParsedURL:
    """Parse one URL string into normalized parts without touching the network."""
    text = (raw or "").strip()
    if not text:
        raise UrlError("empty URL")
    if any(ch.isspace() for ch in text):
        raise UrlError("URL contains whitespace")

    has_scheme = bool(SCHEME_RE.match(text))
    if has_scheme:
        parse_target = text
    elif text.startswith("//"):
        parse_target = "http:" + text
    else:
        parse_target = "http://" + text

    try:
        parts = urlsplit(parse_target)
    except ValueError as exc:
        raise UrlError(f"cannot parse URL: {exc}") from exc

    netloc = parts.netloc
    if not netloc:
        raise UrlError("missing host")
    scheme = parts.scheme.lower() if has_scheme else ""

    at_count = netloc.count("@")
    if at_count:
        userinfo, hostport = netloc.rsplit("@", 1)
    else:
        userinfo, hostport = "", netloc
    if not hostport:
        raise UrlError("missing host")

    host, port = _split_host_port(hostport)
    host = host.strip().lower()
    if "\\" in host:
        # Browsers treat a backslash like a slash; keep the part before it.
        host = host.split("\\", 1)[0]
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    if not host:
        raise UrlError("missing host")
    if HOST_FORBIDDEN_RE.search(host):
        raise UrlError("host contains invalid characters")

    labels = tuple(label for label in host.strip(".").split(".") if label)
    if not labels:
        raise UrlError("missing host")
    is_ip = _is_ip_host(host, labels)

    return ParsedURL(
        raw=text,
        defanged=defang_url(text),
        scheme=scheme,
        host=host,
        host_defanged=defang_host(host),
        registered_domain=host if is_ip else _registered_domain(labels),
        labels=labels,
        port=port,
        path=parts.path or "",
        query=parts.query or "",
        fragment=parts.fragment or "",
        userinfo=userinfo,
        has_scheme=has_scheme,
        is_ip=is_ip,
        netloc=netloc,
        at_count=at_count,
        has_backslash="\\" in text,
    )
