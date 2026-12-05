"""Classify a request's parameter shape locally. Never resolve or fetch its value."""

import json
import re
from urllib.parse import parse_qsl, unquote, unquote_to_bytes, urlsplit

_NAMED_FIELDS = frozenset({
    "file", "filename", "path", "dir", "folder", "template", "document", "resource", "page",
    "return", "redirect", "redirect_to", "next", "continue", "url", "link", "destination",
    "img", "image", "src", "media", "icon", "thumbnail", "avatar",
})


def _classify_reference(value, field):
    """Return None for an unrecognised layer, False or True for a recognised URI."""
    value = value.strip()
    if not value or len(value) > 8192 or any(ord(c) < 32 for c in value):
        return None
    try:
        loc = urlsplit(value)
        _ = loc.port
    except ValueError:
        return None
    if len(loc.scheme) > 20:
        return None
    if loc.netloc and (not loc.scheme or (loc.scheme in {"http", "https"} and loc.hostname)):
        return False
    if loc.scheme and ("://" in value or loc.scheme == "file"):
        return False
    path = loc.path.replace("\\", "/")
    if ".." not in path.split("/"):
        return None
    leaf = path.rsplit("/", 1)[-1]
    has_suffix = bool(leaf.rpartition(".")[2]) if "." in leaf else False
    return field not in _NAMED_FIELDS or (not has_suffix and not loc.query)


def observes_parameter_reference(method, target):
    """Match only the frozen GET profiles corroborated in the public evaluations."""
    if method != "GET" or not isinstance(target, str) or not 0 < len(target) <= 16384:
        return False
    try:
        pairs = parse_qsl(urlsplit(target).query, keep_blank_values=True, max_num_fields=80)
    except ValueError:
        return False
    for key, value in pairs:
        field = key.casefold().removesuffix("[]")
        for layer in range(2):
            observed = _classify_reference(value, field)
            if observed is True:
                return True
            if observed is False or layer == 1:
                break
            decoded = unquote(value)
            if decoded == value:
                break
            value = decoded
    return False


_ESCAPE = re.compile(rb"%[a-fA-F0-9]{2}")
_BAD_ESCAPE = re.compile(r"%(?![a-fA-F0-9]{2})")
_FILE_HEADERS = (b"%PDF-", b"\x89PNG\r\n\x1a\n", b"GIF87a", b"GIF89a", b"\xff\xd8\xff",
                 b"PK\x03\x04", b"\x1f\x8b")


def _encoded_value(method, place, raw):
    if not raw or len(raw) > 2048 or "%" not in raw and raw.isascii():
        return False
    try:
        data = raw.encode("utf-8")
    except UnicodeEncodeError:
        return False
    layers = 0
    while layers < 2 and data.isascii() and _ESCAPE.search(data):
        data = unquote_to_bytes(data)
        layers += 1
    if data.startswith(_FILE_HEADERS):
        return False
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return False
    if any(b < 32 and b not in (9, 10, 13) for b in data):
        return place == "query" and (method == "GET" and layers == 1 or not _BAD_ESCAPE.search(raw))
    if method != "POST" or place != "path" or layers != 2 or not text.isascii():
        return False
    if text.lstrip().startswith(("[", "{")):
        try:
            parsed = json.loads(text)
        except (ValueError, RecursionError):
            pass
        else:
            if isinstance(parsed, (list, dict)):
                return False
    return any(not c.isalnum() and not c.isspace() for c in text)


def observes_encoded_target(method, target):
    """Review a bounded target of a complete, bodyless request. Retain no decoded values."""
    if method not in {"GET", "HEAD", "POST"} or not isinstance(target, str) or not 0 < len(target) <= 16384:
        return False
    try:
        parts = urlsplit(target)
    except ValueError:
        return False
    segments = [s for s in parts.path.split("/") if s]
    fields = parts.query.split("&") if parts.query else []
    if not 1 <= len(segments) + len(fields) <= 64:
        return False
    return (any(_encoded_value(method, "query", item.partition("=")[2]) for item in fields) or
            method == "POST" and any(_encoded_value(method, "path", s) for s in segments))
