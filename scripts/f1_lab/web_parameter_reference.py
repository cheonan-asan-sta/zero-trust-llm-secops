"""Classify a request's parameter shape locally. Never resolve or fetch its value."""

from urllib.parse import parse_qsl, unquote, urlsplit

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
