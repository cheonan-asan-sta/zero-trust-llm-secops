"""Bounded passive response signatures for a saved WordPress HTTP transaction."""

import re
from collections import Counter
from functools import lru_cache
from html import unescape
from html.parser import HTMLParser
from urllib.parse import urlsplit

HANDLER = re.compile(r"/wp-content/plugins/[a-z0-9-]+/(?:[A-Za-z0-9_.-]+/)*[A-Za-z0-9_.-]+\.php")
MODE = re.compile(r"(?:[-dls][rwxstST-]{9}|0[0-7]{3})", re.ASCII)
FILE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,120}\.(?:php|ini|log|txt|conf|html|xml|json|lock)", re.IGNORECASE)
TIME = re.compile(r"\d{2,4}[-/.]\d{1,2}[-/.]\d{1,4}(?:[ T]\d{1,2}:\d{2}(?::\d{2})?)?", re.ASCII)
SIZE = re.compile(r"\d{1,12}(?:\.\d{1,3})?\s*(?:B|KB|MB|GB|KiB|MiB|GiB)?", re.IGNORECASE | re.ASCII)
ABSOLUTE = re.compile(r"(?:/(?:[A-Za-z0-9_.-]+/){1,12}[A-Za-z0-9_.-]*|[A-Za-z]:[\\/][A-Za-z0-9_. \\/-]{2,200})")
ACCOUNT = re.compile(r"[a-z_][a-z0-9_.-]{0,31}:[x*!]:[0-9]{1,9}:[0-9]{1,9}:[^:\r\n]{0,90}:/[^:\r\n]{0,160}:/(?:[^:\r\n]{1,120})", re.ASCII)
CORE_ARTIFACTS = {"wp-config.php", "wp-settings.php", "wp-load.php", ".htaccess", ".env", "composer.lock"}
PHP_INFO = {"server api", "loaded configuration file", "configuration file (php.ini) path", "build date",
            "php version", "document_root", "server_software", "extension_dir", "system"}
PRIVATE_SETTINGS = {"DB_NAME", "DB_USER", "DB_PASSWORD", "DB_HOST", "AUTH_KEY", "SECURE_AUTH_KEY",
                    "LOGGED_IN_KEY", "NONCE_KEY", "AUTH_SALT", "SECURE_AUTH_SALT"}
SETTING = re.compile(r"""(?mx)^\s*(?:
    define\(\s*['"]([A-Z][A-Z_0-9]{1,40})['"]\s*,\s*['"][^'"
\n]{1,256}['"]\s*\)\s*; |
    ([A-Z][A-Z_0-9]{1,40})\s*=\s*[^\r\n]{1,256}
)""")
PRE = re.compile(r"<pre(?:\s+[^<>]{0,160})?>\s*(.*?)\s*</pre>", re.DOTALL | re.IGNORECASE)
USER_ID = re.compile(r"uid=\d{1,9}\([a-z_][a-z0-9_.-]{0,31}\)\s+"
                     r"gid=\d{1,9}\([a-z_][a-z0-9_.-]{0,31}\)\s+"
                     r"groups=\d{1,9}\([a-z_][a-z0-9_.-]{0,31}\)"
                     r"(?:,\d{1,9}\([a-z_][a-z0-9_.-]{0,31}\)){0,31}", re.ASCII)
SOURCE_SCOPE = re.compile(r"(?m)^\s*(?:namespace|use)\s+[A-Za-z_][A-Za-z0-9_\\]{3,180}\s*;")
SOURCE_DECLARATION = re.compile(r"\b(?:class|function|interface|trait)\s+[A-Za-z_][A-Za-z0-9_]{1,100}\s*[(\{]")
SOURCE_STATEMENT = re.compile(r"(?m)^\s*(?:return|throw|require(?:_once)?|include(?:_once)?)\s+[^;\r\n]{2,256};")
PRIVATE_FILE_ROWS = re.compile(
    r"(?m)^[-dls][rwxstST-]{9}[+.@]?\s+\d{1,7}\s+[\w.-]{1,32}\s+[\w.-]{1,32}\s+"
    r"\d{1,13}\s+(?:[A-Za-z]{3}\s+\d{1,2}\s+(?:[0-9]{2}:[0-9]{2}|[0-9]{4})"
    r"|[0-9]{4}-[0-9]{2}-[0-9]{2}\s+[0-9]{2}:[0-9]{2})\s+"
    r"([.a-zA-Z0-9_-]{1,100})\s*$", re.ASCII,
)
TABLE_TERMS = {
    "permissions", "permission", "mode", "size", "name", "filename", "file name", "owner",
    "last modified", "modified", "last modification", "directory", "path",
}


class ResponseTable(HTMLParser):
    """Read completed cells and ignore script, style and inert text containers."""

    def __init__(self):
        super().__init__()
        self.rows = []
        self.tags = Counter()
        self.input_types = Counter()
        self.file_controls = 0
        self.heading = []
        self.buffer = []
        self.row = []
        self.ignored = None
        self.active = None

    def handle_starttag(self, tag, attrs):
        if self.ignored is not None:
            return
        if tag in {"script", "style", "template", "textarea"}:
            self.ignored = tag
            return
        self.tags[tag] += 1
        if tag in {"h1", "h2", "title", "td", "th"}:
            self.active, self.buffer = tag, []
        elif tag == "tr":
            self.row = []
        elif tag == "input":
            values = dict(attrs)
            self.input_types[(values.get("type") or "").casefold()] += 1
        elif tag in {"select", "button"}:
            values = dict(attrs)
            text = (values.get("name") or "").casefold()
            self.file_controls += text in {"file", "filename", "directory", "folder", "path"}

    def handle_data(self, data):
        if self.ignored is None and self.active and len(self.buffer) < 18:
            self.buffer.append(data[:512])

    def handle_endtag(self, tag):
        if self.ignored is not None:
            if self.ignored == tag:
                self.ignored = None
            return
        if tag == self.active:
            value = " ".join(" ".join(self.buffer).split())
            if tag in {"td", "th"} and len(self.row) < 24:
                self.row.append(value)
            elif len(self.heading) < 12:
                self.heading.append(value)
            self.active, self.buffer = None, []
        if tag == "tr" and self.row and len(self.rows) < 500:
            self.rows.append(tuple(self.row))
            self.row = []


def inspect_document(response):
    page = ResponseTable()
    try:
        page.feed(response)
    except (AssertionError, ValueError):
        return None
    return page


def table_signals(page):
    headings = {c.casefold() for row in page.rows[:8] for c in row} | {c.casefold() for c in page.heading}
    listing_rows, mode_rows, filename_rows = 0, 0, 0
    names = set()
    for row in page.rows:
        files = {cell.casefold() for cell in row if FILE.fullmatch(cell) or cell.casefold() in CORE_ARTIFACTS}
        mode_cells = {cell for cell in row if MODE.fullmatch(cell)}
        valid_modes = bool(mode_cells)
        names.update(files)
        filename_rows += bool(files)
        mode_rows += valid_modes
        if files and valid_modes and any(
                cell not in mode_cells and (TIME.fullmatch(cell) or SIZE.fullmatch(cell)) for cell in row
        ):
            listing_rows += 1
    return headings, listing_rows, mode_rows, filename_rows, names


@lru_cache(maxsize=4096)
def response_signals(response):
    if not isinstance(response, str) or not 16 <= len(response) <= 32767:
        return ()
    view = response.strip()
    signals = set()
    pre_origin = PRE.fullmatch(view)
    plain = unescape(pre_origin[1]).strip() if pre_origin and "<" not in pre_origin[1] else view
    account_lines = {line.strip() for line in plain.splitlines() if ACCOUNT.fullmatch(line.strip())}
    has_privileged_row = any(line.split(":")[2:4] == ["0", "0"] for line in account_lines)
    if len(account_lines) >= 3 or len(account_lines) == 2 and has_privileged_row:
        signals.add("structured_system_accounts")
    if USER_ID.fullmatch(view):
        signals.add("structured_process_identity")
    elif pre_origin and USER_ID.fullmatch(plain):
        signals.add("observation_wrapped_process_identity")
    if len({name.casefold() for name in PRIVATE_FILE_ROWS.findall(plain)} & CORE_ARTIFACTS) >= 2:
        signals.add("structured_private_file_listing")
    if (re.match(r"<\?php\s", view) and len(view) <= 32767 and len(view.splitlines()) >= 6
            and SOURCE_SCOPE.search(view) and SOURCE_DECLARATION.search(view)
            and len(SOURCE_STATEMENT.findall(view)) >= 2):
        signals.add("structured_php_module_text")
    if not any(char in view for char in "<>") or view.startswith("<?php"):
        keys = {a or b for a, b in SETTING.findall(view)} & PRIVATE_SETTINGS
        if len(keys) >= 4 and {"DB_HOST", "DB_PASSWORD"} <= keys:
            signals.add("structured_private_config")
    if not view.startswith("<"):
        return tuple(sorted(signals))
    page = inspect_document(view)
    if page is None:
        return tuple(sorted(signals))
    headings, listing_rows, mode_rows, filename_rows, names = table_signals(page)
    config_keys = {row[0].casefold() for row in page.rows if len(row) >= 2}
    if (len((headings | config_keys) & PHP_INFO) >= 5
            and any(len(row) >= 2 and ABSOLUTE.fullmatch(row[1]) for row in page.rows)):
        signals.add("runtime_configuration_table")
    if (listing_rows >= 2 and len(names & CORE_ARTIFACTS) >= 2 and len(headings & TABLE_TERMS) >= 2):
        signals.add("internal_filesystem_table")
    if filename_rows >= 2:
        signals.add("observation_multiple_file_names")
    if mode_rows >= 2:
        signals.add("observation_file_mode_rows")
    if len(names & CORE_ARTIFACTS) >= 2:
        signals.add("observation_internal_names")
    if page.tags["form"] and page.input_types["file"]:
        signals.add("observation_upload_form")
    if page.file_controls:
        signals.add("observation_file_selection")
    if len(headings & TABLE_TERMS) >= 2:
        signals.add("observation_metadata_columns")
    if page.rows:
        signals.add("observation_structured_table")
    return tuple(sorted(signals))


def inspection_fields(row):
    method, target, body, status, response = row
    if (method != "GET" or body not in (None, "") or not isinstance(target, str)
            or not 1 <= len(target) <= 8192 or type(response) is not str):
        return ()
    try:
        uri = urlsplit(target)
    except ValueError:
        return ()
    if (uri.scheme or uri.netloc or uri.fragment or not HANDLER.fullmatch(uri.path)
            or any(chunk in {".", ".."} for chunk in uri.path.split("/"))):
        return ()
    if str(status) not in {"200", "201", "202", "203", "206", "-", "None"}:
        return ()
    return response_signals(response)
