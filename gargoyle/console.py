# SPDX-License-Identifier: Apache-2.0
"""The approval console, served from the installed package on a loopback address.

The issuing service can serve the console itself (`GET /approve`), and then
the page that asks an approver's key to sign comes from the party the
record is checked against (SPEC 8.3). `gargoyle console` serves the same
two files from the release the approver installed, on 127.0.0.1, so the
page comes from the approver's own machine. The issuer records the origin
a grant was posted from and the hash the console reported
(gargoyle-witness/5), and the audit names a grant signed from the issuer's
own page.

What this does not do: it does not show what the approver understood, and
it does not protect an approver whose machine, or whose installed release,
is not what they think it is. The hash is the console's statement about
itself; the list it is checked against has to come from the release, by a
path that is not the operator.
"""

import hashlib
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Optional
from urllib.parse import urlsplit

from gargoyle.envelope import canonical_json

STATIC = Path(__file__).with_name("static")
CONSOLE_FILES = ("approve.html", "approve.js")       # every file the console is made of
CONSOLE_VERSION = 1
DEFAULT_PORT = 8445
_LOOPBACK = ("127.0.0.1", "localhost", "::1")


def console_manifest(static: Optional[Path] = None) -> Dict[str, Any]:
    """{"files": {name: sha256 of the file's bytes}, "console_version": 1}."""
    root = Path(static) if static is not None else STATIC
    return {"files": {name: hashlib.sha256((root / name).read_bytes()).hexdigest() for name in CONSOLE_FILES},
            "console_version": CONSOLE_VERSION}


def console_sha256(static: Optional[Path] = None) -> str:
    """The console hash: SHA-256 of the canonical JSON (RFC 8785) of the
    manifest. The whole of approve.html is hashed, so its inline script is
    covered; hashing approve.js alone would leave most of the console out."""
    return hashlib.sha256(canonical_json(console_manifest(static)).encode("utf-8")).hexdigest()


def issuer_base(url: Any) -> str:
    """The issuer's address as an origin, scheme://host[:port]. TLS, or plain
    http to a loopback address only: the console sends a person's token there."""
    if not isinstance(url, str):
        raise ValueError("the issuer address must be a URL")
    parts = urlsplit(url.strip())
    if parts.scheme not in ("https", "http") or not parts.hostname or parts.username or parts.password:
        raise ValueError("the issuer address must be https://host[:port]")
    if parts.path not in ("", "/") or parts.query or parts.fragment:
        raise ValueError("the issuer address is an origin: no path, query or fragment")
    if parts.scheme == "http" and parts.hostname not in _LOOPBACK:
        raise ValueError("plain http is accepted for a loopback issuer only")
    return "%s://%s" % (parts.scheme, parts.netloc)


def make_server(issuer: str, port: int = DEFAULT_PORT) -> ThreadingHTTPServer:
    """A server on 127.0.0.1 that answers three paths and nothing else: the
    page, its script, and a small file that tells the page where the issuer
    is and what this console's hash is. The configuration is outside the
    two hashed files, so setting it does not change the hash."""
    base = issuer_base(issuer)
    files = {"/": ("text/html; charset=utf-8", (STATIC / "approve.html").read_bytes()),
             "/approve.js": ("text/javascript; charset=utf-8", (STATIC / "approve.js").read_bytes())}
    config = json.dumps({"issuer": base, "console_sha256": console_sha256(), "console_version": CONSOLE_VERSION}).encode("utf-8")
    files["/console-config.json"] = ("application/json", config)

    class Handler(BaseHTTPRequestHandler):
        server_version = "gargoyle-console"
        sys_version = ""

        def do_GET(self) -> None:                         # noqa: N802 (the base class names it)
            # Answer only under this server's own loopback names: a page on
            # another site that points its own host name at 127.0.0.1 gets nothing.
            bound = self.server.server_address[1]
            if self.headers.get("Host") not in ("127.0.0.1:%d" % bound, "localhost:%d" % bound):
                return self._answer(403, "text/plain; charset=utf-8", b"not this console's address\n")
            found = files.get(self.path.split("?", 1)[0])   # the sign-in redirect returns to "/?code=..."
            if found is None:
                return self._answer(404, "text/plain; charset=utf-8", b"not found\n")
            self._answer(200, *found)

        def _answer(self, status: int, content_type: str, body: bytes) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:   # quiet: the sign-in code passes through the query string
            pass

    return ThreadingHTTPServer(("127.0.0.1", port), Handler)
