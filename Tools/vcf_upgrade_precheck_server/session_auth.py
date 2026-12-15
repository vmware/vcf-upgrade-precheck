# Copyright (c) 2026 Broadcom. All Rights Reserved.
# Broadcom Confidential. The term "Broadcom" refers to Broadcom Inc.
# and/or its subsidiaries.
#
# =============================================================================
#
# SOFTWARE LICENSE AGREEMENT
#
# Copyright (c) CA, Inc. All rights reserved.
#
# You are hereby granted a non-exclusive, worldwide, royalty-free license
# under CA, Inc.'s copyrights to use, copy, modify, and distribute this
# software in source code or binary form for use in connection with CA, Inc.
# products.
#
# This copyright notice shall be included in all copies or substantial
# portions of the software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
# FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS
# IN THE SOFTWARE.
#
"""Per-process session token for the local report viewer.

The server generates one random token at startup, hands it to the launcher through an
owner-only file, and accepts it only as an explicit bearer token. Authentication fails
closed: with no token configured, nothing is accepted. See InternalDocs/local-server-auth-token-design.md.
"""
import hmac
import json
import html
import secrets
import stat
from pathlib import Path

from vcf_upgrade_precheck_server.permissions import private_file

TOKEN_FILE_NAME = "server.token"
EXCHANGE_PARAMETER = "token"
CALLER_IDENTITY = "session-token"

CODE_MISSING = "missing_token"
CODE_INVALID = "invalid_token"

_RESTART_COMMAND = "Start-VcfUpgradePrecheckServer -Force"
_RESTART_HINT = f"Run {_RESTART_COMMAND} to restart and reopen VcfUpgradePrecheck."
_MESSAGES = {
    CODE_MISSING: "This page needs a session token.",
    CODE_INVALID: "The server rejected the session token.",
}
_STALE_SESSION_MESSAGE = "Your session is no longer valid because the server restarted."


def generate_token() -> str:
    return secrets.token_urlsafe(32)


def token_file_path(base_directory: Path) -> Path:
    return base_directory / "Run" / TOKEN_FILE_NAME


def write_token_file(base_directory: Path, token: str, *, workspace_verified: bool = False) -> Path:
    """Write the token to an owner-only file; raises OSError when it cannot be secured."""
    path = token_file_path(base_directory)
    if workspace_verified:
        attributes = path.lstat()
        reparse_point = getattr(attributes, 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
        if reparse_point or not stat.S_ISREG(attributes.st_mode):
            raise OSError(f'Session token path must be a regular file: {path}')
        with path.open('r+', encoding='utf-8') as output:
            output.write(token)
            output.truncate()
        return path
    path.parent.mkdir(parents=True, exist_ok=True)
    private_file(path)
    path.write_text(token, encoding="utf-8")
    return path


def remove_token_file(base_directory: Path) -> None:
    try:
        token_file_path(base_directory).unlink()
    except OSError:
        pass


def tokens_match(expected, candidate) -> bool:
    """Constant-time comparison; False when either side is missing or empty."""
    if not expected or not candidate:
        return False
    return hmac.compare_digest(str(expected).encode("utf-8"), str(candidate).encode("utf-8"))


def bearer_token(authorization_header):
    if not authorization_header:
        return None
    scheme, _, value = authorization_header.partition(" ")
    if scheme.lower() != "bearer" or not value.strip():
        return None
    return value.strip()


def request_credentials(headers, port: int):
    """Cookies are never credentials: unrelated loopback ports receive them."""
    return bearer_token(headers.get("Authorization")), False


def rejection(candidate, came_from_cookie: bool, *, container: bool = False):
    """Return (code, message) describing why a request was not authenticated."""
    if candidate is None:
        code, message = CODE_MISSING, _MESSAGES[CODE_MISSING]
    else:
        code = CODE_INVALID
        message = _STALE_SESSION_MESSAGE if came_from_cookie else _MESSAGES[code]
    return code, message if container else f"{message} {_RESTART_HINT}"


_PAGE_STYLE = (
    "body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;"
    "font:15px/1.5 -apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;"
    "background:#0f1115;color:#e6e8eb}"
    "main{max-width:34rem;margin:1.5rem;padding:1.5rem 2rem;background:#171a21;"
    "border:1px solid #2a2e37;border-radius:8px}"
    "h1{margin:0 0 .75rem;font-size:1.4rem}p{margin:0}p.hint{margin-top:1rem}"
    "code{padding:.1rem .35rem;border-radius:4px;background:#0f1115;border:1px solid #2a2e37;"
    "font-size:14px}"
    "@media (prefers-color-scheme:light){body{background:#f6f7f9;color:#14161a}"
    "main{background:#fff;border-color:#dfe3e8}code{background:#f6f7f9;border-color:#dfe3e8}}"
)


_BROWSER_HINT_TITLE = "Using a different browser?"
_BROWSER_HINT = (
    "Run Copy-VcfUpgradePrecheckSignInUrl in PowerShell and paste the result into that browser's address bar. "
    "To sign in by hand, add /?token=<token> to this page's address, where <token> is the contents of "
    "Run/server.token in your VcfUpgradePrecheck workspace folder (the folder in $env:VcfUpgradePrecheckBaseDirectory)."
)
_CONTAINER_HINT = (
    '<p class="hint">For Docker Compose, run <code>pwsh -NoProfile -File ./docker/open-ui.ps1</code> '
    'from the project folder on the Docker host to open VCF Upgrade PreCheck in your default browser.</p>'
    '<p class="hint"><strong>Sign in manually</strong> by running '
    '<code>docker exec &lt;container&gt; cat /data/Run/server.token</code> on the Docker host. '
    'Replace <code>&lt;container&gt;</code> with the name or ID shown by <code>docker ps</code>. '
    'Keep this page’s host and port and replace the rest of the address with <code>/?token=&lt;token&gt;</code>, '
    'using the token from the command. Keep the sign-in URL private.</p>'
)
_CODE_SNIPPETS = (
    _RESTART_COMMAND,
    "Copy-VcfUpgradePrecheckSignInUrl",
    "/?token=<token>",
    "Run/server.token",
    "$env:VcfUpgradePrecheckBaseDirectory",
)


def _markup(text: str) -> str:
    escaped = html.escape(text)
    for snippet in _CODE_SNIPPETS:
        escaped_snippet = html.escape(snippet)
        escaped = escaped.replace(escaped_snippet, f"<code>{escaped_snippet}</code>")
    return escaped


def rejection_page(message: str, *, container: bool = False) -> bytes:
    hint = _CONTAINER_HINT if container else (
        f'<p class="hint"><strong>{html.escape(_BROWSER_HINT_TITLE)}</strong> {_markup(_BROWSER_HINT)}</p>'
    )
    return (
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
        "<title>VcfUpgradePrecheck: session required</title>"
        f"<style>{_PAGE_STYLE}</style></head><body><main>"
        f"<h1>Session required</h1><p>{_markup(message)}</p>"
        f"{hint}"
        '</main><meta name="vcf-session-bootstrap" content="1"><script src="/ui/session-auth.js"></script></body></html>'
    ).encode("utf-8")


def exchange_script(token: str, *, nonce: str) -> bytes:
    encoded = json.dumps(token).replace("<", "\\u003c")
    return (f"<script nonce=\"{html.escape(nonce, quote=True)}\">history.replaceState(null, '', '/');"
            f"sessionStorage.setItem('vcf-session-token', {encoded});"
            "document.currentScript.remove();</script>").encode("utf-8")
