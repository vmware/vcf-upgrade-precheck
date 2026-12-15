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
"""Optional sensitive-data scrubbing for the /api/export/logbundle download.

Scrubbing removes credentials and irreversible values before identifier substitution.

The identifier and generic substitutions are:

1. Known-identifier substitution - every FQDN, username, and declared Aria VmNames entry
   sourced from environments.json is replaced with a stable, type-tagged placeholder
   (`sddcmgr-1.example.com`, `vcenter-1.example.com`, `ariaoperations-node-1.example.com`,
   `svc-user-1`, `ariaoperations-vm-1`), so the same real value maps to the same placeholder
   everywhere in the bundle, and the placeholder itself says what kind of thing it replaced.
   Built once per export by build_identifier_map() and applied literally (no regex),
   longest-value-first, so a short FQDN that is a substring of a longer one never gets
   partially clobbered by a later, shorter match. This only catches the VM name the user typed
   into the environment's VmNames field (e.g. "xint-idm01") - a name a check resolves at
   runtime instead, such as the VMware Tools guest-IP fallback match logged as "matched VM
   \"vidm-primary\"" when the declared name isn't found, is never in environments.json and so
   is NOT caught by any layer here.
2. Domain-suffix substitution - environments.json only ever stores the SDDC Manager's own
   FQDN and any manually-configured integration endpoints; the per-domain vCenter/NSX/ESX
   FQDNs a check discovers at runtime (e.g. "vcf-pd-vc01.lvn.broadcom.net") are never
   persisted anywhere, so layer 1 never learns them. This layer derives the internal domain
   suffix (e.g. "lvn.broadcom.net") from every known FQDN and generically redacts any other
   hostname sharing that suffix. Since environments.json has no record of what kind of host
   this is, the type tag is taken from a findings result's TargetComponent and target semantics,
   an explicit connection endpoint role, or check targetType metadata when available. Otherwise
   it is inferred from nearby product text - "vcenter", "nsxmgr"/"nsxedge", "esx", or
   "sddcmgr" - with the untagged "host" fallback. Callers that scrub multiple files for one export should run
   discover_domain_suffix_types() across all of them first and pass the result in as
   discovered_types, so a host's type is picked from its best context anywhere in the export -
   otherwise a context-free mention in whichever file happens to be scrubbed first permanently
   locks in the "host" fallback for a host another file types unambiguously. The chosen
   placeholder (and the short label derived from it) is recorded back into identifier_map so the
   same discovered host maps consistently, short-name references included, across every
   remaining file in the bundle.
3. Generic pattern substitution for values that do not require environments.json context:
   MAC addresses, PEM key/cert blocks, VCF-style license keys, and
   credential-bearing lines (Authorization headers, bearer tokens, password/token/secret
   fields) - the latter mirrors Private/Logging.ps1's Protect-VcfUpgradePrecheckLogMessage regex set,
   applied here too since Findings/*.json and the Python server's own log lines never pass
   through that PowerShell-side redaction. There is no generic pattern for VM names (unlike
   FQDNs, they have no shared suffix to key off of), so a resolved-at-runtime VM name is only
   ever redacted if it happens to also match a declared identifier.
4. IPv4 substitution uses unique addresses from the benchmark range 198.18.0.0/15,
   avoiding addresses already present in the source. Callers supply build_ipv4_map()'s
   export-wide result to preserve consistent mappings across files and save that map
   alongside identifier_map for the customer-only lookup.

Every pattern operates on the raw text and preserves surrounding structure (log line
brackets, JSON punctuation) - it only ever replaces the matched substring, never
reformats the line, so downstream log/JSON parsing is unaffected.
"""

import heapq
import ipaddress
import json
import logging
import os
import re
import uuid
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from vcf_upgrade_precheck_server.scale_io import ResourceLimitError

MAX_DISCOVERED_IDENTIFIERS = 100000
MAX_DISCOVERED_HOSTNAME_CHARS = 253
_PLACEHOLDER_NUMBER_PATTERN = re.compile(r"(.+)-(\d+)\.example\.com", re.DOTALL)

def persist_identifier_lookup(base_directory: Path, identifier_map: dict, irreversible_redactions: set = None) -> dict:
    """Save a customer-only reverse lookup and return safe bundle metadata.

    Multiple originals can share a placeholder, so each reverse entry is a list.
    Irreversible redactions and credentials are not recorded in identifier_map. The metadata only
    lists irreversible categories that were actually applied to the exported files.
    """
    lookup_key = uuid.uuid4().hex
    relative_path = f"LogBundleMappings/{lookup_key}.json"
    metadata = {
        "schemaVersion": 1,
        "lookupKey": lookup_key,
        "lookupFile": relative_path,
        "createdUtc": datetime.now(timezone.utc).isoformat(),
        "lookupInstructions": "The customer retains lookupFile under VcfUpgradePrecheckBaseDirectory; it is not in this archive. Request an original name using lookupKey and its scrubbed placeholder.",
    }
    if irreversible_redactions:
        metadata["irreversibleRedactions"] = sorted(irreversible_redactions)
        metadata["lookupInstructions"] += " See irreversibleRedactions for categories that cannot be reversed."
    originals_by_placeholder = {}
    for original, placeholder in sorted(identifier_map.items()):
        originals_by_placeholder.setdefault(placeholder, []).append(original)
    lookup_path = base_directory / relative_path
    lookup_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    descriptor = os.open(lookup_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as lookup_file:
            json.dump({**metadata, "originalsByPlaceholder": originals_by_placeholder}, lookup_file, indent=2)
            lookup_file.write("\n")
    except BaseException:
        lookup_path.unlink(missing_ok=True)
        raise
    return metadata

_IPV4_PATTERN = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")


def build_ipv4_map(texts, *, originals: set = None) -> dict:
    """Assign collision-free placeholders; precollected originals avoid replaying the inputs."""
    if originals is None:
        originals = {match.group(0) for text in texts for match in _IPV4_PATTERN.finditer(_redact_irreversible(text))}
    candidates = (str(address) for address in ipaddress.ip_network("198.18.0.0/15").hosts())
    replacements = (address for address in candidates if address not in originals)
    address_map = {}
    for original in sorted(originals):
        placeholder = next(replacements, None)
        if placeholder is None:
            raise ValueError("Too many IPv4 addresses to assign unique scrubbed placeholders")
        address_map[original] = placeholder
    return address_map


_MAC_PATTERN = re.compile(r"\b[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}\b")
_PEM_BLOCK_PATTERN = re.compile(r"-----BEGIN [A-Z ]+-----.*?-----END [A-Z ]+-----", re.DOTALL)
_LICENSE_KEY_PATTERN = re.compile(r"\b[0-9A-Za-z]{5}-[0-9A-Za-z]{5}-[0-9A-Za-z]{5}-[0-9A-Za-z]{5}-[0-9A-Za-z]{5}\b")

# Same intent as Private/Logging.ps1's Protect-VcfUpgradePrecheckLogMessage: redact the value half of a
# credential-bearing field/header, keep the field name so the line is still readable.
_SECRET_FIELD = r"[a-z0-9_-]*(?:password|passwd|pwd|token|secret|api[_-]?key)"
_CREDENTIAL_LINE_PATTERNS = [
    (re.compile(r"(?i)\b((?:authorization|cookie|set-cookie|x-api-key|x-auth-token|access-token)\s*:\s*)[^\r\n]+"), r"\1REDACTED"),
    (re.compile(r"(?i)\b(basic|bearer)\s+\S+"), r"\1 REDACTED"),
    (re.compile(r'(?i)("' + _SECRET_FIELD + r'"\s*:\s*)"(?:\\.|[^"\\])*"'), r'\1"REDACTED"'),
    (re.compile(r"(?i)('" + _SECRET_FIELD + r"'\s*:\s*)'(?:\\.|[^'\\])*'"), r"\1'REDACTED'"),
    (re.compile(r'(?i)(\\"' + _SECRET_FIELD + r'\\"\s*:\s*)\\".*?\\"'), r'\1\"REDACTED\"'),
    (re.compile(r'(?i)((?:&quot;|&#0*34;|&#x0*22;)' + _SECRET_FIELD + r'(?:&quot;|&#0*34;|&#x0*22;)\s*:\s*)(?:&quot;|&#0*34;|&#x0*22;).*?(?:&quot;|&#0*34;|&#x0*22;)'), r'\1&quot;REDACTED&quot;'),
    (re.compile(r'''(?i)((?<![\w-])(?:--password|-guestpassword|-w|-p)(?:\s+|=)|(?<![\w"'])\b''' + _SECRET_FIELD + r'''\s*[:=]\s*)(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\S+)'''), r"\1REDACTED"),
    (re.compile(r"(?i)(https?://[^/\s:@]+:)[^@\s/]+(@)"), r"\1REDACTED\2"),
]
_JSON_QUOTE_OR_ESCAPE = re.compile(r'\\[^\n]|"')
_JSON_WHITESPACE = re.compile(r"\s*")


def is_credential_field(key):
    if not isinstance(key, str):
        return False
    normalized = re.sub(r"[^a-z0-9]", "", key.lower())
    return normalized.endswith(("password", "passwd", "pwd", "token", "secret", "apikey")) or normalized in ("authorization", "cookie", "setcookie")


def _redact_json_strings(text):
    quotes = (match.start() for match in _JSON_QUOTE_OR_ESCAPE.finditer(text) if match[0] == '"')
    parts = []
    copied = 0
    start = next(quotes, None)
    for end in quotes:
        if start is None:
            start = end
            continue
        colon = _JSON_WHITESPACE.match(text, end + 1).end()
        if text[colon:colon + 1] != ":":
            start = end
            continue
        value_quote = _JSON_WHITESPACE.match(text, colon + 1).end()
        if text[value_quote:value_quote + 1] != '"':
            start = end
            continue
        value_start = next(quotes)
        value_end = next(quotes, None)
        if value_end is None:
            break
        key = text[start:end + 1]
        try:
            key = json.loads(key) if "\\" in key else key[1:-1]
        except json.JSONDecodeError:
            key = ""
        if is_credential_field(key):
            parts.extend((text[copied:value_start + 1], "REDACTED"))
            copied = value_end
        start = None
    if parts:
        parts.append(text[copied:])
        return "".join(parts)
    return text


class CredentialRedactingFilter(logging.Filter):
    def filter(self, record):
        record.msg = redact_credentials(record.getMessage())
        record.args = ()
        if record.exc_info:
            record.exc_text = redact_credentials(logging.Formatter().formatException(record.exc_info))
        elif record.exc_text:
            record.exc_text = redact_credentials(record.exc_text)
        return True

_FQDN_PLACEHOLDER_SUFFIX = "host"
_USERNAME_PLACEHOLDER_PREFIX = "svc-user"
_VM_NAME_PLACEHOLDER_SUFFIX = "vm"
_FQDN_KEY_HINT = "fqdn"
_VCENTER_FQDN_KEY_HINT = "vcenterfqdn"
_SDDC_MANAGER_KEY_HINT = "sddcmanager"
_USERNAME_KEY_HINTS = ("username", "user")
_VM_NAME_KEY_HINT = "vmnames"
_EXCLUDED_KEY_HINTS = ("password", "pwd")
_SDDC_MGR_TYPE = "sddcmgr"
_VCENTER_TYPE = "vcenter"

# Renames an Integration's raw JSON "type" value (lowercased, e.g. "ariaopsforlogs") to the
# slug used in its placeholders, where that differs from the raw value.
_ARIA_TYPE_SLUGS = {"ariaopsforlogs": "arialogs"}

# Types whose FQDN placeholder is the bare "<type>-N.example.com" - every other known type
# (an Aria integration) instead gets "<type>-node-N.example.com" (see _fqdn_placeholder_stem),
# distinguishing "the appliance itself" from "a VM backing that appliance"
# ("<type>-vm-N", see _vm_placeholder_stem).
_BARE_FQDN_TYPES = (_SDDC_MGR_TYPE, _VCENTER_TYPE, "nsxmgr", "nsxedge", "esx")

# Guessed from the surrounding log text for a domain-suffix-discovered host, since
# environments.json has no record of what kind of host that one is.
_TYPE_CONTEXT_PATTERNS = (
    (_VCENTER_TYPE, re.compile(r"(?i)vcenter")),
    ("nsxedge", re.compile(r"(?i)nsx[\s_-]*edge")),
    ("nsxmgr", re.compile(r"(?i)\bnsx\b")),
    ("esx", re.compile(r"(?i)\besxi?\b")),
    (_SDDC_MGR_TYPE, re.compile(r"(?i)sddc[ _-]?manager")),
)
_CONTEXT_WINDOW_CHARS = 100
_ENDPOINT_ROLE_PATTERN = re.compile(
    r"(?i)\b(?:connect(?:ing|ed)? to|via|against)\s+(?:the\s+)?"
    r"(vcenter|nsx[\s_-]*edge|nsx[\s_-]*manager|sddc[\s_-]*manager|esxi?(?:\s+host)?)\b"
)
_ENDPOINT_ROLE_TYPES = {
    "vcenter": _VCENTER_TYPE,
    "nsxedge": "nsxedge",
    "nsxmanager": "nsxmgr",
    "sddcmanager": _SDDC_MGR_TYPE,
    "esx": "esx",
    "esxi": "esx",
    "esxhost": "esx",
    "esxihost": "esx",
}

# These checks report host-level data even though they connect through vCenter. The check ID
# is the reliable target signal; the connection endpoint must not determine the scrubbed type.
_CHECK_CONTEXT_PATTERN = re.compile(r"(?i)(?:\[|[\"']?CheckId[\"']?\s*:\s*[\"'])([a-z0-9_]+)")


def _walk_identifier_values(node, fqdns: dict, usernames: set, vm_names: dict, current_type: str = None) -> None:
    """Recursively collects FQDN/username/VmNames-shaped values out of an environments.json
    entry - generic key-name matching rather than a hardcoded per-integration-type field list,
    so a new integration type's endpoint fields are covered automatically. fqdns/vm_names map
    each value to a type tag (the enclosing Integration's "type", e.g. "AriaOperations" ->
    "ariaoperations") used to build a type-prefixed placeholder; current_type carries that tag
    down into an Integration's nested Endpoints so an endpoint's own fqdn/VmNames inherit it."""
    if isinstance(node, dict):
        node_type = current_type
        for key, value in node.items():
            if key.lower() == "type" and isinstance(value, str) and value:
                node_type = value.lower()
        for key, value in node.items():
            key_lower = key.lower()
            if any(hint in key_lower for hint in _EXCLUDED_KEY_HINTS):
                continue
            if isinstance(value, str) and value:
                if _FQDN_KEY_HINT in key_lower:
                    fqdns[value] = _fqdn_type(key_lower, node_type)
                elif any(hint in key_lower for hint in _USERNAME_KEY_HINTS):
                    usernames.add(value)
            elif isinstance(value, list):
                if _FQDN_KEY_HINT in key_lower:
                    for v in value:
                        if isinstance(v, str) and v:
                            fqdns[v] = _fqdn_type(key_lower, node_type)
                elif _VM_NAME_KEY_HINT in key_lower:
                    for v in value:
                        if isinstance(v, str) and v:
                            vm_names[v] = node_type
            _walk_identifier_values(value, fqdns, usernames, vm_names, node_type)
    elif isinstance(node, list):
        for item in node:
            _walk_identifier_values(item, fqdns, usernames, vm_names, current_type)


def _fqdn_type(key_lower: str, node_type: str) -> str:
    """Picks the type tag for an FQDN-shaped field: the SDDC Manager's own FQDN and a
    vCenterFqdn/AriaVCenterFqdn field (an Aria component's own vCenter, used for its guestOS
    checks) get a fixed tag regardless of enclosing context; any other FQDN field (e.g. an Aria
    component's own endpoint fqdn) inherits the enclosing Integration's type; failing both,
    there is no type to tag it with."""
    if _SDDC_MANAGER_KEY_HINT in key_lower:
        return _SDDC_MGR_TYPE
    if _VCENTER_FQDN_KEY_HINT in key_lower:
        return _VCENTER_TYPE
    return node_type


def _domain_suffixes(fqdns) -> set:
    """Derives the internal domain suffix (everything after the first label) from every known
    FQDN, e.g. "vcf-pd-sddcmgr01.lvn.broadcom.net" -> "lvn.broadcom.net". A bare single-label
    value (no dot) contributes no suffix - there is nothing to generalize from."""
    suffixes = set()
    for fqdn in fqdns:
        if "." in fqdn:
            suffixes.add(fqdn.split(".", 1)[1])
    return suffixes


def _fqdn_placeholder_stem(type_tag: str) -> str:
    """Builds the FQDN placeholder stem for a given type tag: an untagged host (type_tag is
    None) gets the bare "host" stem; a recognized infrastructure type (SDDC Manager, vCenter,
    NSX Manager/Edge, ESX) gets its own bare "<type>" stem (e.g. "vcenter"); anything else is
    assumed to be an Aria integration type and gets "<type>-node", distinguishing the
    appliance's own FQDN from a VM backing it (see _vm_placeholder_stem)."""
    if type_tag is None:
        return _FQDN_PLACEHOLDER_SUFFIX
    if type_tag in _BARE_FQDN_TYPES:
        return type_tag
    return f"{_ARIA_TYPE_SLUGS.get(type_tag, type_tag)}-node"


def _vm_placeholder_stem(type_tag: str) -> str:
    """Builds the VM-name placeholder stem for a given type tag: an untagged VM name (type_tag
    is None) gets the bare "vm" stem; anything else (an Aria integration type) gets
    "<type>-vm"."""
    if type_tag is None:
        return _VM_NAME_PLACEHOLDER_SUFFIX
    return f"{_ARIA_TYPE_SLUGS.get(type_tag, type_tag)}-vm"


_IDENTIFIER_WORD = re.compile(r"\w+")


class IdentifierMap(dict):
    """Keep export-local identifier ordering and placeholder numbering current."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._ordered_keys = None
        self._word_index = None
        self._placeholder_maxima = {}

    def ordered_keys(self):
        if self._ordered_keys is None:
            self._ordered_keys = tuple(sorted(self, key=len, reverse=True))
        return self._ordered_keys

    def candidate_positions(self, text):
        """Find ordered candidates using a whole word required by each boundary match."""
        keys = self.ordered_keys()
        if self._word_index is None:
            words = [set(_IDENTIFIER_WORD.findall(key)) for key in keys]
            frequency = Counter(word for terms in words for word in terms)
            index = defaultdict(list)
            fallback = []
            for position, terms in enumerate(words):
                if terms and isinstance(self[keys[position]], str) and "\\" not in self[keys[position]]:
                    word = min(terms, key=lambda term: (frequency[term], term))
                    index[word].append(position)
                else:
                    fallback.append(position)
            self._word_index = (index, fallback)
        index, fallback = self._word_index
        buckets = [index[word] for word in set(_IDENTIFIER_WORD.findall(text)) if word in index]
        if fallback:
            buckets.append(fallback)
        if len(buckets) <= 1:
            return buckets[0] if buckets else []
        return list(heapq.merge(*buckets))

    def __setitem__(self, key, value):
        present = key in self
        changed = not present or self[key] != value
        if changed:
            self._word_index = None
        if not present:
            self._ordered_keys = None
        elif changed:
            self._placeholder_maxima.clear()
        super().__setitem__(key, value)
        if changed and self._placeholder_maxima:
            if not isinstance(value, str):
                self._placeholder_maxima.clear()
            elif match := _PLACEHOLDER_NUMBER_PATTERN.fullmatch(value):
                stem, number = match.groups()
                if stem in self._placeholder_maxima:
                    self._placeholder_maxima[stem] = max(self._placeholder_maxima[stem], int(number))

    def __delitem__(self, key):
        super().__delitem__(key)
        self._word_index = None
        self._ordered_keys = None
        self._placeholder_maxima.clear()

    def next_placeholder(self, stem):
        if stem not in self._placeholder_maxima:
            pattern = re.compile(rf"^{re.escape(stem)}-(\d+)\.example\.com$")
            self._placeholder_maxima[stem] = max(
                (int(match.group(1)) for value in self.values() if (match := pattern.fullmatch(value))), default=0)
        return f"{stem}-{self._placeholder_maxima[stem] + 1}.example.com"

    def setdefault(self, key, default=None):
        if key not in self:
            self[key] = default
        return self[key]

    def update(self, *args, **kwargs):
        for key, value in dict(*args, **kwargs).items():
            self[key] = value

    def __ior__(self, other):
        self.update(other)
        return self

    def pop(self, key, *default):
        present = key in self
        value = super().pop(key, *default)
        if present:
            self._ordered_keys = None
            self._word_index = None
            self._placeholder_maxima.clear()
        return value

    def popitem(self):
        item = super().popitem()
        self._word_index = None
        self._ordered_keys = None
        self._placeholder_maxima.clear()
        return item

    def clear(self):
        if self:
            super().clear()
            self._word_index = None
            self._ordered_keys = None
            self._placeholder_maxima.clear()


def build_identifier_map(environments: list) -> dict:
    """Builds the real-value -> placeholder map used by scrub_text()'s known-identifier pass.
    Every environment's FQDNs/usernames/VmNames are pooled into one map (rather than one per
    environment) since Logs/ is shared across all environments and a log line from an
    unrelated environment's check still needs its own FQDN/username/VM name scrubbed. Each
    FQDN/VM name gets its own placeholder numbering sequence per type tag, so e.g. the first
    Aria Operations VM is "ariaoperations-vm-1" regardless of how many vCenter or SDDC Manager
    hosts were numbered first.

    Also maps each FQDN's short label (the part before the first dot, e.g. "sfo-w01-vc01" out
    of "sfo-w01-vc01.example.com") to that FQDN's placeholder without the domain suffix - vCenter
    checks log the vCenter's short name (from the connection object), not its FQDN, so the FQDN
    substitution alone would miss every "Invoking ... on \"sfo-w01-vc01\"" line."""
    fqdns: dict = {}
    usernames: set = set()
    vm_names: dict = {}
    for environment in environments:
        _walk_identifier_values(environment, fqdns, usernames, vm_names)

    identifier_map = IdentifierMap()
    fqdns_by_type: dict = {}
    for fqdn, type_tag in fqdns.items():
        fqdns_by_type.setdefault(type_tag, []).append(fqdn)
    for type_tag, values in fqdns_by_type.items():
        stem = _fqdn_placeholder_stem(type_tag)
        for index, fqdn in enumerate(sorted(values), start=1):
            placeholder = f"{stem}-{index}.example.com"
            identifier_map[fqdn] = placeholder
            short_label = fqdn.split(".", 1)[0]
            if short_label and short_label != fqdn:
                identifier_map.setdefault(short_label, f"{stem}-{index}")

    for index, username in enumerate(sorted(usernames), start=1):
        identifier_map[username] = f"{_USERNAME_PLACEHOLDER_PREFIX}-{index}"

    vm_names_by_type: dict = {}
    for vm_name, type_tag in vm_names.items():
        vm_names_by_type.setdefault(type_tag, []).append(vm_name)
    for type_tag, values in vm_names_by_type.items():
        stem = _vm_placeholder_stem(type_tag)
        for index, vm_name in enumerate(sorted(values), start=1):
            identifier_map[vm_name] = f"{stem}-{index}"

    return identifier_map


def build_domain_suffixes(environments: list) -> set:
    """Derives the set of internal domain suffixes to generically redact, from the same
    environments.json data build_identifier_map() reads. Kept as a separate call (rather than
    folded into the identifier map) since it drives a regex pass, not a literal one."""
    fqdns: dict = {}
    usernames: set = set()
    vm_names: dict = {}
    for environment in environments:
        _walk_identifier_values(environment, fqdns, usernames, vm_names)
    return _domain_suffixes(fqdns)


def _infer_type_from_context(text: str, match_start: int) -> str:
    """Infers a host's type from the nearest product name on its own line."""
    window = text[max(text.rfind("\n", 0, match_start) + 1, match_start - _CONTEXT_WINDOW_CHARS):match_start]
    candidates = [(match.end(), type_tag) for type_tag, pattern in _TYPE_CONTEXT_PATTERNS
                  for match in pattern.finditer(window)]
    return max(candidates)[1] if candidates else None


def build_check_target_types(catalog: dict) -> dict:
    """Returns explicit scrub target types keyed by check ID from CheckCatalog.json."""
    target_types = {}
    for check_id, entry in (catalog or {}).items():
        if not isinstance(check_id, str) or not isinstance(entry, dict):
            continue
        target_type = entry.get("targetType")
        if isinstance(target_type, str) and target_type.strip():
            target_types[check_id.lower()] = target_type.strip().lower()
    return target_types


def _type_from_check_context(text: str, match_start: int, check_target_types: dict = None) -> str:
    """Returns the target type declared by the nearest check ID before a host occurrence.

    Log lines carry the ID in a bracketed tag; findings JSON carries it in a CheckId property.
    Only IDs on the host's own line with an explicit targetType catalog mapping are handled.
    """
    window = text[max(text.rfind("\n", 0, match_start) + 1, match_start - _CONTEXT_WINDOW_CHARS):match_start]
    for match in reversed(list(_CHECK_CONTEXT_PATTERN.finditer(window))):
        target_type = (check_target_types or {}).get(match.group(1).lower())
        if target_type:
            return target_type
    return None


def _type_from_endpoint_role(text: str, match_start: int) -> str:
    """Type a host explicitly named as a connection endpoint on its log line."""
    window = text[max(text.rfind("\n", 0, match_start) + 1, match_start - _CONTEXT_WINDOW_CHARS):match_start]
    matches = list(_ENDPOINT_ROLE_PATTERN.finditer(window))
    if not matches:
        return None
    role = re.sub(r"[\s_-]", "", matches[-1].group(1).lower())
    return _ENDPOINT_ROLE_TYPES.get(role)


def _host_type_evidence(text: str, match_start: int, check_target_types: dict = None) -> tuple:
    role_type = _type_from_endpoint_role(text, match_start)
    if role_type:
        return role_type, 3
    check_type = _type_from_check_context(text, match_start, check_target_types)
    if check_type:
        return check_type, 2
    inferred_type = _infer_type_from_context(text, match_start)
    return inferred_type, 1 if inferred_type else 0


def _next_placeholder(identifier_map: dict, type_tag: str) -> str:
    """Picks the next unused placeholder for this type tag's numbering sequence, continuing
    the numbering already present in identifier_map so a domain-suffix-discovered host never
    collides with (or restarts) the numbering used for a known-identifier FQDN of the same
    type."""
    stem = _fqdn_placeholder_stem(type_tag)
    if isinstance(identifier_map, IdentifierMap):
        return identifier_map.next_placeholder(stem)
    pattern = re.compile(rf"^{re.escape(stem)}-(\d+)\.example\.com$")
    numbers = (int(match.group(1)) for value in identifier_map.values()
               if (match := pattern.fullmatch(value)))
    return f"{stem}-{max(numbers, default=0) + 1}.example.com"


def _domain_suffix_pattern(suffix: str) -> "re.Pattern":
    return re.compile(r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?\.)+" + re.escape(suffix) + r"\b")


def _merge_domain_suffix_types(text, patterns, check_target_types, types, evidence):
    """Merge one file's evidence and release its parsed document before the next file."""
    for pattern in patterns:
        for match in pattern.finditer(text):
            real_value = match.group(0)
            if len(real_value) > MAX_DISCOVERED_HOSTNAME_CHARS:
                raise ResourceLimitError(f"Discovered hostname exceeds the {MAX_DISCOVERED_HOSTNAME_CHARS}-character support export limit")
            type_tag, rank = _host_type_evidence(text, match.start(), check_target_types)
            if rank > evidence.get(real_value, -1):
                evidence[real_value] = rank
                types[real_value] = type_tag
    try:
        document = json.loads(text)
    except (ValueError, TypeError):
        return
    for result in _finding_results(document):
        target = result.get("TargetComponent")
        target_type = _finding_target_type(result)
        if not isinstance(target, str) or not target_type:
            continue
        if not any(pattern.fullmatch(target) for pattern in patterns):
            continue
        if evidence.get(target, -1) < 4:
            evidence[target] = 4
            types[target] = target_type

def discover_domain_suffix_types(texts, domain_suffixes: set, check_target_types: dict = None) -> dict:
    """Choose each host's strongest type evidence across the export.

    Findings target semantics outrank endpoint roles, catalog types and nearby product text.
    Equal-ranked findings retain the first observation; unknown hosts remain untyped.
    """
    types = {}
    evidence = {}
    patterns = [_domain_suffix_pattern(suffix) for suffix in domain_suffixes]
    for text in texts:
        _merge_domain_suffix_types(text, patterns, check_target_types, types, evidence)
    return types

def discover_export_metadata(texts, domain_suffixes: set, check_target_types: dict = None) -> tuple:
    """Collect host types and reversible IPv4 addresses during one traversal of the files."""
    types = {}
    evidence = {}
    addresses = set()
    patterns = [_domain_suffix_pattern(suffix) for suffix in domain_suffixes]
    for text in texts:
        _merge_domain_suffix_types(text, patterns, check_target_types, types, evidence)
        addresses.update(match.group(0) for match in _IPV4_PATTERN.finditer(_redact_irreversible(text)))
        if len(types) + len(addresses) > MAX_DISCOVERED_IDENTIFIERS:
            raise ResourceLimitError(f"Support export exceeds the {MAX_DISCOVERED_IDENTIFIERS} discovered identifier limit")
    return types, addresses


def _finding_results(document):
    if isinstance(document, dict):
        if "CheckId" in document and "TargetComponent" in document:
            yield document
        for value in document.values():
            yield from _finding_results(value)
    elif isinstance(document, list):
        for value in document:
            yield from _finding_results(value)


def _finding_target_type(result: dict) -> str:
    area = result.get("Area")
    check_id = result.get("CheckId")
    if isinstance(area, str) and area.lower() in {"esx", "vsan", "tanzu", "vcenter"}:
        return _VCENTER_TYPE
    if check_id == "sddc_cluster_resource_utilization":
        return _VCENTER_TYPE
    target_type = result.get("TargetType")
    if isinstance(target_type, str) and target_type.strip():
        return target_type.strip().lower()
    return None


def _scrub_domain_suffixes(text: str, identifier_map: dict, domain_suffixes: set, discovered_types: dict = None, check_target_types: dict = None) -> str:
    """Redacts any hostname sharing a known internal domain suffix (e.g. a per-domain vCenter
    FQDN like "vcf-pd-vc01.lvn.broadcom.net" discovered at check run-time, never persisted to
    environments.json and therefore absent from identifier_map's literal pass). Each newly-seen
    hostname is assigned the next placeholder for its type - taken from discovered_types (the
    export-wide pre-scan, see discover_domain_suffix_types) when supplied, else resolved from
    explicit check target metadata and nearby product text - and recorded back into identifier_map,
    along with its short label, so the same discovered host - by FQDN or short name - maps
    consistently across every remaining file scrub_text() is called on for this export."""
    placeholders = None
    for suffix in domain_suffixes:
        pattern = _domain_suffix_pattern(suffix)

        def _replace(match: "re.Match") -> str:
            nonlocal placeholders
            real_value = match.group(0)
            if len(real_value) > MAX_DISCOVERED_HOSTNAME_CHARS:
                raise ResourceLimitError(f"Discovered hostname exceeds the {MAX_DISCOVERED_HOSTNAME_CHARS}-character support export limit")
            if placeholders is None:
                placeholders = set(identifier_map.values())
            if real_value in placeholders:
                return real_value
            placeholder = identifier_map.get(real_value)
            if placeholder is None:
                if discovered_types is not None:
                    type_tag = discovered_types.get(real_value)
                else:
                    type_tag, _ = _host_type_evidence(text, match.start(), check_target_types)
                placeholder = _next_placeholder(identifier_map, type_tag)
                identifier_map[real_value] = placeholder
                placeholders.add(placeholder)
                short_label = real_value.split(".", 1)[0]
                if short_label and short_label != real_value:
                    identifier_map.setdefault(short_label, placeholder.split(".", 1)[0])
            return placeholder

        text = pattern.sub(_replace, text)
    return text


def redact_credentials(text: str, irreversible_redactions: set = None) -> str:
    """Remove credential values while preserving infrastructure identifiers."""
    decoded_keys = _redact_json_strings(text)
    if irreversible_redactions is not None and decoded_keys != text:
        irreversible_redactions.add("Credential values and Authorization headers")
    text = decoded_keys
    for pattern, replacement in _CREDENTIAL_LINE_PATTERNS:
        text, credential_count = pattern.subn(replacement, text)
        if irreversible_redactions is not None and credential_count:
            irreversible_redactions.add("Credential values and Authorization headers")
    return text


def _redact_irreversible(text: str, irreversible_redactions: set = None) -> str:
    """Remove secrets and shared-placeholder values before collecting reversible IPs."""
    text, pem_count = _PEM_BLOCK_PATTERN.subn("-----BEGIN REDACTED-----\n-----END REDACTED-----", text)
    if irreversible_redactions is not None and pem_count:
        irreversible_redactions.add("PEM key/certificate blocks")
    text, license_count = _LICENSE_KEY_PATTERN.subn("REDACTED-LICENSE-KEY", text)
    if irreversible_redactions is not None and license_count:
        irreversible_redactions.add("VCF-style license keys")
    text, mac_count = _MAC_PATTERN.subn("00:00:00:00:00:00", text)
    if irreversible_redactions is not None and mac_count:
        irreversible_redactions.add("MAC addresses")
    return redact_credentials(text, irreversible_redactions)


def scrub_text(text: str, identifier_map: dict, domain_suffixes: set = None, discovered_types: dict = None, ipv4_map: dict = None, check_target_types: dict = None, irreversible_redactions: set = None, identifier_patterns: dict = None) -> str:
    """Removes secrets before applying the known-identifier map (longest real value first, so a short value that is a
    substring of a longer one never fragments the longer match), then the domain-suffix pass for
    hosts sharing a known internal domain that were never in the known-identifier map, then the
    generic pattern substitutions. Safe to call on both plain-text logs and JSON findings files -
    every substitution replaces only the matched substring, never the surrounding punctuation.

    discovered_types, when supplied, should be the export-wide result of
    discover_domain_suffix_types() run across every file in the export - it lets a newly-seen
    host be typed from its best context anywhere in the export rather than only this call's own
    text, so a context-free mention in one file no longer permanently locks in the untagged
    "host" placeholder for a host that is unambiguously typed elsewhere.

    ipv4_map supplies export-wide address replacements, kept separate from identifier_map
    to prevent the literal pass from replacing an IP before the IPv4 regex pass.

    identifier_patterns, when supplied, retains compiled patterns for this export only.
    Maps returned by build_identifier_map also retain sorted keys until membership changes.

    Each known value is matched with \\b word boundaries rather than a plain substring
    replace: a short username or VM name (e.g. "admin") is otherwise liable to match inside an
    unrelated word that merely contains it (e.g. the "vdcadmintool" binary name), corrupting
    the line instead of redacting anything real."""
    text = _redact_irreversible(text, irreversible_redactions)
    indexed = isinstance(identifier_map, IdentifierMap) and len(identifier_map) >= 32 and len(text) <= 4096
    ordered_keys = identifier_map.ordered_keys() if isinstance(identifier_map, IdentifierMap) else sorted(identifier_map, key=len, reverse=True)
    positions = iter(identifier_map.candidate_positions(text) if indexed else range(len(ordered_keys)))
    while (position := next(positions, None)) is not None:
        real_value = ordered_keys[position]
        if real_value not in text:
            continue
        pattern = identifier_patterns.get(real_value) if identifier_patterns is not None else None
        if pattern is None:
            pattern = re.compile(r"\b" + re.escape(real_value) + r"\b")
            if identifier_patterns is not None:
                identifier_patterns[real_value] = pattern
        updated = pattern.sub(identifier_map[real_value], text)
        if indexed and updated != text:
            # Substitution can introduce a later match or move a word boundary.
            positions = iter([candidate for candidate in identifier_map.candidate_positions(updated) if candidate > position])
        text = updated

    if domain_suffixes:
        text = _scrub_domain_suffixes(text, identifier_map, domain_suffixes, discovered_types, check_target_types)

    if ipv4_map is None:
        ipv4_map = build_ipv4_map([text])
    text = _IPV4_PATTERN.sub(lambda match: ipv4_map.get(match.group(0), "0.0.0.0"), text)
    return text
