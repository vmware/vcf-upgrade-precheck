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
# =============================================================================
"""Bind transient VCF 9 scan passwords to saved endpoint identities."""


from uuid import UUID


def _endpoint_key(fqdn: str) -> str:
    return fqdn.strip().rstrip(".").casefold()


def resolve_vcf9_run_credentials(environment: dict, raw_item: dict, include_manager_root: bool = False,
                                 *, manager_domains: dict | None = None, include_supplied_manager_roots: bool = False,
                                 required_roles: set[str] | None = None) -> list[dict]:
    """Bind request passwords to saved identities; include manager roots only when explicitly requested."""
    endpoints = environment.get("endpoints") or {}
    is_91 = environment.get("environmentType") == "VCF9.1"
    release = "VCF 9.1" if is_91 else "VCF 9.0"
    expected = []
    for role in ("vcf_ops", "fleet_management", "sddc_manager", "vcf_automation", "vcf_ops_for_networks"):
        entries = endpoints.get(role) or []
        if isinstance(entries, dict):
            entries = [entries]
        if not isinstance(entries, list):
            raise ValueError(f"The saved {release} endpoints are invalid.")
        for endpoint in entries:
            if not isinstance(endpoint, dict):
                raise ValueError(f"The saved {release} endpoints are invalid.")
            fqdn = endpoint.get("fqdn")
            username = endpoint.get("username")
            if role == "vcf_automation" and (username is None or username == ""):
                continue
            if (not isinstance(fqdn, str) or not _endpoint_key(fqdn) or fqdn.startswith(("-", "/"))
                    or not isinstance(username, str) or not username.strip() or username.startswith(("-", "/"))):
                raise ValueError(f"The saved {release} endpoints are incomplete.")
            expected.append((role, _endpoint_key(fqdn), fqdn, username))
    if not any(role == "sddc_manager" for role, *_ in expected) or sum(role == "vcf_ops" for role, *_ in expected) != 1 or sum(
        role == "fleet_management" for role, *_ in expected
    ) != 1:
        raise ValueError(f"The saved {release} endpoints are incomplete.")
    if len({(role, fqdn) for role, fqdn, *_ in expected}) != len(expected):
        raise ValueError(f"The saved {release} endpoints contain duplicate FQDNs.")
    if not is_91 and next(username for role, _, _, username in expected if role == "fleet_management") != "admin@local":
        raise ValueError("The saved VCF Fleet Manager username must be admin@local.")
    allowed = {"environmentId", "credentials", "credentialAttemptId"}
    if is_91:
        allowed.add("fleetPlanId")
    if set(raw_item) - allowed:
        raise ValueError(f"{release} requires one password per configured connection and no extra credential fields.")
    supplied = raw_item.get("credentials")
    if not isinstance(supplied, list):
        raise ValueError(f"Enter a password for every {release} connection.")
    passwords = {}
    root_passwords = {}
    for entry in supplied:
        if not isinstance(entry, dict) or set(entry) not in ({"role", "fqdn", "password"}, {"role", "fqdn", "password", "rootPassword"}):
            raise ValueError(f"{release} credentials must contain a role, FQDN, and password.")
        role, fqdn, password = entry["role"], entry["fqdn"], entry["password"]
        if not isinstance(role, str) or not isinstance(fqdn, str) or not isinstance(password, str) or not password:
            raise ValueError(f"Enter a password for every {release} connection.")
        key = (role, _endpoint_key(fqdn))
        if key in passwords:
            raise ValueError(f"{release} credentials contain a duplicate connection.")
        if "rootPassword" in entry:
            root_password = entry["rootPassword"]
            if role != "sddc_manager" or environment.get("enableRootCredentialChecks") is not True:
                raise ValueError("Root passwords are only accepted for SDDC Managers with GuestOS checks enabled.")
            if not isinstance(root_password, str) or not root_password:
                raise ValueError("Enter a non-empty root password for the SDDC Manager.")
            root_passwords[key] = root_password
        passwords[key] = password
    known = {(role, fqdn) for role, fqdn, *_ in expected}
    excluded = {("sddc_manager", _endpoint_key(fqdn)) for fqdn, domains in (manager_domains or {}).items() if domains == []}
    required = known if required_roles is None else {key for key in known if key[0] in required_roles}
    required = required - excluded
    if not required <= passwords.keys() <= known:
        if required_roles is None:
            raise ValueError(f"{release} credentials must match every configured connection exactly.")
        raise ValueError(f"{release} credentials must match the configured connections required for this scan.")
    if include_manager_root:
        required_roots = {key for key in known - excluded if key[0] == "sddc_manager"}
    else:
        required_roots = root_passwords.keys() - excluded if include_supplied_manager_roots else set()
    if not required_roots <= root_passwords.keys():
        raise ValueError("Enter a root password for every SDDC Manager required by the selected GuestOS checks.")
    return [
        {"role": role, "fqdn": fqdn, "username": username, "password": passwords[(role, key)],
         **({"rootPassword": root_passwords[(role, key)]} if (role, key) in required_roots else {})}
        for role, key, fqdn, username in expected if (role, key) in passwords and (role, key) not in excluded
    ]


def build_vcf9_run_payload(environment: dict, raw_item: dict, include_fleet: bool = False,
                           include_operations: bool = False, include_manager_root: bool = False,
                           include_automation: bool = False, include_networks: bool = False,
                           *, manager_domains: dict | None = None) -> dict:
    """Bind only selected run secrets to saved endpoint identities for the headless runner."""
    required_roles = {role for role, include in (
        ("sddc_manager", True), ("fleet_management", include_fleet), ("vcf_ops", include_operations),
        ("vcf_automation", include_automation), ("vcf_ops_for_networks", include_networks),
    ) if include}
    resolved = resolve_vcf9_run_credentials(environment, raw_item, include_manager_root=include_manager_root,
                                            manager_domains=manager_domains, required_roles=required_roles)
    endpoints = environment["endpoints"]
    fleet_identity = endpoints["fleet_management"]
    operations_identity = endpoints["vcf_ops"]
    if isinstance(fleet_identity, list):
        fleet_identity = fleet_identity[0]
    if isinstance(operations_identity, list):
        operations_identity = operations_identity[0]
    saved_managers = {
        _endpoint_key(endpoint["fqdn"]): endpoint
        for endpoint in environment["endpoints"]["sddc_manager"]
    }
    payload = {"sddcManagers": [
        {
            "fqdn": entry["fqdn"],
            "username": entry["username"],
            "instanceName": str(saved_managers[_endpoint_key(entry["fqdn"])].get("instanceName") or ""),
            "password": entry["password"],
            **({"rootPassword": entry["rootPassword"]} if "rootPassword" in entry else {}),
        }
        for entry in resolved if entry["role"] == "sddc_manager"
    ]}
    is_91 = environment.get("environmentType") == "VCF9.1"
    if is_91:
        payload["environmentType"] = "VCF9.1"
        plan_id = raw_item.get("fleetPlanId", "")
        if plan_id:
            try:
                plan = UUID(str(plan_id))
                if not plan.int:
                    raise ValueError
            except ValueError as exc:
                raise ValueError("Enter a valid Fleet Lifecycle upgrade plan ID.") from exc
            payload["fleetPlanId"] = str(plan)
    management_endpoints = [{"type": "VCF Services Runtime" if is_91 else "VCF Fleet Manager", "fqdn": fleet_identity["fqdn"]}]
    automation = environment["endpoints"].get("vcf_automation") or []
    if isinstance(automation, dict):
        automation = [automation]
    if not isinstance(automation, list):
        raise ValueError("Saved Automation identities are invalid.")
    for endpoint in automation:
        if not isinstance(endpoint, dict) or not isinstance(endpoint.get("fqdn"), str) or not _endpoint_key(endpoint["fqdn"]):
            raise ValueError("Saved Automation identities are incomplete.")
        management_endpoints.append({"type": "VCF Automation", "fqdn": endpoint["fqdn"]})
    saved_networks = endpoints.get("vcf_ops_for_networks") or []
    if isinstance(saved_networks, dict):
        saved_networks = [saved_networks]
    for endpoint in saved_networks:
        management_endpoints.append({"type": "VCF Operations for Networks", "fqdn": endpoint["fqdn"]})
    management_endpoints.append({"type": "VCF Operations", "fqdn": operations_identity["fqdn"]})
    payload["managementEndpoints"] = management_endpoints
    if include_fleet:
        fleet = next(entry for entry in resolved if entry["role"] == "fleet_management")
        payload["fleetManager"] = {"fqdn": fleet["fqdn"], "password": fleet["password"]}
        if is_91:
            payload["fleetManager"]["username"] = fleet["username"]
    if include_operations:
        operations = next(entry for entry in resolved if entry["role"] == "vcf_ops")
        payload["operations"] = {
            "fqdn": operations["fqdn"], "username": operations["username"], "password": operations["password"],
        }
    if include_automation:
        providers = [entry for entry in resolved if entry["role"] == "vcf_automation"]
        if len(providers) > 1:
            raise ValueError("Only one VCF Automation endpoint is supported per environment.")
        if providers:
            payload["automation"] = {key: providers[0][key] for key in ("fqdn", "username", "password")}
    networks = [entry for entry in resolved if entry["role"] == "vcf_ops_for_networks"]
    if include_networks and networks:
        payload["networks"] = [{key: entry[key] for key in ("fqdn", "username", "password")} for entry in networks]
    return payload
