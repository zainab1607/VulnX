"""Safe, version-based CVE mapping with NVD API 2.0 lookup and offline fallback.

All findings produced by this module are POTENTIAL vulnerabilities inferred from
detected product names and version banners. Port-only unversioned banners are
never mapped to specific OS/software CVEs, and automated mapping never marks a
finding as Confirmed.
"""

import json
import re
import urllib.error
import urllib.parse
import urllib.request

DEFAULT_NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

VERSION_NUMBER_RE = re.compile(r"\d+")

# Curated offline CVE & remediation catalog with verified official CVSS v3.1
# scores, vectors, and strict affected version matching.
OFFLINE_CVE_RULES = [
    {
        "cve_id": "CVE-2024-6387",
        "title": "Potential OpenSSH Signal Handler Race Condition (regreSSHion)",
        "products": ("openssh",),
        "services": ("ssh",),
        "min_version": (8, 5),
        "max_version_exclusive": (9, 8),
        "cvss_score": 8.1,
        "cvss_version": "CVSS 3.1",
        "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "description": (
            "OpenSSH versions 8.5p1 through 9.7p1 may be affected by a signal handler "
            "race condition in sshd on glibc-based Linux systems. Verify your OS vendor "
            "patch level before concluding the host is vulnerable."
        ),
        "remediation": (
            "Upgrade OpenSSH to 9.8p1 or later (or apply your OS vendor's backported "
            "security patch) and restrict SSH access to trusted management networks."
        ),
    },
    {
        "cve_id": "CVE-2023-38408",
        "title": "Potential OpenSSH ssh-agent PKCS#11 Remote Code Execution",
        "products": ("openssh",),
        "services": ("ssh",),
        "min_version": (5, 5),
        "max_version_exclusive": (9, 3, 2),
        "cvss_score": 9.8,
        "cvss_version": "CVSS 3.1",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "description": (
            "OpenSSH versions prior to 9.3p2 may allow unintended PKCS#11 library "
            "loading when ssh-agent forwarding is enabled. Confirm whether agent "
            "forwarding is used and whether vendor patches are installed."
        ),
        "remediation": (
            "Update OpenSSH to 9.3p2 or newer, disable SSH agent forwarding unless "
            "explicitly needed, and enforce key-based authentication."
        ),
    },
    {
        "cve_id": "CVE-2021-41773",
        "title": "Potential Apache HTTP Server Path Traversal",
        "products": ("apache", "httpd"),
        "services": ("http", "https", "http-proxy"),
        "min_version": (2, 4, 49),
        "max_version_exclusive": (2, 4, 51),
        "cvss_score": 7.5,
        "cvss_version": "CVSS 3.1",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "description": (
            "Apache HTTP Server 2.4.49 and 2.4.50 contain a path normalization flaw "
            "that could expose files outside the document root if 'Require all denied' "
            "is misconfigured. Confirm exact package version and configuration."
        ),
        "remediation": (
            "Upgrade Apache HTTP Server to 2.4.51 or the latest 2.4.x release and "
            "verify strict directory access controls."
        ),
    },
    {
        "cve_id": "CVE-2024-27316",
        "title": "Potential Apache HTTP Server HTTP/2 CONTINUATION Flood",
        "products": ("apache", "httpd"),
        "services": ("http", "https", "http-proxy"),
        "min_version": (2, 4, 17),
        "max_version_exclusive": (2, 4, 59),
        "cvss_score": 7.5,
        "cvss_version": "CVSS 3.1",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
        "description": (
            "Apache HTTP Server versions 2.4.17 through 2.4.58 may be susceptible to "
            "memory exhaustion via excessive HTTP/2 CONTINUATION frames when HTTP/2 is enabled."
        ),
        "remediation": (
            "Upgrade Apache HTTP Server to 2.4.59 or newer and review HTTP/2 limits."
        ),
    },
    {
        "cve_id": "CVE-2024-24989",
        "title": "Potential nginx HTTP/3 Memory Disclosure / Crash",
        "products": ("nginx",),
        "services": ("http", "https", "http-proxy"),
        "min_version": (1, 0),
        "max_version_exclusive": (1, 25, 4),
        "cvss_score": 7.5,
        "cvss_version": "CVSS 3.1",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
        "description": (
            "Older nginx releases prior to 1.25.4 may be affected by protocol handling "
            "flaws depending on compiled modules and vendor backports. Confirm installed "
            "package security patches."
        ),
        "remediation": (
            "Upgrade nginx to the latest supported mainline or stable branch and "
            "disable unused HTTP modules."
        ),
    },
    {
        "cve_id": "CVE-2024-34069",
        "title": "Potential Werkzeug Debugger Protection Bypass",
        "products": ("werkzeug",),
        "services": ("http", "http-alt", "upnp"),
        "min_version": (0, 1),
        "max_version_exclusive": (3, 0, 3),
        "cvss_score": 6.6,
        "cvss_version": "CVSS 3.1",
        "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:H",
        "description": (
            "Werkzeug versions prior to 3.0.3 have a debugger host-validation weakness "
            "if the interactive debugger is enabled and exposed."
        ),
        "remediation": (
            "Upgrade Werkzeug to 3.0.3 or later, disable debug mode in non-development "
            "environments, and serve Flask behind a production WSGI server."
        ),
    },
    {
        "cve_id": "CVE-2011-2523",
        "title": "Potential vsftpd 2.3.4 Backdoor Distribution",
        "products": ("vsftpd",),
        "services": ("ftp",),
        "min_version": (2, 3, 4),
        "max_version_exclusive": (2, 3, 5),
        "cvss_score": 9.8,
        "cvss_version": "CVSS 3.1",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "description": (
            "A compromised archive of vsftpd 2.3.4 contained an unauthorized backdoor. "
            "Confirm software provenance and package checksums."
        ),
        "remediation": (
            "Replace vsftpd with a verified current release from an official OS "
            "repository and prefer SFTP over plain FTP."
        ),
    },
    {
        "cve_id": "CVE-2024-20960",
        "title": "Potential MySQL Server Outdated Version Risk",
        "products": ("mysql",),
        "services": ("mysql",),
        "min_version": (5, 0),
        "max_version_exclusive": (8, 0, 36),
        "cvss_score": 5.5,
        "cvss_version": "CVSS 3.1",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:N/I:L/A:H",
        "description": (
            "MySQL Server versions earlier than 8.0.36 may lack recent security fixes "
            "for privilege and denial-of-service issues."
        ),
        "remediation": (
            "Upgrade MySQL to the latest patched 8.0.x or 8.4.x release and bind the "
            "database service to localhost or an isolated private subnet."
        ),
    },
    {
        "cve_id": "CVE-2024-0985",
        "title": "Potential PostgreSQL Refresh Materialized View Privilege Issue",
        "products": ("postgresql",),
        "services": ("postgresql",),
        "min_version": (11, 0),
        "max_version_exclusive": (16, 2),
        "cvss_score": 8.0,
        "cvss_version": "CVSS 3.1",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:U/C:H/I:H/A:H",
        "description": (
            "PostgreSQL versions before 16.2 (and corresponding older minor branches) "
            "may execute late-bound commands with elevated privileges during view refresh."
        ),
        "remediation": (
            "Apply the latest PostgreSQL minor security update and restrict remote "
            "database connections via pg_hba.conf and firewall rules."
        ),
    },
    {
        "cve_id": "CVE-2024-31449",
        "title": "Potential Redis Lua Library Buffer Issue",
        "products": ("redis",),
        "services": ("redis",),
        "min_version": (6, 0),
        "max_version_exclusive": (7, 2, 6),
        "cvss_score": 7.0,
        "cvss_version": "CVSS 3.1",
        "cvss_vector": "CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:H",
        "description": (
            "Redis versions prior to 7.2.6 may be affected by memory safety flaws when "
            "executing specially crafted Lua scripts."
        ),
        "remediation": (
            "Upgrade Redis to 7.2.6 or newer, require strong ACL authentication, and "
            "do not expose Redis directly to untrusted networks."
        ),
    },
    # Version-matched Windows SMBv3 (SMBGhost) & RDP (BlueKeep) rules:
    # Only triggered when an actual affected Windows version banner is detected;
    # never triggered on unversioned open ports.
    {
        "cve_id": "CVE-2020-0796",
        "title": "Potential Windows SMBv3 Compression RCE (SMBGhost)",
        "products": ("windows 10", "windows server 2019", "smbv3"),
        "services": ("microsoft-ds", "netbios-ssn"),
        "affected_version_tokens": ("1903", "1909", "18362", "18363"),
        "cvss_score": 10.0,
        "cvss_version": "CVSS 3.1",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
        "description": (
            "Windows 10 versions 1903/1909 and Windows Server 1903/1909 running SMBv3 "
            "compression may be affected by CVE-2020-0796 if unpatched. Verify installed "
            "Microsoft security updates (KB4551762 or later)."
        ),
        "remediation": (
            "Install KB4551762 or upgrade to a supported Windows release, disable SMBv3 "
            "compression if unpatched, and block TCP port 445 at network boundaries."
        ),
    },
    {
        "cve_id": "CVE-2019-0708",
        "title": "Potential Windows Remote Desktop Services RCE (BlueKeep)",
        "products": ("windows 7", "windows server 2008", "windows xp", "windows 2003"),
        "services": ("ms-wbt-server", "rdp"),
        "affected_version_tokens": ("6.1", "6.0", "5.1", "5.2", "2008", "windows 7"),
        "cvss_score": 9.8,
        "cvss_version": "CVSS 3.1",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "description": (
            "Legacy Windows 7 / Server 2008 / XP Remote Desktop Services may be affected "
            "by CVE-2019-0708 (BlueKeep) if unpatched. Verify OS patch level and NLA status."
        ),
        "remediation": (
            "Upgrade unsupported legacy Windows systems, apply Microsoft's May 2019 "
            "security patches, enable Network Level Authentication (NLA), and restrict RDP."
        ),
    },
]

DEFAULT_SERVICE_REMEDIATIONS = {
    "ssh": "Keep OpenSSH updated via official OS packages, disable root password login, and restrict SSH access by firewall.",
    "http": "Apply the latest web server security patches, disable unused modules, and enforce HTTPS with strong TLS settings.",
    "https": "Keep the web server and TLS libraries patched and review security headers.",
    "ftp": "Upgrade the FTP daemon or replace FTP with SFTP/FTPS and disable anonymous access.",
    "mysql": "Apply the latest database minor security updates and restrict access to trusted hosts only.",
    "postgresql": "Update PostgreSQL to the latest patched minor release and review pg_hba.conf access rules.",
    "redis": "Update Redis, enable ACL authentication, and bind to localhost or a private network.",
}

CVSS_METRIC_LABELS = (
    ("cvssMetricV31", "CVSS 3.1"),
    ("cvssMetricV30", "CVSS 3.0"),
    ("cvssMetricV2", "CVSS 2.0"),
)


def classify_cvss_severity(score):
    """Map a numeric CVSS base score (0.0-10.0) to database-compatible severity levels."""
    if score is None:
        return "Low"
    try:
        numeric = float(score)
    except (TypeError, ValueError):
        return "Low"
    if numeric >= 9.0:
        return "Critical"
    if numeric >= 7.0:
        return "High"
    if numeric >= 4.0:
        return "Medium"
    return "Low"


def parse_version_tuple(version_text):
    """Parse a version banner like '2.4.49' or '9.6p1' into a tuple of ints."""
    if not version_text:
        return ()
    numbers = VERSION_NUMBER_RE.findall(str(version_text))
    return tuple(int(part) for part in numbers[:3])


def _version_in_range(version_tuple, min_ver=None, max_ver_exclusive=None):
    if not version_tuple:
        return False
    if min_ver is not None and version_tuple < tuple(min_ver):
        return False
    if max_ver_exclusive is not None and version_tuple >= tuple(max_ver_exclusive):
        return False
    return True


def _remediation_for_service(service_name):
    key = str(service_name or "").strip().lower()
    return DEFAULT_SERVICE_REMEDIATIONS.get(
        key,
        "Verify the installed software package and OS vendor patch level, apply "
        "official security updates if applicable, and restrict network exposure.",
    )


def _extract_cvss_from_nvd_metrics(metrics):
    """Extract (base_score, cvss_version, cvss_vector) from NVD 2.0 metrics."""
    if not isinstance(metrics, dict):
        return None, "", ""
    for metric_key, version_label in CVSS_METRIC_LABELS:
        entries = metrics.get(metric_key)
        if isinstance(entries, list) and entries:
            cvss_data = entries[0].get("cvssData", {})
            score = cvss_data.get("baseScore")
            vector = str(cvss_data.get("vectorString") or "").strip()
            if score is not None:
                try:
                    return round(float(score), 1), version_label, vector
                except (TypeError, ValueError):
                    continue
    return None, "", ""


def _extract_english_description(descriptions):
    if not isinstance(descriptions, list):
        return ""
    for item in descriptions:
        if isinstance(item, dict) and item.get("lang") == "en" and item.get("value"):
            return str(item["value"]).strip()
    if descriptions and isinstance(descriptions[0], dict):
        return str(descriptions[0].get("value", "")).strip()
    return ""


def _nvd_cve_matches_version(cve_obj, product, version):
    """Verify whether an NVD CVE entry actually mentions or matches the detected version."""
    prod_lower = str(product or "").strip().lower()
    ver_lower = str(version or "").strip().lower()
    ver_tuple = parse_version_tuple(version)
    if not prod_lower or not ver_lower:
        return False

    # 1. Inspect structured CPE match criteria when present in NVD JSON
    configurations = cve_obj.get("configurations", [])
    saw_cpe_criteria = False
    for config in configurations if isinstance(configurations, list) else []:
        for node in config.get("nodes", []) if isinstance(config, dict) else []:
            for match in node.get("cpeMatch", []) if isinstance(node, dict) else []:
                if not isinstance(match, dict) or not match.get("vulnerable", True):
                    continue
                criteria = str(match.get("criteria") or "").lower()
                if not criteria:
                    continue
                saw_cpe_criteria = True
                prod_tokens = [t for t in re.split(r"[\s/_-]+", prod_lower) if len(t) >= 3]
                if not any(tok in criteria for tok in prod_tokens):
                    continue
                parts = criteria.split(":")
                cpe_ver = parts[5] if len(parts) > 5 else "*"
                if cpe_ver not in ("*", "-"):
                    cpe_ver_tuple = parse_version_tuple(cpe_ver)
                    exact_prefix_match = bool(
                        re.match(rf"^{re.escape(cpe_ver)}(?:[^\d.]|$)", ver_lower)
                    )
                    if (
                        cpe_ver == ver_lower
                        or exact_prefix_match
                        or (cpe_ver_tuple and ver_tuple and cpe_ver_tuple == ver_tuple)
                    ):
                        return True
                v_start_inc = parse_version_tuple(match.get("versionStartIncluding"))
                v_start_exc = parse_version_tuple(match.get("versionStartExcluding"))
                v_end_inc = parse_version_tuple(match.get("versionEndIncluding"))
                v_end_exc = parse_version_tuple(match.get("versionEndExcluding"))
                if ver_tuple and any((v_start_inc, v_start_exc, v_end_inc, v_end_exc)):
                    if v_start_inc and ver_tuple < v_start_inc:
                        continue
                    if v_start_exc and ver_tuple <= v_start_exc:
                        continue
                    if v_end_inc and ver_tuple > v_end_inc:
                        continue
                    if v_end_exc and ver_tuple >= v_end_exc:
                        continue
                    return True

    if saw_cpe_criteria:
        return False

    # 2. Fallback when NVD entry omits CPE nodes: require product & exact version token in description
    desc = _extract_english_description(cve_obj.get("descriptions", [])).lower()
    prod_tokens = [t for t in re.split(r"[\s/_-]+", prod_lower) if len(t) >= 3]
    has_product = any(tok in desc for tok in prod_tokens)
    has_version = bool(re.search(rf"(?<!\d){re.escape(ver_lower)}(?!\d)", desc))
    return has_product and has_version


def fetch_nvd_cves(
    keyword_query,
    product="",
    version="",
    api_url=DEFAULT_NVD_API_URL,
    timeout=6,
    api_key="",
    results_per_page=5,
    http_opener=None,
):
    """Query the NVD REST API 2.0 safely with timeout and clear error reporting.

    Returns (list_of_cve_dicts, error_message_or_none).
    """
    query = str(keyword_query or "").strip()
    if not query:
        return [], "Empty NVD search query."

    params = urllib.parse.urlencode(
        {"keywordSearch": query, "resultsPerPage": int(results_per_page)}
    )
    url = f"{api_url}?{params}"
    headers = {
        "Accept": "application/json",
        "User-Agent": "VulnX-Academic-Assessment/1.0",
    }
    if api_key:
        headers["apiKey"] = str(api_key).strip()

    req = urllib.request.Request(url, headers=headers, method="GET")
    opener = http_opener or urllib.request.urlopen

    try:
        with opener(req, timeout=int(timeout) if timeout else 6) as response:
            raw_body = response.read().decode("utf-8", errors="replace")
        payload = json.loads(raw_body)
    except urllib.error.HTTPError as exc:
        return [], f"NVD API returned HTTP {exc.code} for '{query}'."
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return [], f"NVD API unreachable or timed out for '{query}': {exc}"
    except (json.JSONDecodeError, ValueError) as exc:
        return [], f"Invalid JSON received from NVD API for '{query}': {exc}"

    vulnerabilities = payload.get("vulnerabilities", [])
    if not isinstance(vulnerabilities, list):
        return [], f"Unexpected NVD response structure for '{query}'."

    parsed = []
    for wrapper in vulnerabilities:
        cve = wrapper.get("cve", {}) if isinstance(wrapper, dict) else {}
        cve_id = str(cve.get("id") or "").strip().upper()
        if not cve_id.startswith("CVE-"):
            continue
        if product and version and not _nvd_cve_matches_version(cve, product, version):
            continue
        score, cvss_ver, cvss_vec = _extract_cvss_from_nvd_metrics(
            cve.get("metrics", {})
        )
        description = _extract_english_description(cve.get("descriptions", []))
        if not description:
            description = (
                f"Potential CVE match ({cve_id}) retrieved from NVD for '{query}'. "
                "Verify package version and vendor patch status manually."
            )
        parsed.append(
            {
                "cve_id": cve_id,
                "title": f"Potential Vulnerability ({cve_id})",
                "cvss_score": score,
                "cvss_version": cvss_ver,
                "cvss_vector": cvss_vec,
                "severity": classify_cvss_severity(score),
                "verification_status": "Potential",
                "description": description,
                "source": "NVD Live API",
            }
        )

    return parsed, None


def match_offline_cves(service_name, product, version, extra_info=""):
    """Match a discovered service/product/version against the offline CVE catalog.

    Requires an actual detected product and version banner; unversioned ports
    are never mapped to specific CVEs.
    """
    svc = str(service_name or "").strip().lower()
    prod = str(product or "").strip().lower()
    ver_str = str(version or "").strip().lower()
    extra_lower = str(extra_info or "").strip().lower()
    combined_banner = f"{prod} {ver_str} {extra_lower}".strip()
    ver_tuple = parse_version_tuple(version)

    if not prod or (not ver_str and not extra_lower):
        return []

    matches = []
    for rule in OFFLINE_CVE_RULES:
        products = rule.get("products", ())
        services = rule.get("services", ())

        product_match = any(token in combined_banner for token in products)
        service_match = svc in services if services else True
        if not product_match or not service_match:
            continue

        version_matched = False
        if rule.get("affected_version_tokens"):
            version_matched = any(
                bool(re.search(rf"(?<!\d){re.escape(tok)}(?!\d)", combined_banner))
                for tok in rule["affected_version_tokens"]
            )
        else:
            version_matched = _version_in_range(
                ver_tuple,
                min_ver=rule.get("min_version"),
                max_ver_exclusive=rule.get("max_version_exclusive"),
            )

        if version_matched:
            matches.append(
                {
                    "cve_id": rule["cve_id"],
                    "title": rule["title"],
                    "cvss_score": rule["cvss_score"],
                    "cvss_version": rule.get("cvss_version", "CVSS 3.1"),
                    "cvss_vector": rule.get("cvss_vector", ""),
                    "severity": classify_cvss_severity(rule["cvss_score"]),
                    "verification_status": "Potential",
                    "description": rule["description"],
                    "remediation": rule["remediation"],
                    "source": "Offline Fallback",
                }
            )

    return matches


def map_port_to_potential_cves(
    port_result,
    nvd_enabled=True,
    nvd_api_url=DEFAULT_NVD_API_URL,
    nvd_timeout=6,
    nvd_api_key="",
    http_opener=None,
    collect_warnings=None,
):
    """Map an open PortResult with verified product+version to potential CVE findings."""
    if str(port_result.state or "").lower() != "open":
        return []

    service_name = port_result.service or "unknown"
    product = (port_result.product or "").strip()
    version = (port_result.version or "").strip()
    extra_info = (port_result.extra_info or "").strip()
    affected_version = port_result.full_version

    # Require detected product and version banner before mapping CVEs.
    if not product or (not version and not extra_info):
        return []

    offline_matches = match_offline_cves(service_name, product, version, extra_info)
    by_cve = {item["cve_id"]: item for item in offline_matches}

    # Query NVD when enabled and a concrete product + version banner is available.
    if nvd_enabled and product and version:
        keyword = f"{product} {version}"
        nvd_items, nvd_error = fetch_nvd_cves(
            keyword_query=keyword,
            product=product,
            version=version,
            api_url=nvd_api_url,
            timeout=nvd_timeout,
            api_key=nvd_api_key,
            http_opener=http_opener,
        )
        if nvd_error and isinstance(collect_warnings, list):
            collect_warnings.append(nvd_error)

        for item in nvd_items:
            cve_id = item["cve_id"]
            if cve_id in by_cve:
                existing = by_cve[cve_id]
                by_cve[cve_id] = {
                    **existing,
                    "cvss_score": (
                        item["cvss_score"]
                        if item["cvss_score"] is not None
                        else existing["cvss_score"]
                    ),
                    "cvss_version": item["cvss_version"] or existing.get("cvss_version", ""),
                    "cvss_vector": item["cvss_vector"] or existing.get("cvss_vector", ""),
                    "severity": (
                        item["severity"]
                        if item["cvss_score"] is not None
                        else existing["severity"]
                    ),
                    "verification_status": "Potential",
                    "description": item["description"] or existing["description"],
                    "source": "NVD Live API",
                }
            else:
                by_cve[cve_id] = {
                    "cve_id": cve_id,
                    "title": f"Potential {product} Vulnerability ({cve_id})",
                    "cvss_score": item["cvss_score"],
                    "cvss_version": item["cvss_version"],
                    "cvss_vector": item["cvss_vector"],
                    "severity": item["severity"],
                    "verification_status": "Potential",
                    "description": item["description"],
                    "remediation": _remediation_for_service(service_name),
                    "source": "NVD Live API",
                }

    findings = []
    for item in by_cve.values():
        findings.append(
            {
                "port_result_id": port_result.id,
                "port_number": port_result.port_number,
                "affected_service": service_name,
                "affected_version": affected_version,
                **item,
            }
        )

    findings.sort(
        key=lambda f: (
            -(f["cvss_score"] if f["cvss_score"] is not None else -1.0),
            f["cve_id"],
        )
    )
    return findings
