"""Safe, version-based CVE mapping with NVD API 2.0 lookup and offline fallback.

All findings produced by this module are POTENTIAL vulnerabilities inferred from
service names and version banners. They do NOT verify exploitability or patch
backports.
"""

import json
import re
import urllib.error
import urllib.parse
import urllib.request

DEFAULT_NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

VERSION_NUMBER_RE = re.compile(r"\d+")

# Curated offline CVE & remediation catalog used as a reliable fallback when NVD
# is unavailable, rate-limited, or disabled.
OFFLINE_CVE_RULES = [
    {
        "cve_id": "CVE-2024-6387",
        "title": "Potential OpenSSH Signal Handler Race Condition (regreSSHion)",
        "products": ("openssh",),
        "services": ("ssh",),
        "min_version": (8, 5),
        "max_version_exclusive": (9, 8),
        "cvss_score": 8.1,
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
        "description": (
            "Redis versions prior to 7.2.6 may be affected by memory safety flaws when "
            "executing specially crafted Lua scripts."
        ),
        "remediation": (
            "Upgrade Redis to 7.2.6 or newer, require strong ACL authentication, and "
            "do not expose Redis directly to untrusted networks."
        ),
    },
    # Unversioned / legacy protocol exposure advisories (clearly labeled potential)
    {
        "cve_id": "CVE-1999-0619",
        "title": "Potential Cleartext Telnet Service Exposure",
        "products": (),
        "services": ("telnet",),
        "allow_unversioned": True,
        "cvss_score": 7.5,
        "description": (
            "An open Telnet service was detected. Telnet transmits credentials and "
            "session traffic in cleartext without encryption."
        ),
        "remediation": (
            "Disable Telnet and migrate administrative access to SSH with strong "
            "authentication and network access controls."
        ),
    },
    {
        "cve_id": "CVE-2020-0796",
        "title": "Potential SMBv3 Exposure (Verify Windows Patch Level)",
        "products": (),
        "services": ("microsoft-ds", "netbios-ssn"),
        "allow_unversioned": True,
        "cvss_score": 7.5,
        "description": (
            "An open SMB service (port 445/139) was detected. Unpatched SMBv3 "
            "implementations have been affected by severe vulnerabilities such as "
            "CVE-2020-0796. Banner detection alone cannot confirm Windows patch status."
        ),
        "remediation": (
            "Verify the operating system is fully patched, disable SMBv1, enable SMB "
            "signing, and restrict port 445 access with host firewall rules."
        ),
    },
    {
        "cve_id": "CVE-2019-0708",
        "title": "Potential Remote Desktop (RDP) Exposure (Verify Patch Level)",
        "products": (),
        "services": ("ms-wbt-server", "rdp"),
        "allow_unversioned": True,
        "cvss_score": 7.5,
        "description": (
            "An open Remote Desktop Protocol (RDP) service was detected. Older or "
            "unpatched RDP services may be affected by critical flaws such as BlueKeep. "
            "Manual verification of OS patches and NLA configuration is required."
        ),
        "remediation": (
            "Confirm current OS security updates, enable Network Level Authentication "
            "(NLA), and restrict RDP behind a VPN or trusted management subnet."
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


def classify_cvss_severity(score):
    """Map a numeric CVSS base score (0.0-10.0) to VulnX severity levels."""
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
    if not isinstance(metrics, dict):
        return None
    for metric_key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(metric_key)
        if isinstance(entries, list) and entries:
            cvss_data = entries[0].get("cvssData", {})
            score = cvss_data.get("baseScore")
            if score is not None:
                try:
                    return round(float(score), 1)
                except (TypeError, ValueError):
                    continue
    return None


def _extract_english_description(descriptions):
    if not isinstance(descriptions, list):
        return ""
    for item in descriptions:
        if isinstance(item, dict) and item.get("lang") == "en" and item.get("value"):
            return str(item["value"]).strip()
    if descriptions and isinstance(descriptions[0], dict):
        return str(descriptions[0].get("value", "")).strip()
    return ""


def fetch_nvd_cves(
    keyword_query,
    api_url=DEFAULT_NVD_API_URL,
    timeout=6,
    api_key="",
    results_per_page=3,
    http_opener=None,
):
    """Query the NVD REST API 2.0 safely with timeout and graceful error handling.

    Returns (list_of_cve_dicts, error_message_or_none).
    """
    query = str(keyword_query or "").strip()
    if not query:
        return [], "Empty search query."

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
        return [], f"NVD API returned HTTP {exc.code}."
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return [], f"NVD API unreachable or timed out: {exc}"
    except (json.JSONDecodeError, ValueError) as exc:
        return [], f"Invalid JSON received from NVD API: {exc}"

    vulnerabilities = payload.get("vulnerabilities", [])
    if not isinstance(vulnerabilities, list):
        return [], "Unexpected NVD response structure."

    parsed = []
    for wrapper in vulnerabilities:
        cve = wrapper.get("cve", {}) if isinstance(wrapper, dict) else {}
        cve_id = str(cve.get("id") or "").strip().upper()
        if not cve_id.startswith("CVE-"):
            continue
        score = _extract_cvss_from_nvd_metrics(cve.get("metrics", {}))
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
                "severity": classify_cvss_severity(score),
                "description": description,
                "source": "NVD Live API",
            }
        )

    return parsed, None


def match_offline_cves(service_name, product, version):
    """Match a discovered service/product/version against the offline CVE catalog."""
    svc = str(service_name or "").strip().lower()
    prod = str(product or "").strip().lower()
    ver_tuple = parse_version_tuple(version)

    matches = []
    for rule in OFFLINE_CVE_RULES:
        products = rule.get("products", ())
        services = rule.get("services", ())

        if rule.get("allow_unversioned"):
            if svc in services:
                matches.append(
                    {
                        "cve_id": rule["cve_id"],
                        "title": rule["title"],
                        "cvss_score": rule["cvss_score"],
                        "severity": classify_cvss_severity(rule["cvss_score"]),
                        "description": rule["description"],
                        "remediation": rule["remediation"],
                        "source": "Offline Fallback",
                    }
                )
            continue

        product_match = any(token in prod for token in products) if prod else False
        service_match = svc in services if services else True
        if not product_match or not service_match:
            continue

        if _version_in_range(
            ver_tuple,
            min_ver=rule.get("min_version"),
            max_ver_exclusive=rule.get("max_version_exclusive"),
        ):
            matches.append(
                {
                    "cve_id": rule["cve_id"],
                    "title": rule["title"],
                    "cvss_score": rule["cvss_score"],
                    "severity": classify_cvss_severity(rule["cvss_score"]),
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
):
    """Map an open PortResult to potential CVE findings using NVD + offline fallback."""
    if str(port_result.state or "").lower() != "open":
        return []

    service_name = port_result.service or "unknown"
    product = (port_result.product or "").strip()
    version = (port_result.version or "").strip()
    affected_version = port_result.full_version

    offline_matches = match_offline_cves(service_name, product, version)
    by_cve = {item["cve_id"]: item for item in offline_matches}

    # Query NVD when enabled and a concrete product + version banner is available.
    if nvd_enabled and product and version:
        keyword = f"{product} {version}"
        nvd_items, _error = fetch_nvd_cves(
            keyword_query=keyword,
            api_url=nvd_api_url,
            timeout=nvd_timeout,
            api_key=nvd_api_key,
            http_opener=http_opener,
        )
        for item in nvd_items:
            cve_id = item["cve_id"]
            if cve_id in by_cve:
                # Enrich existing offline entry with live NVD details & CVSS score.
                existing = by_cve[cve_id]
                by_cve[cve_id] = {
                    **existing,
                    "cvss_score": (
                        item["cvss_score"]
                        if item["cvss_score"] is not None
                        else existing["cvss_score"]
                    ),
                    "severity": (
                        item["severity"]
                        if item["cvss_score"] is not None
                        else existing["severity"]
                    ),
                    "description": item["description"] or existing["description"],
                    "source": "NVD Live API",
                }
            else:
                by_cve[cve_id] = {
                    "cve_id": cve_id,
                    "title": f"Potential {product} Vulnerability ({cve_id})",
                    "cvss_score": item["cvss_score"],
                    "severity": item["severity"],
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
