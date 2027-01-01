"""Safe, non-destructive Nmap scanner wrapper using python-nmap."""

from pathlib import Path

from python_nmap import nmap

# Predefined conservative, non-destructive TCP assessment profiles.
# Users can only choose a profile key; raw Nmap arguments are never accepted.
SCAN_PROFILES = {
    "quick": {
        "label": "Quick Service Check (Common TCP Ports)",
        "description": "TCP connect scan with lightweight version detection on 22 common service ports.",
        "ports": "21-25,53,80,110,135,139,143,443,445,1433,3306,3389,5000,5432,6379,8000,8080,8443",
        "arguments": "-sT -sV --version-light -T3 -Pn",
    },
    "standard": {
        "label": "Standard Discovery (Top 100 TCP Ports)",
        "description": "TCP connect scan with lightweight version detection across the top 100 common TCP ports.",
        "ports": None,
        "arguments": "-sT -sV --version-light --top-ports 100 -T3 -Pn",
    },
}


class NmapExecutionError(RuntimeError):
    """Raised when Nmap is missing, times out, or fails to complete a scan."""


def _build_search_path(nmap_path):
    if nmap_path:
        cleaned = str(nmap_path).strip()
        if ("\\" in cleaned or "/" in cleaned) and not Path(cleaned).is_file():
            raise NmapExecutionError(
                f"Nmap executable was not found at '{cleaned}'. "
                "Verify NMAP_PATH in your environment configuration."
            )
        return (cleaned, "nmap")
    return ("nmap",)


def parse_scan_results(scanner):
    """Extract normalized port and service dictionaries from a python-nmap scanner."""
    discovered = []
    hosts = scanner.all_hosts() if hasattr(scanner, "all_hosts") else []

    for host in hosts:
        host_data = scanner[host]
        protocols = host_data.all_protocols() if hasattr(host_data, "all_protocols") else []
        for proto in protocols:
            ports_map = host_data[proto]
            if not isinstance(ports_map, dict):
                continue
            for port_num, details in ports_map.items():
                if not isinstance(details, dict):
                    continue
                discovered.append(
                    {
                        "port_number": int(port_num),
                        "protocol": str(proto).lower(),
                        "state": str(details.get("state") or "unknown").lower(),
                        "service": str(details.get("name") or "unknown").strip() or "unknown",
                        "product": str(details.get("product") or "").strip(),
                        "version": str(details.get("version") or "").strip(),
                        "extra_info": str(details.get("extrainfo") or "").strip(),
                    }
                )

    discovered.sort(key=lambda item: (item["port_number"], item["protocol"]))
    return discovered


def execute_tcp_service_scan(
    target,
    scan_profile="quick",
    nmap_path=None,
    timeout=120,
    scanner_factory=None,
):
    """Run a conservative TCP port and service version scan via python-nmap."""
    profile = SCAN_PROFILES.get(scan_profile)
    if profile is None:
        raise NmapExecutionError(f"Unsupported scan profile '{scan_profile}'.")

    search_path = _build_search_path(nmap_path) if scanner_factory is None else (nmap_path or "nmap",)
    factory = scanner_factory or nmap.PortScanner

    try:
        scanner = factory(nmap_search_path=search_path)
    except (nmap.PortScannerError, FileNotFoundError, OSError) as exc:
        raise NmapExecutionError(
            f"Unable to initialize Nmap scanner: {exc}"
        ) from exc

    scan_kwargs = {
        "hosts": target,
        "arguments": profile["arguments"],
        "sudo": False,
        "timeout": int(timeout) if timeout else 120,
    }
    if profile["ports"]:
        scan_kwargs["ports"] = profile["ports"]

    try:
        scanner.scan(**scan_kwargs)
    except TimeoutError as exc:
        raise NmapExecutionError(
            f"Assessment timed out after {scan_kwargs['timeout']} seconds."
        ) from exc
    except (nmap.PortScannerError, OSError) as exc:
        raise NmapExecutionError(f"Nmap scan failed: {exc}") from exc
    except Exception as exc:
        raise NmapExecutionError(f"Unexpected scanner error: {exc}") from exc

    return parse_scan_results(scanner)
