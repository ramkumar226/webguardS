"""Restricted non-root Nmap service inventory for allowlisted lab targets only.

Security properties:
- Validates target_url against the server-side TargetAllowlist FIRST.
- Resolves DNS ONCE via Module 5 resolve_and_validate() and passes the validated IP
  directly to Nmap with '-n' (no second DNS lookup / DNS rebinding).
- Never uses shell=True; passes a fixed hardcoded argv list with '--' before the IP.
- Uses '-sT -sV -Pn' (TCP connect scan, works non-root without CAP_NET_RAW).
- Enforces timeout and XML size cap, and parses XML with defusedxml (blocks XXE).
"""

from __future__ import annotations

import ipaddress
import socket
import subprocess
import threading
from collections.abc import Callable, Iterable
from typing import Any

from defusedxml import ElementTree as DefusedET
from defusedxml.common import DefusedXmlException

from app.scanner.allowlist import TargetAllowlist
from app.scanner.safe_http import ResolverFunc, resolve_and_validate
from app.scanner.types import ScanFinding, ServiceInfo, clean_untrusted

DEFAULT_MAX_PORTS = 20
DEFAULT_XML_MAX_BYTES = 1_048_576
RunnerFunc = Callable[..., subprocess.CompletedProcess[str]]


class PortScanError(RuntimeError):
    """Raised when restricted Nmap execution or XML parsing fails safely."""


def _validate_ports(ports: Iterable[int]) -> tuple[int, ...]:
    cleaned: list[int] = []
    seen: set[int] = set()
    for port in ports:
        if not isinstance(port, int) or isinstance(port, bool) or not (1 <= port <= 65535):
            raise PortScanError(f"Invalid port number: {port!r}.")
        if port not in seen:
            seen.add(port)
            cleaned.append(port)
    if not cleaned:
        raise PortScanError("At least one port must be specified.")
    if len(cleaned) > DEFAULT_MAX_PORTS:
        raise PortScanError(f"Too many ports requested (max {DEFAULT_MAX_PORTS}).")
    return tuple(sorted(cleaned))


def _build_nmap_command(
    nmap_bin: str,
    validated_ip: str,
    ports: tuple[int, ...],
) -> list[str]:
    if (
        not nmap_bin
        or nmap_bin.startswith("-")
        or any(ch.isspace() or ord(ch) < 0x20 or ch in {";", "&", "|", "`", "$"} for ch in nmap_bin)
    ):
        raise PortScanError("Invalid nmap executable path.")

    parsed_ip = ipaddress.ip_address(validated_ip)
    port_spec = ",".join(str(p) for p in ports)

    cmd = [
        nmap_bin,
        "-sT",  # Non-root TCP connect scan
        "-sV",  # Service/version detection
        "-Pn",  # Skip host-discovery ping (works non-root in Docker)
        "-n",  # Disable Nmap DNS resolution (prevents DNS rebinding)
        "--version-light",
        "-T3",
        "--max-retries",
        "1",
        "-p",
        port_spec,
        "-oX",
        "-",
    ]
    if isinstance(parsed_ip, ipaddress.IPv6Address):
        cmd.append("-6")
    cmd.extend(["--", str(parsed_ip)])
    return cmd


def parse_nmap_xml(xml_text: str, *, max_bytes: int = DEFAULT_XML_MAX_BYTES) -> list[ServiceInfo]:
    """Safely parse Nmap XML output using defusedxml (blocks DTD/XXE/entity expansion)."""
    if not isinstance(xml_text, str):
        raise PortScanError("Nmap XML output must be a string.")
    if len(xml_text.encode("utf-8", errors="replace")) > max_bytes:
        raise PortScanError("Nmap XML output exceeded maximum allowed size.")
    if not xml_text.strip():
        return []

    try:
        root = DefusedET.fromstring(xml_text)
    except (DefusedXmlException, Exception) as exc:
        raise PortScanError("Rejected unsafe or malformed Nmap XML output.") from exc

    services: list[ServiceInfo] = []
    for host in root.findall("host"):
        ports_node = host.find("ports")
        if ports_node is None:
            continue
        for port_node in ports_node.findall("port"):
            state_node = port_node.find("state")
            state = (state_node.get("state") if state_node is not None else "") or "unknown"
            if state != "open":
                continue

            try:
                port_num = int(port_node.get("portid", ""))
            except ValueError:
                continue
            if not (1 <= port_num <= 65535):
                continue

            proto = clean_untrusted(port_node.get("protocol", "tcp"), 16)
            svc_node = port_node.find("service")
            svc_name = ""
            product = ""
            version = ""
            cpe_val: str | None = None
            if svc_node is not None:
                svc_name = clean_untrusted(svc_node.get("name", ""), 64)
                product = clean_untrusted(svc_node.get("product", ""), 80)
                version = clean_untrusted(svc_node.get("version", ""), 64)
                cpe_node = svc_node.find("cpe")
                if cpe_node is not None and cpe_node.text:
                    cpe_val = clean_untrusted(cpe_node.text.strip(), 160)

            services.append(
                ServiceInfo(
                    port=port_num,
                    protocol=proto,
                    state=state,
                    service=svc_name or "unknown",
                    product=product,
                    version=version,
                    cpe=cpe_val,
                )
            )
    return services


_READ_CHUNK_BYTES = 8192


def run_command_bounded(
    cmd: list[str],
    *,
    timeout_seconds: int,
    max_stdout_bytes: int,
) -> tuple[int, str]:
    """Run a command with shell=False and cap stdout WHILE reading it (kills on overflow/timeout)."""
    if max_stdout_bytes <= 0:
        raise PortScanError("max_stdout_bytes must be positive.")

    try:
        proc = subprocess.Popen(
            cmd,
            shell=False,  # nosec B603 - fixed argv list, validated IP, '--' terminator
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )
    except FileNotFoundError as exc:
        raise PortScanError("Nmap executable is not installed on this host.") from exc

    assert proc.stdout is not None
    buffer = bytearray()
    overflow = threading.Event()
    stop = threading.Event()

    def _reader() -> None:
        try:
            while not stop.is_set():
                chunk = proc.stdout.read(_READ_CHUNK_BYTES)
                if not chunk:
                    break
                if len(buffer) + len(chunk) > max_stdout_bytes:
                    overflow.set()
                    try:
                        proc.kill()
                    except OSError:
                        pass
                    break
                buffer.extend(chunk)
        finally:
            try:
                proc.stdout.close()
            except OSError:
                pass

    thread = threading.Thread(target=_reader, daemon=True)
    thread.start()
    thread.join(timeout=timeout_seconds)

    if thread.is_alive():
        stop.set()
        try:
            proc.kill()
        except OSError:
            pass
        thread.join(timeout=2)
        try:
            proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            pass
        raise PortScanError(f"Nmap scan timed out after {timeout_seconds} seconds.")

    if overflow.is_set():
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass
        raise PortScanError(
            f"Nmap output exceeded maximum allowed size ({max_stdout_bytes} bytes)."
        )

    try:
        returncode = proc.wait(timeout=5)
    except subprocess.TimeoutExpired as exc:
        try:
            proc.kill()
        except OSError:
            pass
        raise PortScanError(f"Nmap scan timed out after {timeout_seconds} seconds.") from exc

    return returncode, buffer.decode("utf-8", errors="replace")


def scan_allowlisted_ports(
    allowlist: TargetAllowlist,
    target_url: str,
    *,
    ports: Iterable[int] | None = None,
    timeout_seconds: int = 60,
    nmap_bin: str = "nmap",
    allow_private_lab: bool = True,
    max_xml_bytes: int = DEFAULT_XML_MAX_BYTES,
    resolver: ResolverFunc = socket.getaddrinfo,
    runner: RunnerFunc | None = None,
) -> tuple[list[ServiceInfo], list[ScanFinding]]:
    """Run restricted non-root Nmap against an allowlisted target's validated IP."""
    if timeout_seconds <= 0 or timeout_seconds > 300:
        raise PortScanError("timeout_seconds must be between 1 and 300.")

    validated = allowlist.validate_url(target_url)
    validated_ip = resolve_and_validate(
        validated.origin,
        resolver=resolver,
        allow_private_lab=allow_private_lab,
    )
    port_tuple = _validate_ports(ports if ports is not None else (validated.origin.port,))
    cmd = _build_nmap_command(nmap_bin, validated_ip, port_tuple)

    if runner is not None:
        try:
            completed = runner(
                cmd,
                shell=False,  # nosec B603 - fixed argv list, validated IP, '--' terminator
                capture_output=True,
                text=True,
                timeout=timeout_seconds,
                check=False,
            )
        except FileNotFoundError as exc:
            raise PortScanError("Nmap executable is not installed on this host.") from exc
        except subprocess.TimeoutExpired as exc:
            raise PortScanError(f"Nmap scan timed out after {timeout_seconds} seconds.") from exc
        returncode = completed.returncode
        stdout_text = completed.stdout or ""
    else:
        returncode, stdout_text = run_command_bounded(
            cmd,
            timeout_seconds=timeout_seconds,
            max_stdout_bytes=max_xml_bytes,
        )

    if returncode != 0:
        raise PortScanError(f"Nmap exited with non-zero status ({returncode}).")

    services = parse_nmap_xml(stdout_text, max_bytes=max_xml_bytes)
    findings: list[ScanFinding] = []
    for svc in services:
        banner = " ".join(part for part in (svc.product, svc.version) if part).strip()
        desc = f"{svc.service} ({banner})" if banner else svc.service
        findings.append(
            ScanFinding(
                category="ports",
                title=f"Open port {svc.port}/{svc.protocol}: {svc.service}",
                severity="info",
                evidence=(
                    f"Target {clean_untrusted(validated.origin.canonical_origin, 120)} "
                    f"(IP {validated_ip}) exposes {svc.port}/{svc.protocol} running {desc}."
                ),
                remediation=(
                    "Confirm this port and service are required for the application, keep the "
                    "software patched, and restrict network access where possible."
                ),
                reference=svc.cpe,
            )
        )
    return services, findings
