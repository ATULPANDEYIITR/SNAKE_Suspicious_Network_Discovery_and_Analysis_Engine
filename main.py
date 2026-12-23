"""Offline validator and summary printer for SNAKE JSON scan reports."""

from __future__ import annotations

import argparse
import ipaddress
from datetime import datetime
import json
import sys
from pathlib import Path
from typing import Any


def _allowed_networks() -> tuple[ipaddress.IPv4Network, ...]:
    return (
        ipaddress.ip_network("10.0.0.0/8"),
        ipaddress.ip_network("172.16.0.0/12"),
        ipaddress.ip_network("192.168.0.0/16"),
        ipaddress.ip_network("127.0.0.0/8"),
    )


def _target_is_allowed(network: ipaddress.IPv4Network) -> bool:
    return any(network.subnet_of(allowed) for allowed in _allowed_networks())


def validate_report(report: Any) -> dict[str, Any]:
    """Validate schema, scope, host membership, and per-port fields."""
    if not isinstance(report, dict):
        raise TypeError("Report root must be a JSON object")
    if report.get("scanner") != "SNAKE" or type(report.get("schema_version")) is not int or report.get("schema_version") != 1:
        raise ValueError("Unsupported report: expected SNAKE schema_version 1")
    if report.get("scan_mode") != "TCP connect":
        raise ValueError("Unsupported scan mode")
    if report.get("scope_policy") != "RFC1918 private IPv4 and loopback only":
        raise ValueError("Unsupported or missing scope policy")

    for field in ("started_at", "completed_at"):
        timestamp = report.get(field)
        if not isinstance(timestamp, str):
            raise TypeError(f"{field} must be a string")
        try:
            datetime.strptime(timestamp, "%Y-%m-%dT%H:%M:%SZ")
        except ValueError as exc:
            raise ValueError(f"{field} must use UTC format YYYY-MM-DDTHH:MM:SSZ") from exc
    duration_ms = report.get("duration_ms")
    if type(duration_ms) is not int or duration_ms < 0:
        raise ValueError("duration_ms must be a non-negative integer")

    timeout = report.get("timeout_ms")
    workers = report.get("workers")
    if type(timeout) is not int or not 50 <= timeout <= 5000:
        raise ValueError("timeout_ms must be an integer from 50 through 5000")
    if type(workers) is not int or not 1 <= workers <= 64:
        raise ValueError("workers must be an integer from 1 through 64")
    requested_ports = report.get("requested_ports")
    if not isinstance(requested_ports, list) or not requested_ports or len(requested_ports) > 256:
        raise ValueError("requested_ports must contain between 1 and 256 ports")
    if any(type(port) is not int or not 1 <= port <= 65535 for port in requested_ports):
        raise ValueError("requested_ports contains an invalid TCP port")
    if len(set(requested_ports)) != len(requested_ports):
        raise ValueError("requested_ports contains duplicates")

    target_text = report.get("target_cidr")
    if not isinstance(target_text, str):
        raise TypeError("target_cidr must be a string")
    try:
        target = ipaddress.ip_network(target_text, strict=False)
    except ValueError as exc:
        raise ValueError(f"Invalid target_cidr: {exc}") from exc
    if not isinstance(target, ipaddress.IPv4Network) or not _target_is_allowed(target):
        raise ValueError("Report target is outside RFC1918/loopback scope")
    target_host_count = target.num_addresses if target.prefixlen >= 31 else target.num_addresses - 2
    if target_host_count < 1 or target_host_count > 1024:
        raise ValueError("target_cidr must contain between 1 and 1,024 scannable host addresses")

    hosts = report.get("hosts")
    if not isinstance(hosts, list) or len(hosts) != target_host_count:
        raise ValueError(f"hosts must contain all {target_host_count} addresses in target_cidr")
    seen: set[str] = set()
    open_hosts = 0
    open_ports = 0
    for host in hosts:
        if not isinstance(host, dict):
            raise TypeError("Each hosts entry must be an object")
        address_text = host.get("ip")
        if not isinstance(address_text, str):
            raise TypeError("Each host ip must be a string")
        try:
            address = ipaddress.ip_address(address_text)
        except (ValueError, TypeError) as exc:
            raise ValueError(f"Invalid host IP: {address_text!r}") from exc
        if not isinstance(address, ipaddress.IPv4Address) or address not in target:
            raise ValueError(f"Host {address_text!r} is outside target_cidr")
        if address_text in seen:
            raise ValueError(f"Duplicate host entry: {address_text}")
        seen.add(address_text)

        ports = host.get("open_ports")
        if not isinstance(ports, list) or len(ports) > 256:
            raise ValueError(f"open_ports for {address_text} must be a list of at most 256 entries")
        if ports:
            open_hosts += 1
        host_ports: set[int] = set()
        for item in ports:
            if not isinstance(item, dict):
                raise TypeError("Each open port entry must be an object")
            port = item.get("port")
            if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
                raise ValueError(f"Invalid TCP port in report: {port!r}")
            if port in host_ports:
                raise ValueError(f"Duplicate port {port} for host {address_text}")
            host_ports.add(port)
            if port not in requested_ports:
                raise ValueError(f"Open port {port} was not in requested_ports")
            if not isinstance(item.get("service"), str) or not item["service"]:
                raise ValueError(f"Missing service label for port {port}")
            severity = item.get("severity")
            if not isinstance(severity, str) or severity not in {"info", "medium", "high"}:
                raise ValueError(f"Invalid severity for port {port}")
            if not isinstance(item.get("indicator"), str) or not item["indicator"]:
                raise ValueError(f"Missing indicator for port {port}")
        open_ports += len(ports)

    if len(hosts) * len(requested_ports) > 32768:
        raise ValueError("Report exceeds the maximum of 32,768 host-port probes")

    summary = report.get("summary")
    expected_summary = {
        "hosts_scanned": len(hosts),
        "hosts_with_open_ports": open_hosts,
        "open_ports_found": open_ports,
    }
    if not isinstance(summary, dict):
        raise ValueError("Report summary must be an object")
    for key, expected in expected_summary.items():
        actual = summary.get(key)
        if type(actual) is not int or actual != expected:
            raise ValueError("Report summary does not match the host results")
    return report


def load_report(path: str | Path) -> dict[str, Any]:
    try:
        with Path(path).open("r", encoding="utf-8") as stream:
            report = json.load(stream)
    except OSError as exc:
        raise ValueError(f"Cannot read report: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON: {exc}") from exc
    return validate_report(report)


def summarize(report: dict[str, Any]) -> dict[str, int]:
    high = medium = info = 0
    for host in report["hosts"]:
        for item in host["open_ports"]:
            if item["severity"] == "high":
                high += 1
            elif item["severity"] == "medium":
                medium += 1
            else:
                info += 1
    return {
        "hosts_scanned": len(report["hosts"]),
        "hosts_with_open_ports": sum(bool(host["open_ports"]) for host in report["hosts"]),
        "open_ports_found": high + medium + info,
        "high_indicators": high,
        "medium_indicators": medium,
        "informational_endpoints": info,
    }


def format_summary(report: dict[str, Any]) -> str:
    summary = summarize(report)
    lines = [
        "SNAKE offline report summary",
        f"Target: {report['target_cidr']}",
        f"Completed: {report.get('completed_at', 'not recorded')}",
        f"Hosts scanned: {summary['hosts_scanned']}",
        f"Hosts with open ports: {summary['hosts_with_open_ports']}",
        f"Open TCP ports: {summary['open_ports_found']}",
        f"High review indicators: {summary['high_indicators']}",
        f"Medium review indicators: {summary['medium_indicators']}",
        f"Informational endpoints: {summary['informational_endpoints']}",
        "",
        "Indicators are starting points for review, not proof of compromise.",
    ]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate and summarize an existing SNAKE JSON report (offline; no network activity).")
    parser.add_argument("report", type=Path, help="Path to a JSON report generated by snake-scanner")
    args = parser.parse_args(argv)
    try:
        report = load_report(args.report)
    except (TypeError, ValueError) as exc:
        print(f"SNAKE report error: {exc}", file=sys.stderr)
        return 2
    print(format_summary(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
