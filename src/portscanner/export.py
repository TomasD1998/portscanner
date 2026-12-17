"""Export scan results to JSON and CSV."""
import csv
import json
from pathlib import Path
from typing import TextIO

from .models import Host, Port, ScanResult


def export_json(result: ScanResult, output: TextIO | str | Path, indent: int = 2) -> None:
    """Export scan result to JSON."""
    data = _serialize_result(result)
    if isinstance(output, (str, Path)):
        with open(output, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=indent, ensure_ascii=False)
    else:
        json.dump(data, output, indent=indent, ensure_ascii=False)


def export_csv(result: ScanResult, output: TextIO | str | Path) -> None:
    """Export scan result to CSV (one row per port)."""
    rows = []
    for host in result.hosts:
        for port in host.ports:
            rows.append({
                "host": host.address,
                "hostname": host.hostname,
                "port": port.number,
                "protocol": port.protocol,
                "state": port.state.value,
                "service": port.service,
                "banner": port.banner,
                "response_time_ms": round(port.response_time_ms, 2),
            })

    fieldnames = [
        "host",
        "hostname",
        "port",
        "protocol",
        "state",
        "service",
        "banner",
        "response_time_ms",
    ]

    if isinstance(output, (str, Path)):
        with open(output, "w", encoding="utf-8", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(rows)
    else:
        writer = csv.DictWriter(output, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)


def _serialize_result(result: ScanResult) -> dict:
    """Serialize ScanResult to JSON-compatible dict."""
    return {
        "scan_info": {
            "start_time": result.scan_start.isoformat(),
            "end_time": result.scan_end.isoformat() if result.scan_end else None,
            "duration_seconds": round(result.duration_seconds, 2),
            "total_hosts": len(result.hosts),
            "total_ports_scanned": result.total_ports_scanned,
            "total_open_ports": result.total_open_ports,
        },
        "hosts": [_serialize_host(h) for h in result.hosts],
    }


def _serialize_host(host: Host) -> dict:
    return {
        "address": host.address,
        "hostname": host.hostname,
        "scan_start": host.scan_start.isoformat(),
        "scan_end": host.scan_end.isoformat() if host.scan_end else None,
        "duration_seconds": round(host.duration_seconds, 2),
        "ports": [_serialize_port(p) for p in host.ports],
    }


def _serialize_port(port: Port) -> dict:
    return {
        "port": port.number,
        "protocol": port.protocol,
        "state": port.state.value,
        "service": port.service,
        "banner": port.banner,
        "response_time_ms": round(port.response_time_ms, 2),
    }
