"""Export scan results to JSON and CSV."""
import csv
import json
from pathlib import Path
from typing import TextIO

from .models import Host, Port, ScanResult


def export_json(
    result: ScanResult,
    output: TextIO | str | Path,
    enrichment_data: dict | None = None,
    indent: int = 2,
) -> None:
    """Export scan result to JSON."""
    data = _serialize_result(result, enrichment_data)
    if isinstance(output, (str, Path)):
        with open(output, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=indent, ensure_ascii=False)
    else:
        json.dump(data, output, indent=indent, ensure_ascii=False)


def export_csv(
    result: ScanResult,
    output: TextIO | str | Path,
    enrichment_data: dict | None = None,
) -> None:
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

    # If enrichment data exists, write a second CSV file with enrichment info
    if enrichment_data and isinstance(output, (str, Path)):
        enrich_path = Path(str(output).replace(".csv", "_enrichment.csv"))
        _export_enrichment_csv(enrichment_data, enrich_path)


def _export_enrichment_csv(enrichment_data: dict, output: Path) -> None:
    """Export enrichment data to separate CSV."""
    rows = []
    for ip, enrichments in enrichment_data.items():
        for enrich in enrichments:
            rows.append({
                "ip": enrich.ip,
                "source": enrich.source,
                "hostname": enrich.hostname,
                "country": enrich.country,
                "city": enrich.city,
                "org": enrich.org,
                "isp": enrich.isp,
                "asn": enrich.asn,
                "ports": ",".join(map(str, enrich.ports)),
                "vulns": ",".join(enrich.vulns),
                "tags": ",".join(enrich.tags),
                "last_update": enrich.last_update,
            })

    fieldnames = [
        "ip", "source", "hostname", "country", "city",
        "org", "isp", "asn", "ports", "vulns", "tags", "last_update",
    ]

    with open(output, "w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)


def _serialize_result(result: ScanResult, enrichment_data: dict | None = None) -> dict:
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
        "hosts": [_serialize_host(h, enrichment_data) for h in result.hosts],
    }


def _serialize_host(host: Host, enrichment_data: dict | None = None) -> dict:
    host_data = {
        "address": host.address,
        "hostname": host.hostname,
        "scan_start": host.scan_start.isoformat(),
        "scan_end": host.scan_end.isoformat() if host.scan_end else None,
        "duration_seconds": round(host.duration_seconds, 2),
        "ports": [_serialize_port(p) for p in host.ports],
    }

    if enrichment_data and host.address in enrichment_data:
        host_data["enrichment"] = [_serialize_enrichment(e) for e in enrichment_data[host.address]]

    return host_data


def _serialize_port(port: Port) -> dict:
    return {
        "port": port.number,
        "protocol": port.protocol,
        "state": port.state.value,
        "service": port.service,
        "banner": port.banner,
        "response_time_ms": round(port.response_time_ms, 2),
    }


def _serialize_enrichment(enrich) -> dict:
    return {
        "source": enrich.source,
        "ip": enrich.ip,
        "hostname": enrich.hostname,
        "country": enrich.country,
        "city": enrich.city,
        "org": enrich.org,
        "isp": enrich.isp,
        "asn": enrich.asn,
        "ports": enrich.ports,
        "vulns": enrich.vulns,
        "tags": enrich.tags,
        "last_update": enrich.last_update,
    }
