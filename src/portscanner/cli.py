"""CLI argument parsing and command handling."""
import argparse
import asyncio
import sys
from datetime import datetime
from pathlib import Path
from typing import Optional

from .export import export_csv, export_json
from .models import Host, PortState, ScanResult
from .services import get_common_ports


def create_parser() -> argparse.ArgumentParser:
    """Create the argument parser."""
    parser = argparse.ArgumentParser(
        prog="portscanner",
        description="Fast async TCP port scanner with Rich TUI",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )

    # Target
    parser.add_argument(
        "target",
        nargs="?",
        help="Target host (IP or hostname)",
    )

    # Port selection
    port_group = parser.add_mutually_exclusive_group()
    port_group.add_argument(
        "-p", "--ports",
        help="Port range (e.g., 1-1000, 22,80,443 or 1-65535)",
    )
    port_group.add_argument(
        "--top",
        type=int,
        metavar="N",
        help="Scan top N most common ports (default: 1000)",
    )
    port_group.add_argument(
        "--all",
        action="store_true",
        help="Scan all 65535 ports",
    )

    # Scan options
    parser.add_argument(
        "-c", "--concurrency",
        type=int,
        default=500,
        help="Max concurrent connections (default: 500)",
    )
    parser.add_argument(
        "-t", "--timeout",
        type=float,
        default=2.0,
        help="Connection timeout in seconds (default: 2.0)",
    )
    parser.add_argument(
        "--no-banners",
        action="store_true",
        help="Disable banner grabbing",
    )
    parser.add_argument(
        "--no-resolve",
        action="store_true",
        help="Disable hostname resolution",
    )

    # IP version
    ip_group = parser.add_mutually_exclusive_group()
    ip_group.add_argument(
        "-4", "--ipv4",
        action="store_true",
        help="Scan IPv4 addresses only",
    )
    ip_group.add_argument(
        "-6", "--ipv6",
        action="store_true",
        help="Scan IPv6 addresses only",
    )

    # Enrichment
    parser.add_argument(
        "--enrich",
        choices=["shodan", "censys", "both"],
        help="Enrich results with Shodan/Censys data (requires API keys)",
    )
    parser.add_argument(
        "--shodan-key",
        help="Shodan API key (or set SHODAN_API_KEY env var)",
    )
    parser.add_argument(
        "--censys-id",
        help="Censys API ID (or set CENSYS_API_ID env var)",
    )
    parser.add_argument(
        "--censys-secret",
        help="Censys API secret (or set CENSYS_API_SECRET env var)",
    )

    # UDP Scan
    parser.add_argument(
        "-u", "--udp",
        action="store_true",
        help="Enable UDP scanning (in addition to TCP)",
    )
    parser.add_argument(
        "--udp-ports",
        help="UDP port range (e.g., 53,67,123 or 1-1000)",
    )
    parser.add_argument(
        "--udp-top",
        type=int,
        metavar="N",
        help="Scan top N common UDP ports (default: 100)",
    )
    parser.add_argument(
        "--udp-only",
        action="store_true",
        help="Scan UDP only (skip TCP)",
    )
    parser.add_argument(
        "--udp-concurrency",
        type=int,
        default=100,
        help="Max concurrent UDP connections (default: 100)",
    )
    parser.add_argument(
        "--udp-timeout",
        type=float,
        default=3.0,
        help="UDP timeout in seconds (default: 3.0)",
    )
    parser.add_argument(
        "--udp-retries",
        type=int,
        default=2,
        help="UDP retries for filtered ports (default: 2)",
    )

    # Display options
    parser.add_argument(
        "--show-filtered",
        action="store_true",
        help="Show filtered ports in results",
    )
    parser.add_argument(
        "--show-closed",
        action="store_true",
        help="Show closed ports in results",
    )
    parser.add_argument(
        "--light",
        action="store_true",
        help="Use light theme instead of dark",
    )
    parser.add_argument(
        "--no-tui",
        action="store_true",
        help="Disable TUI, use simple output",
    )

    # Output
    parser.add_argument(
        "-o", "--output",
        help="Output file path",
    )
    parser.add_argument(
        "--format",
        choices=["json", "csv"],
        default="json",
        help="Output format (default: json)",
    )

    # Misc
    parser.add_argument(
        "-v", "--version",
        action="version",
        version="%(prog)s 0.1.0",
    )
    parser.add_argument(
        "--list-common",
        action="store_true",
        help="List common ports and exit",
    )

    return parser


def parse_ports(port_spec: str) -> list[int]:
    """Parse port specification string into list of ports."""
    ports = set()
    for part in port_spec.split(","):
        part = part.strip()
        if "-" in part:
            start, end = part.split("-", 1)
            start, end = int(start), int(end)
            if not (1 <= start <= 65535 and 1 <= end <= 65535):
                raise ValueError(f"Invalid port range: {part}")
            if start > end:
                start, end = end, start
            ports.update(range(start, end + 1))
        else:
            port = int(part)
            if not (1 <= port <= 65535):
                raise ValueError(f"Invalid port: {port}")
            ports.add(port)
    return sorted(ports)


def get_ports_from_args(args: argparse.Namespace) -> list[int]:
    """Determine TCP port list from CLI arguments."""
    if args.all:
        return list(range(1, 65536))
    if args.ports:
        return parse_ports(args.ports)
    if args.top:
        return get_common_ports(args.top)
    # Default: top 1000
    return get_common_ports(1000)


def get_udp_ports_from_args(args: argparse.Namespace) -> list[int]:
    """Determine UDP port list from CLI arguments."""
    if args.udp_ports:
        return parse_ports(args.udp_ports)
    if args.udp_top:
        from .udp_scanner import get_common_udp_ports
        return get_common_udp_ports(args.udp_top)
    if args.udp or args.udp_only:
        # Default UDP ports when --udp flag is used
        from .udp_scanner import get_common_udp_ports
        return get_common_udp_ports(100)
    return []


def validate_args(args: argparse.Namespace) -> Optional[str]:
    """Validate arguments, return error message if invalid."""
    if args.list_common:
        return None
    if not args.target:
        return "Target host is required (unless using --list-common)"
    if args.concurrency < 1:
        return "Concurrency must be >= 1"
    if args.concurrency > 10000:
        return "Concurrency too high (max 10000)"
    if args.timeout <= 0:
        return "Timeout must be > 0"
    if args.timeout > 60:
        return "Timeout too high (max 60s)"
    return None


def print_common_ports() -> None:
    """Print list of common ports."""
    from .services import PORT_SERVICES
    common = get_common_ports(100)
    print(f"{'Port':>6}  Service")
    print("-" * 30)
    for port in common:
        service = PORT_SERVICES.get(port, "unknown")
        print(f"{port:>6}  {service}")


def run_cli(args: Optional[list[str]] = None) -> int:
    """Main CLI entry point."""
    parser = create_parser()
    parsed = parser.parse_args(args)

    if parsed.list_common:
        print_common_ports()
        return 0

    error = validate_args(parsed)
    if error:
        parser.error(error)

    # Import here to avoid circular imports
    from .scanner import IPVersion, scan_host
    from .ui import create_ui

    # Setup
    target = parsed.target
    ports = get_ports_from_args(parsed)
    udp_ports = get_udp_ports_from_args(parsed)

    # Determine IP version
    if parsed.ipv4:
        ip_version = IPVersion.IPV4
    elif parsed.ipv6:
        ip_version = IPVersion.IPV6
    else:
        ip_version = IPVersion.DUAL

    # Run scan
    async def run_scan():
        result = ScanResult()
        result.scan_start = datetime.now()

        def progress_callback(done: int, total: int):
            if parsed.no_tui:
                # Simple progress
                if done % 50 == 0 or done == total:
                    print(f"\rProgress: {done}/{total} ports", end="", flush=True)
            else:
                ui.update_progress(done, total)

        all_hosts = []
        tcp_hosts = []
        udp_hosts = []

        with create_ui(
            dark_mode=not parsed.light,
            show_filtered=parsed.show_filtered,
            show_closed=parsed.show_closed,
        ) as ui:
            # TCP scan (unless --udp-only)
            if not parsed.udp_only:
                if not parsed.no_tui:
                    print("\n[1/2] Scanning TCP ports...")
                tcp_hosts = await scan_host(
                    target=target,
                    ports=ports,
                    concurrency=parsed.concurrency,
                    timeout=parsed.timeout,
                    grab_banners=not parsed.no_banners,
                    resolve_hostname=not parsed.no_resolve,
                    ip_version=ip_version,
                    progress_callback=progress_callback if not parsed.no_tui else None,
                )
                all_hosts.extend(tcp_hosts)

            # UDP scan (if --udp or --udp-only)
            if parsed.udp or parsed.udp_only:
                if not parsed.no_tui:
                    print("\n[2/2] Scanning UDP ports...")
                else:
                    print("\nScanning UDP ports...", flush=True)

                from .udp_scanner import scan_udp_host

                # Use first host's resolved addresses for UDP scan
                udp_target = target
                if tcp_hosts and tcp_hosts[0].address != target:
                    udp_target = tcp_hosts[0].address

                udp_host = await scan_udp_host(
                    target=udp_target,
                    ports=udp_ports,
                    concurrency=parsed.udp_concurrency,
                    timeout=parsed.udp_timeout,
                    retries=parsed.udp_retries,
                    progress_callback=progress_callback if not parsed.no_tui else None,
                )

                # Merge UDP results with TCP hosts (same IP)
                udp_hosts = [udp_host]
                for udp_host in udp_hosts:
                    merged = False
                    for tcp_host in tcp_hosts:
                        if tcp_host.address == udp_host.address:
                            # Merge UDP ports into TCP host
                            tcp_host.ports.extend(udp_host.ports)
                            tcp_host.ports.sort()
                            merged = True
                            break
                    if not merged:
                        # Add as new host (no TCP scan for this IP)
                        all_hosts.append(udp_host)

        # Enrichment
        enrichment_data = {}
        if parsed.enrich and all_hosts:
            if not parsed.no_tui:
                print("\nEnriching results...")
            else:
                print("\nEnriching results...", flush=True)

            from .enrich import enrich_hosts, get_censys_credentials, get_shodan_key

            shodan_key = parsed.shodan_key or get_shodan_key()
            censys_id, censys_secret = get_censys_credentials()
            censys_id = parsed.censys_id or censys_id
            censys_secret = parsed.censys_secret or censys_secret

            # Validate keys based on enrichment type
            if parsed.enrich in ("shodan", "both") and not shodan_key:
                msg = "Warning: Shodan enrichment requested but no API key provided"
                print(msg, file=sys.stderr)
            if parsed.enrich in ("censys", "both") and not (censys_id and censys_secret):
                msg = ("Warning: Censys enrichment requested but no API "
                       "credentials provided")
                print(msg, file=sys.stderr)

            enriched = await enrich_hosts(
                all_hosts,
                shodan_key=shodan_key if parsed.enrich in ("shodan", "both") else None,
                censys_id=censys_id if parsed.enrich in ("censys", "both") else None,
                censys_secret=censys_secret if parsed.enrich in ("censys", "both") else None,
            )

            for host, enrichments in enriched:
                if enrichments:
                    enrichment_data[host.address] = enrichments

        for host in all_hosts:
            result.add_host(host)
        result.scan_end = datetime.now()

        # Output results
        if parsed.no_tui:
            print()  # Newline after progress
            for host in all_hosts:
                print_host_simple(host, parsed.show_filtered, parsed.show_closed)
                # Print enrichment summary
                if host.address in enrichment_data:
                    for enrich in enrichment_data[host.address]:
                        src = enrich.source.upper()
                        loc = f"{enrich.country}, {enrich.city}"
                        org = f"{enrich.org} (ASN: {enrich.asn})"
                        print(f"  [{src}] {loc} - {org}")
                        if enrich.ports:
                            ports_str = ", ".join(map(str, enrich.ports))
                            print(f"    Known ports: {ports_str}")
                        if enrich.vulns:
                            vulns_str = ", ".join(enrich.vulns)
                            print(f"    Vulnerabilities: {vulns_str}")
        else:
            ui.finish(result)

        # Export if requested
        if parsed.output:
            output_path = Path(parsed.output)
            if parsed.format == "json":
                export_json(result, output_path, enrichment_data=enrichment_data)
            else:
                export_csv(result, output_path, enrichment_data=enrichment_data)
            print(f"\nResults saved to {output_path}")

        return 0

    try:
        return asyncio.run(run_scan())
    except KeyboardInterrupt:
        print("\nScan interrupted")
        return 130
    except Exception as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(run_cli())


def print_host_simple(host: Host, show_filtered: bool, show_closed: bool) -> None:
    """Print host results in simple format."""

    print(f"\nScan results for {host.address}" + (f" ({host.hostname})" if host.hostname else ""))
    print(f"Scanned {len(host.ports)} ports in {host.duration_seconds:.2f}s")
    print()

    open_ports = [p for p in host.ports if p.state == PortState.OPEN]
    if not open_ports and not show_filtered and not show_closed:
        print("No open ports found")
        return

    print(f"{'PORT':>6}  {'PROTO':<4}  {'STATE':<10}  {'SERVICE':<20}  BANNER")
    print("-" * 85)

    for port in host.ports:
        if port.state == PortState.OPEN:
            pass  # Always show
        elif port.state == PortState.FILTERED and not show_filtered:
            continue
        elif port.state == PortState.CLOSED and not show_closed:
            continue

        banner = port.banner[:60] + "..." if len(port.banner) > 60 else port.banner
        proto = getattr(port, 'protocol', 'tcp')
        print(
            f"{port.number:>6}  {proto:<4}  {port.state.value:<10}  "
            f"{port.service:<20}  {banner or '-'}"
        )
