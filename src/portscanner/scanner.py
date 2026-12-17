"""Async TCP port scanner core logic."""
import asyncio
import socket
import time
from dataclasses import dataclass
from typing import Callable, Optional

from .banner import grab_banner
from .models import Host, Port, PortState
from .services import get_service_name


class IPVersion:
    """IP version preference for scanning."""
    IPV4 = 4
    IPV6 = 6
    DUAL = 0  # Both IPv4 and IPv6


@dataclass
class ScanConfig:
    """Configuration for a port scan."""
    target: str
    ports: list[int]
    concurrency: int = 500
    timeout: float = 2.0
    grab_banners: bool = True
    resolve_hostname: bool = True
    ip_version: int = IPVersion.DUAL  # 4, 6, or 0 (dual)
    progress_callback: Optional[Callable[[int, int], None]] = None


async def resolve_target(target: str, ip_version: int = IPVersion.DUAL) -> list[str]:
    """
    Resolve target hostname/IP to list of addresses based on IP version preference.

    Args:
        target: Hostname or IP address
        ip_version: 4 (IPv4 only), 6 (IPv6 only), 0 (both)

    Returns:
        List of unique IP addresses (preserving order: IPv4 first, then IPv6)
    """
    # If target is already an IP, validate and return
    try:
        if ip_version in (IPVersion.IPV4, IPVersion.DUAL):
            socket.inet_pton(socket.AF_INET, target)
            return [target]
    except OSError:
        pass

    try:
        if ip_version in (IPVersion.IPV6, IPVersion.DUAL):
            socket.inet_pton(socket.AF_INET6, target)
            return [target]
    except OSError:
        pass

    # Target is a hostname, resolve it
    addresses = []
    families = []

    if ip_version in (IPVersion.IPV4, IPVersion.DUAL):
        families.append(socket.AF_INET)
    if ip_version in (IPVersion.IPV6, IPVersion.DUAL):
        families.append(socket.AF_INET6)

    for family in families:
        try:
            # Use socket.getaddrinfo in thread pool to avoid event loop signature issues
            loop = asyncio.get_event_loop()
            infos = await loop.run_in_executor(
                None,
                lambda: socket.getaddrinfo(target, None, family, socket.SOCK_STREAM)
            )
            for info in infos:
                addr = info[4][0]
                if addr not in addresses:
                    addresses.append(addr)
        except (socket.gaierror, OSError):
            continue

    return addresses


class PortScanner:
    """Fast asynchronous TCP port scanner."""

    def __init__(self, config: ScanConfig):
        self.config = config
        self._semaphore: Optional[asyncio.Semaphore] = None

    async def scan(self) -> list[Host]:
        """Run the port scan on all resolved addresses and return list of hosts."""
        # Resolve target to addresses
        addresses = await resolve_target(self.config.target, self.config.ip_version)

        if not addresses:
            # Fallback to original target if resolution fails
            addresses = [self.config.target]

        all_hosts = []
        total_ports = len(self.config.ports) * len(addresses)
        scanned = 0

        for addr in addresses:
            self._semaphore = asyncio.Semaphore(self.config.concurrency)
            self._scanned = 0
            self._total = len(self.config.ports)

            # Resolve hostname for this address
            hostname = ""
            if self.config.resolve_hostname:
                try:
                    hostname = socket.gethostbyaddr(addr)[0]
                except (socket.herror, socket.gaierror):
                    pass

            host = Host(address=addr, hostname=hostname)

            # Create scan tasks
            tasks = [self._scan_port(port, host) for port in self.config.ports]
            ports = await asyncio.gather(*tasks)

            host.ports = sorted(ports)
            all_hosts.append(host)

            scanned += len(self.config.ports)
            if self.config.progress_callback:
                self.config.progress_callback(scanned, total_ports)

        return all_hosts

    async def _scan_port(self, port: int, host: Host) -> Port:
        """Scan a single port on a specific host."""
        async with self._semaphore:
            start = time.perf_counter()
            port_obj = await self._connect_scan(port, host.address)
            port_obj.response_time_ms = (time.perf_counter() - start) * 1000

            # Update progress
            self._scanned += 1
            if self.config.progress_callback:
                self.config.progress_callback(self._scanned, self._total)

            return port_obj

    async def _connect_scan(self, port: int, target: str) -> Port:
        """TCP Connect scan for a single port on a specific target."""
        port_obj = Port(number=port, service=get_service_name(port))

        try:
            # Attempt connection
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(target, port),
                timeout=self.config.timeout,
            )

            port_obj.state = PortState.OPEN

            # Grab banner if enabled
            if self.config.grab_banners:
                writer.close()
                await writer.wait_closed()
                banner = await grab_banner(target, port, self.config.timeout)
                port_obj.banner = banner

        except asyncio.TimeoutError:
            port_obj.state = PortState.FILTERED
        except ConnectionRefusedError:
            port_obj.state = PortState.CLOSED
        except OSError as e:
            # Other OS errors (network unreachable, etc.)
            if e.errno in (101, 113, 111, 61):  # Network unreachable, no route, connection refused
                port_obj.state = PortState.CLOSED
            else:
                port_obj.state = PortState.FILTERED
        except Exception:
            port_obj.state = PortState.ERROR

        return port_obj


async def scan_host(
    target: str,
    ports: list[int],
    concurrency: int = 500,
    timeout: float = 2.0,
    grab_banners: bool = True,
    resolve_hostname: bool = True,
    ip_version: int = IPVersion.DUAL,
    progress_callback: Optional[Callable[[int, int], None]] = None,
) -> list[Host]:
    """Convenience function to scan a target (returns list of hosts for each resolved address)."""
    config = ScanConfig(
        target=target,
        ports=ports,
        concurrency=concurrency,
        timeout=timeout,
        grab_banners=grab_banners,
        resolve_hostname=resolve_hostname,
        ip_version=ip_version,
        progress_callback=progress_callback,
    )
    scanner = PortScanner(config)
    return await scanner.scan()
