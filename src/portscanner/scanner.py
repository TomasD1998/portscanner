"""Async TCP port scanner core logic."""
import asyncio
import socket
import time
from dataclasses import dataclass
from typing import Callable, Optional

from .banner import grab_banner
from .models import Host, Port, PortState
from .services import get_service_name


@dataclass
class ScanConfig:
    """Configuration for a port scan."""
    target: str
    ports: list[int]
    concurrency: int = 500
    timeout: float = 2.0
    grab_banners: bool = True
    resolve_hostname: bool = True
    progress_callback: Optional[Callable[[int, int], None]] = None


class PortScanner:
    """Fast asynchronous TCP port scanner."""

    def __init__(self, config: ScanConfig):
        self.config = config
        self._semaphore: Optional[asyncio.Semaphore] = None
        self._scanned = 0
        self._total = len(config.ports)

    async def scan(self) -> Host:
        """Run the port scan and return results."""
        self._semaphore = asyncio.Semaphore(self.config.concurrency)

        # Resolve hostname if requested
        hostname = ""
        if self.config.resolve_hostname:
            try:
                hostname = socket.gethostbyaddr(self.config.target)[0]
            except (socket.herror, socket.gaierror):
                pass

        host = Host(address=self.config.target, hostname=hostname)

        # Create scan tasks
        tasks = [self._scan_port(port) for port in self.config.ports]
        ports = await asyncio.gather(*tasks)

        host.ports = sorted(ports)
        return host

    async def _scan_port(self, port: int) -> Port:
        """Scan a single port."""
        async with self._semaphore:
            start = time.perf_counter()
            port_obj = await self._connect_scan(port)
            port_obj.response_time_ms = (time.perf_counter() - start) * 1000

            # Update progress
            self._scanned += 1
            if self.config.progress_callback:
                self.config.progress_callback(self._scanned, self._total)

            return port_obj

    async def _connect_scan(self, port: int) -> Port:
        """TCP Connect scan for a single port."""
        port_obj = Port(number=port, service=get_service_name(port))

        try:
            # Attempt connection
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(self.config.target, port),
                timeout=self.config.timeout,
            )

            port_obj.state = PortState.OPEN

            # Grab banner if enabled
            if self.config.grab_banners:
                writer.close()
                await writer.wait_closed()
                banner = await grab_banner(self.config.target, port, self.config.timeout)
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
    progress_callback: Optional[Callable[[int, int], None]] = None,
) -> Host:
    """Convenience function to scan a single host."""
    config = ScanConfig(
        target=target,
        ports=ports,
        concurrency=concurrency,
        timeout=timeout,
        grab_banners=grab_banners,
        resolve_hostname=resolve_hostname,
        progress_callback=progress_callback,
    )
    scanner = PortScanner(config)
    return await scanner.scan()
