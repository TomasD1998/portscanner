"""UDP port scanner with service-specific payloads."""
import asyncio
import socket
import time
from dataclasses import dataclass
from typing import Callable, Optional

from .models import Host, Port, PortState
from .services import get_service_name


def _make_payload(parts: list[bytes]) -> bytes:
    """Concatenate payload parts."""
    return b"".join(parts)


# UDP payloads for service detection (port -> payload bytes)
UDP_PAYLOADS = {
    53: _make_payload([
        b"\x00\x00\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00",
        b"\x07example\x03com\x00\x00\x01\x00\x01",
    ]),  # DNS query
    67: _make_payload([
        b"\x01\x01\x06\x00",
        b"\x00" * 12,
        b"\x00" * 16,
        b"\x00" * 64,
        b"\x00" * 128,
        b"\x63\x82\x53\x63",
        b"\x35\x01\x03\x37\x04\x00\x00\x00\x00\xff",
    ]),  # DHCP discover
    69: b"\x00\x01test\x00octet\x00",  # TFTP RRQ
    111: _make_payload([
        b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02",
        b"\x00\x01\x86\xa0",
        b"\x00\x00\x00\x02",
        b"\x00\x00\x00\x03",
        b"\x00\x00\x00\x00\x00\x00\x00\x00",
    ]),  # RPC portmap
    123: b"\x1b" + b"\x00" * 47,  # NTP request
    137: _make_payload([
        b"\x00\x00\x00\x10\x00\x01\x00\x00\x00\x00\x00\x00",
        b"\x20\x43\x4b",
        b"\x41" * 34,
        b"\x00\x00\x21\x00\x01",
    ]),  # NetBIOS name query
    161: _make_payload([
        b"\x30\x26\x02\x01\x01\x04\x06\x70\x75\x62\x6c\x69\x63",
        b"\xa0\x19\x02\x04\x00\x00\x00\x00",
        b"\x02\x01\x00\x02\x01\x00",
        b"\x30\x0b\x30\x09\x06\x05\x2b\x06\x01\x02\x01\x05\x00",
    ]),  # SNMP get
    162: b"",  # SNMP trap (no request)
    500: b"\x00" * 28,  # IKE
    514: b"<13>test",  # Syslog
    520: b"\x01\x01" + b"\x00" * 22,  # RIP
    631: b"GET / HTTP/1.0\r\n\r\n",  # IPP
    1900: _make_payload([
        b"M-SEARCH * HTTP/1.1\r\n",
        b"HOST: 239.255.255.250:1900\r\n",
        b"MAN: \"ssdp:discover\"\r\n",
        b"MX: 3\r\n",
        b"ST: ssdp:all\r\n\r\n",
    ]),  # SSDP
    4500: b"\x00" * 28,  # NAT-T
    5353: _make_payload([
        b"\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00",
        b"\x09_services\x07_dns-sd\x04_udp\x00\x00\x0c\x00\x01",
    ]),  # mDNS
    5355: b"\x00" * 20,  # LLMNR
    11211: b"stats\r\n",  # Memcached
}


# Common UDP ports (top 100)
COMMON_UDP_PORTS = [
    53, 67, 68, 69, 88, 111, 123, 135, 137, 138, 139, 161, 162, 389, 445,
    464, 500, 514, 520, 523, 623, 631, 998, 1024, 1025, 1026, 1027, 1028,
    1029, 1194, 1293, 1434, 1521, 1524, 1645, 1646, 1701, 1718, 1719, 1812,
    1813, 1900, 2000, 2049, 2082, 2083, 2086, 2087, 2095, 2096, 2121, 2222,
    2302, 2375, 2376, 2483, 2484, 2525, 2717, 2809, 3000, 3128, 3268, 3269,
    3306, 3389, 3690, 4000, 4045, 4190, 4321, 4343, 4443, 4444, 4500, 4567,
    4662, 4848, 5000, 5001, 5050, 5060, 5061, 5100, 5190, 5222, 5223, 5353,
    5355, 5432, 5445, 5500, 5555, 5631, 5632, 5666, 5672, 5679, 5800, 5801,
    5802, 5900, 5901, 5902, 5984, 5985, 5986, 6000, 6379, 6443, 6543, 6566,
    6666, 6667, 6668, 6669, 6697, 6881, 6882, 6883, 6884, 6885, 6886, 6887,
    6888, 6889, 6969, 7000, 7070, 7100, 7200, 7396, 7443, 7474, 7547, 7777,
    7778, 7800, 7937, 7938, 8000, 8008, 8009, 8010, 8080, 8081, 8082, 8083,
    8084, 8085, 8086, 8087, 8088, 8089, 8090, 8140, 8181, 8200, 8222, 8243,
    8300, 8301, 8302, 8333, 8400, 8443, 8500, 8530, 8531, 8880, 8888, 8983,
    9000, 9001, 9043, 9080, 9090, 9091, 9092, 9100, 9200, 9292, 9300, 9418,
    9443, 9500, 9600, 9876, 9990, 9993, 9999, 10000, 10001, 10050, 10051,
    10080, 10443, 11211, 11371, 12345, 13720, 13721, 13782, 13783, 15672,
    16992, 16993, 17185, 17500, 18080, 18083, 1883, 1884, 20000, 27017,
    27018, 27019, 28017, 30000, 33060, 50000, 50030, 50060, 50070, 50075,
    50090, 50470,
]


@dataclass
class UDPScanConfig:
    """Configuration for UDP scan."""
    target: str
    ports: list[int]
    concurrency: int = 100  # Lower for UDP
    timeout: float = 3.0
    retries: int = 2
    progress_callback: Optional[Callable[[int, int], None]] = None


class UDPScanner:
    """Async UDP port scanner with service detection."""

    def __init__(self, config: UDPScanConfig):
        self.config = config
        self._semaphore: Optional[asyncio.Semaphore] = None
        self._scanned = 0
        self._total = len(config.ports)

    async def scan(self) -> Host:
        """Run the UDP scan and return results."""
        self._semaphore = asyncio.Semaphore(self.config.concurrency)

        # Resolve hostname
        hostname = ""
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
        """Scan a single UDP port with retries."""
        async with self._semaphore:
            port_obj = Port(number=port, protocol="udp", service=get_service_name(port))

            for attempt in range(self.config.retries + 1):
                start = time.perf_counter()
                result = await self._probe_port(port)
                port_obj.response_time_ms = (time.perf_counter() - start) * 1000

                if result != PortState.FILTERED:
                    port_obj.state = result
                    break  # Got definitive answer (open or closed)

                # If filtered, wait a bit before retry
                if attempt < self.config.retries:
                    await asyncio.sleep(0.1)

            # Update progress
            self._scanned += 1
            if self.config.progress_callback:
                self.config.progress_callback(self._scanned, self._total)

            return port_obj

    async def _probe_port(self, port: int) -> PortState:
        """Probe a single UDP port."""
        payload = UDP_PAYLOADS.get(port, b"")

        try:
            # Create UDP socket
            loop = asyncio.get_event_loop()

            # Determine address family
            try:
                socket.inet_pton(socket.AF_INET, self.config.target)
                family = socket.AF_INET
            except OSError:
                try:
                    socket.inet_pton(socket.AF_INET6, self.config.target)
                    family = socket.AF_INET6
                except OSError:
                    # Hostname - let OS decide
                    family = socket.AF_INET

            sock = socket.socket(family, socket.SOCK_DGRAM)
            sock.setblocking(False)
            sock.settimeout(self.config.timeout)

            # Register socket with event loop
            if payload:
                await loop.sock_sendto(sock, payload, (self.config.target, port))
            else:
                # Send empty datagram
                await loop.sock_sendto(sock, b"", (self.config.target, port))

            # Wait for response
            try:
                data, _addr = await asyncio.wait_for(
                    loop.sock_recvfrom(sock, 1024),
                    timeout=self.config.timeout,
                )
                sock.close()

                if data:
                    # Got response = open
                    return PortState.OPEN
                else:
                    # Empty response but got something
                    return PortState.OPEN

            except asyncio.TimeoutError:
                sock.close()
                # No response = open|filtered
                return PortState.FILTERED

            except OSError as e:
                sock.close()
                # ICMP Port Unreachable = closed (errno 111 on Linux, 10054 on Windows)
                if e.errno in (111, 10054, 99, 101):  # Connection refused, host unreachable
                    return PortState.CLOSED
                return PortState.FILTERED

        except OSError as e:
            if e.errno in (111, 10054, 99, 101):
                return PortState.CLOSED
            return PortState.FILTERED
        except Exception:
            return PortState.ERROR


async def scan_udp_host(
    target: str,
    ports: list[int],
    concurrency: int = 100,
    timeout: float = 3.0,
    retries: int = 2,
    progress_callback: Optional[Callable[[int, int], None]] = None,
) -> Host:
    """Convenience function to scan a host with UDP."""
    config = UDPScanConfig(
        target=target,
        ports=ports,
        concurrency=concurrency,
        timeout=timeout,
        retries=retries,
        progress_callback=progress_callback,
    )
    scanner = UDPScanner(config)
    return await scanner.scan()


def get_common_udp_ports(top_n: int = 100) -> list[int]:
    """Get top N common UDP ports."""
    return COMMON_UDP_PORTS[:top_n]
