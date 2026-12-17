"""Data models for port scanner results."""
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Optional


class PortState(Enum):
    """Possible states of a scanned port."""
    OPEN = "open"
    CLOSED = "closed"
    FILTERED = "filtered"
    ERROR = "error"


@dataclass
class Port:
    """Represents a scanned port with its state and metadata."""
    number: int
    protocol: str = "tcp"
    state: PortState = PortState.CLOSED
    service: str = ""
    banner: str = ""
    response_time_ms: float = 0.0

    def __lt__(self, other: "Port") -> bool:
        return self.number < other.number


@dataclass
class Host:
    """Represents a scanned host with its ports."""
    address: str
    hostname: str = ""
    ports: list[Port] = field(default_factory=list)
    scan_start: datetime = field(default_factory=datetime.now)
    scan_end: Optional[datetime] = None

    @property
    def open_ports(self) -> list[Port]:
        return [p for p in self.ports if p.state == PortState.OPEN]

    @property
    def duration_seconds(self) -> float:
        end = self.scan_end or datetime.now()
        return (end - self.scan_start).total_seconds()


@dataclass
class ScanResult:
    """Complete scan result for one or more hosts."""
    hosts: list[Host] = field(default_factory=list)
    scan_start: datetime = field(default_factory=datetime.now)
    scan_end: Optional[datetime] = None
    total_ports_scanned: int = 0
    total_open_ports: int = 0

    def add_host(self, host: Host) -> None:
        self.hosts.append(host)
        self.total_ports_scanned += len(host.ports)
        self.total_open_ports += len(host.open_ports)

    @property
    def duration_seconds(self) -> float:
        end = self.scan_end or datetime.now()
        return (end - self.scan_start).total_seconds()
