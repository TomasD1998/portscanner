"""Async worker for GUI scanning operations."""
import asyncio
import queue
import threading
from dataclasses import dataclass
from enum import Enum
from typing import Callable, Optional

from ..enrich import enrich_hosts, get_censys_credentials, get_shodan_key
from ..export import export_csv, export_json
from ..models import Host, ScanResult
from ..scanner import IPVersion, scan_host
from ..udp_scanner import scan_udp_host


class TaskType(Enum):
    """Type of scan task."""
    TCP = "tcp"
    UDP = "udp"
    ENRICH = "enrich"
    EXPORT = "export"


@dataclass
class ScanConfig:
    """Configuration for scan task."""
    target: str
    tcp_ports: list[int]
    udp_ports: list[int]
    ip_version: int = IPVersion.DUAL
    concurrency: int = 500
    timeout: float = 2.0
    udp_concurrency: int = 100
    udp_timeout: float = 3.0
    udp_retries: int = 2
    grab_banners: bool = True
    resolve_hostname: bool = True
    enrich: bool = False
    enrich_type: str = "shodan"
    shodan_key: Optional[str] = None
    censys_id: Optional[str] = None
    censys_secret: Optional[str] = None
    export_path: Optional[str] = None
    export_format: str = "json"


@dataclass
class ProgressUpdate:
    """Progress update from worker."""
    task_type: TaskType
    done: int
    total: int
    message: str = ""


@dataclass
class ScanComplete:
    """Scan completion result."""
    hosts: list[Host]
    enrichment_data: dict
    scan_result: ScanResult


class ScanWorker:
    """Background worker for scanning operations."""

    def __init__(
        self,
        progress_callback: Optional[Callable[[ProgressUpdate], None]] = None,
        complete_callback: Optional[Callable[[ScanComplete], None]] = None,
        error_callback: Optional[Callable[[str], None]] = None,
    ):
        self.progress_callback = progress_callback
        self.complete_callback = complete_callback
        self.error_callback = error_callback
        self._thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()
        self._queue: queue.Queue = queue.Queue()

    def start(self, config: ScanConfig) -> None:
        """Start scan in background thread."""
        if self._thread and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._run, args=(config,), daemon=True)
        self._thread.start()

    def stop(self) -> None:
        """Request stop."""
        self._stop_event.set()

    def _run(self, config: ScanConfig) -> None:
        """Run scan in background thread."""
        try:
            asyncio.run(self._async_run(config))
        except Exception as e:
            if self.error_callback:
                self.error_callback(str(e))

    async def _async_run(self, config: ScanConfig) -> None:
        """Async scan logic."""
        result = ScanResult()
        result.scan_start = __import__("datetime").datetime.now()
        all_hosts = []
        enrichment_data = {}

        # TCP Scan
        if config.tcp_ports and not self._stop_event.is_set():
            self._emit_progress(TaskType.TCP, 0, len(config.tcp_ports), "Starting TCP scan...")
            tcp_hosts = await scan_host(
                target=config.target,
                ports=config.tcp_ports,
                concurrency=config.concurrency,
                timeout=config.timeout,
                grab_banners=config.grab_banners,
                resolve_hostname=config.resolve_hostname,
                ip_version=config.ip_version,
                progress_callback=self._make_progress_cb(TaskType.TCP, len(config.tcp_ports)),
            )
            all_hosts.extend(tcp_hosts)

        # UDP Scan
        if config.udp_ports and not self._stop_event.is_set():
            self._emit_progress(TaskType.UDP, 0, len(config.udp_ports), "Starting UDP scan...")
            udp_target = config.target
            if all_hosts and all_hosts[0].address != config.target:
                udp_target = all_hosts[0].address

            udp_hosts = await scan_udp_host(
                target=udp_target,
                ports=config.udp_ports,
                concurrency=config.udp_concurrency,
                timeout=config.udp_timeout,
                retries=config.udp_retries,
                progress_callback=self._make_progress_cb(TaskType.UDP, len(config.udp_ports)),
            )

            # Merge UDP with TCP hosts
            for udp_host in [udp_hosts]:
                merged = False
                for tcp_host in all_hosts:
                    if tcp_host.address == udp_host.address:
                        tcp_host.ports.extend(udp_host.ports)
                        tcp_host.ports.sort()
                        merged = True
                        break
                if not merged:
                    all_hosts.append(udp_host)

        # Enrichment
        if config.enrich and all_hosts and not self._stop_event.is_set():
            self._emit_progress(TaskType.ENRICH, 0, 1, "Enriching results...")
            shodan_key = config.shodan_key or get_shodan_key()
            censys_id, censys_secret = get_censys_credentials()
            censys_id = config.censys_id or censys_id
            censys_secret = config.censys_secret or censys_secret

            enriched = await enrich_hosts(
                all_hosts,
                shodan_key=shodan_key if config.enrich_type in ("shodan", "both") else None,
                censys_id=censys_id if config.enrich_type in ("censys", "both") else None,
                censys_secret=censys_secret if config.enrich_type in ("censys", "both") else None,
            )

            for host, enrichments in enriched:
                if enrichments:
                    enrichment_data[host.address] = enrichments

        # Build result
        for host in all_hosts:
            result.add_host(host)
        result.scan_end = __import__("datetime").datetime.now()

        # Export
        if config.export_path and not self._stop_event.is_set():
            self._emit_progress(TaskType.EXPORT, 0, 1, "Exporting results...")
            from pathlib import Path
            output_path = Path(config.export_path)
            if config.export_format == "json":
                export_json(result, output_path, enrichment_data)
            else:
                export_csv(result, output_path, enrichment_data)

        # Complete
        if self.complete_callback:
            self.complete_callback(ScanComplete(
                hosts=all_hosts,
                enrichment_data=enrichment_data,
                scan_result=result,
            ))

    def _make_progress_cb(self, task_type: TaskType, total: int):
        """Create progress callback for a specific task."""
        def cb(done: int, total_ports: int):
            self._emit_progress(task_type, done, total_ports)
        return cb

    def _emit_progress(self, task_type: TaskType, done: int, total: int, message: str = "") -> None:
        """Emit progress update."""
        if self.progress_callback:
            self.progress_callback(ProgressUpdate(
                task_type=task_type,
                done=done,
                total=total,
                message=message,
            ))
