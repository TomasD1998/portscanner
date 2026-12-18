"""Rich-based TUI for port scanner."""
from contextlib import contextmanager
from typing import Optional

from rich.align import Align
from rich.box import ROUNDED
from rich.console import Console
from rich.live import Live
from rich.panel import Panel
from rich.progress import (
    BarColumn,
    Progress,
    SpinnerColumn,
    TaskProgressColumn,
    TextColumn,
    TimeElapsedColumn,
    TimeRemainingColumn,
)
from rich.table import Table
from rich.text import Text

from .models import Host, Port, PortState, ScanResult


class PortScannerUI:
    """TUI for port scanner with live progress and results table."""

    def __init__(
        self,
        console: Optional[Console] = None,
        dark_mode: bool = True,
        show_filtered: bool = False,
        show_closed: bool = False,
    ):
        self.console = console or Console()
        self.dark_mode = dark_mode
        self.show_filtered = show_filtered
        self.show_closed = show_closed

        # Theme
        self._setup_theme()

        # Progress
        self._progress: Optional[Progress] = None
        self._task_id = None

        # Results table
        self._table = Table(box=ROUNDED, show_header=True, header_style="bold cyan")
        self._setup_table()

        # Live display
        self._live: Optional[Live] = None

    def _setup_theme(self) -> None:
        """Configure color theme."""
        if self.dark_mode:
            # Dark theme colors
            self.colors = {
                "open": "bright_green",
                "closed": "bright_red",
                "filtered": "yellow",
                "error": "red",
                "banner": "dim cyan",
                "service": "magenta",
                "header": "bold cyan",
                "progress": "bright_blue",
            }
        else:
            # Light theme colors
            self.colors = {
                "open": "green",
                "closed": "red",
                "filtered": "orange3",
                "error": "red",
                "banner": "cyan",
                "service": "magenta",
                "header": "bold blue",
                "progress": "blue",
            }

    def _setup_table(self) -> None:
        """Initialize results table columns."""
        self._table.add_column("Port", justify="right", style="bold", width=6)
        self._table.add_column("Proto", justify="center", width=5)
        self._table.add_column("State", justify="center", width=10)
        self._table.add_column("Service", style=self.colors["service"], width=20)
        self._table.add_column("Banner", style=self.colors["banner"], ratio=1)

    def _get_state_style(self, state: PortState) -> str:
        """Get Rich style for port state."""
        return self.colors.get(state.value, "white")

    def _should_show_port(self, port: Port) -> bool:
        """Check if port should be displayed based on filters."""
        if port.state == PortState.OPEN:
            return True
        if port.state == PortState.FILTERED:
            return self.show_filtered
        if port.state == PortState.CLOSED:
            return self.show_closed
        return True  # Show errors

    def start(self, total_ports: int, target: str) -> None:
        """Start the live display."""
        # Progress bar
        self._progress = Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(bar_width=None, style=self.colors["progress"]),
            TaskProgressColumn(),
            TimeElapsedColumn(),
            TimeRemainingColumn(),
            console=self.console,
            transient=False,
        )
        self._task_id = self._progress.add_task(
            f"Scanning {target}", total=total_ports
        )

        # Live display with progress + table
        self._live = Live(
            self._make_layout(),
            console=self.console,
            refresh_per_second=10,
            vertical_overflow="visible",
        )
        self._live.start()

    def _make_layout(self) -> Table:
        """Create combined layout with progress and results."""
        from rich.layout import Layout
        from rich.panel import Panel

        layout = Layout()
        layout.split_column(
            Layout(Panel(self._progress, title="Progress", border_style="cyan"), size=5),
            Layout(Panel(self._table, title="Results", border_style="cyan"), ratio=1),
        )
        return layout

    def update_progress(self, completed: int, total: int) -> None:
        """Update progress bar."""
        if self._progress and self._task_id is not None:
            self._progress.update(self._task_id, completed=completed, total=total)

    def add_port(self, port: Port) -> None:
        """Add a port result to the table."""
        if not self._should_show_port(port):
            return

        state_text = Text(port.state.value.upper(), style=self._get_state_style(port.state))
        banner_text = port.banner[:100] + "..." if len(port.banner) > 100 else port.banner
        proto = getattr(port, 'protocol', 'tcp')

        self._table.add_row(
            str(port.number),
            proto,
            state_text,
            port.service or "—",
            banner_text or "—",
        )

        # Refresh live display
        if self._live:
            self._live.update(self._make_layout())

    def finish(self, result: ScanResult) -> None:
        """Finish the scan and show summary."""
        if self._live:
            self._live.stop()
            self._live = None

        # Print summary
        self._print_summary(result)

    def _print_summary(self, result: ScanResult) -> None:
        """Print final scan summary."""
        summary_table = Table(box=ROUNDED, show_header=False, padding=(0, 2))
        summary_table.add_column("Metric", style="bold")
        summary_table.add_column("Value")

        summary_table.add_row("Target(s)", str(len(result.hosts)))
        summary_table.add_row("Total ports scanned", str(result.total_ports_scanned))
        summary_table.add_row("Open ports", f"[{self.colors['open']}]{result.total_open_ports}[/]")
        summary_table.add_row("Duration", f"{result.duration_seconds:.2f}s")

        for host in result.hosts:
            if host.hostname:
                summary_table.add_row("Hostname", host.hostname)

        self.console.print()
        self.console.print(
            Align.center(Panel(summary_table, title="Scan Summary", border_style="cyan"))
        )

    def print_host_result(self, host: Host) -> None:
        """Print detailed results for a single host."""
        if not host.ports:
            self.console.print(f"[yellow]No ports found for {host.address}[/]")
            return

        title = f"Results for {host.address}"
        if host.hostname:
            title += f" ({host.hostname})"
        table = Table(box=ROUNDED, title=title)
        table.add_column("Port", justify="right", style="bold", width=6)
        table.add_column("Proto", justify="center", width=5)
        table.add_column("State", justify="center", width=10)
        table.add_column("Service", style=self.colors["service"], width=20)
        table.add_column("Banner", style=self.colors["banner"], ratio=1)
        table.add_column("RTT (ms)", justify="right", width=10)

        for port in host.ports:
            if not self._should_show_port(port):
                continue

            state_text = Text(port.state.value.upper(), style=self._get_state_style(port.state))
            banner_text = port.banner[:120] + "..." if len(port.banner) > 120 else port.banner
            proto = getattr(port, 'protocol', 'tcp')

            table.add_row(
                str(port.number),
                proto,
                state_text,
                port.service or "—",
                banner_text or "—",
                f"{port.response_time_ms:.1f}",
            )

        self.console.print(table)


@contextmanager
def create_ui(
    dark_mode: bool = True,
    show_filtered: bool = False,
    show_closed: bool = False,
    console: Optional[Console] = None,
):
    """Context manager for UI lifecycle."""
    ui = PortScannerUI(console, dark_mode, show_filtered, show_closed)
    try:
        yield ui
    finally:
        if ui._live:
            ui._live.stop()
