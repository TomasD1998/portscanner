"""Main GUI application for Port Scanner."""
import threading
from tkinter import filedialog, messagebox
from typing import Optional

import customtkinter as ctk

from ..models import Host, PortState
from ..scanner import IPVersion
from ..services import get_common_ports as get_tcp_common_ports
from ..udp_scanner import get_common_udp_ports
from .widgets import CollapsibleFrame, HelpPanel, LogPanel, PortRow, PortTable, StatusBar, ToolTip
from .worker import ProgressUpdate, ScanComplete, ScanConfig, ScanWorker, TaskType


class PortScannerApp(ctk.CTk):
    """Main Port Scanner GUI Application."""

    def __init__(self):
        super().__init__()

        # Language state (must be before UI setup for title)
        self.lang = "es"  # default Spanish

        # Window config
        self.title(self._get_window_title())
        self.geometry("1000x700")
        self.minsize(900, 600)

        # Theme
        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("blue")

        # State
        self.worker: Optional[ScanWorker] = None
        self.scan_thread: Optional[threading.Thread] = None
        self.current_config: Optional[ScanConfig] = None

        # Setup UI
        self._setup_layout()
        self._setup_bindings()

    def _get_window_title(self) -> str:
        """Get window title for current language."""
        if self.lang == "es":
            return "Port Scanner v0.2.0"
        return "Port Scanner v0.2.0"

    def _setup_layout(self) -> None:
        """Setup main layout."""
        # Grid config
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(1, weight=1)

        # Top bar: Title + Language selector
        self.top_bar = ctk.CTkFrame(self, height=40, fg_color="transparent")
        self.top_bar.grid(row=0, column=0, sticky="ew", padx=10, pady=(10, 0))
        self.top_bar.grid_columnconfigure(0, weight=1)

        self.title_label = ctk.CTkLabel(
            self.top_bar,
            text="🔍 Port Scanner v0.2.0",
            font=ctk.CTkFont(size=16, weight="bold"),
        )
        self.title_label.grid(row=0, column=0, sticky="w", padx=5)

        # Language selector
        self.lang_frame = ctk.CTkFrame(self.top_bar, fg_color="transparent")
        self.lang_frame.grid(row=0, column=1, sticky="e", padx=5)

        ctk.CTkLabel(self.lang_frame, text="Idioma:").pack(side="left", padx=5)
        self.lang_var = ctk.StringVar(value="es")
        self.lang_combo = ctk.CTkComboBox(
            self.lang_frame,
            values=["es", "en"],
            variable=self.lang_var,
            width=70,
            command=self._on_language_change,
        )
        self.lang_combo.pack(side="left", padx=5)

        # Top: Input panel
        self.input_panel = CollapsibleFrame(self, self._get_label_text("config_title"), corner_radius=10)
        self.input_panel.grid(row=1, column=0, sticky="ew", padx=10, pady=10)
        self._setup_input_panel()

        # Middle: Results + Help/Log (split)
        self.main_frame = ctk.CTkFrame(self, fg_color="transparent")
        self.main_frame.grid(row=2, column=0, sticky="nsew", padx=10, pady=(0, 10))
        self.main_frame.grid_columnconfigure(0, weight=3)
        self.main_frame.grid_columnconfigure(1, weight=1)
        self.main_frame.grid_rowconfigure(0, weight=1)

        # Results panel (left)
        self.results_frame = ctk.CTkFrame(self.main_frame, corner_radius=10)
        self.results_frame.grid(row=0, column=0, sticky="nsew", padx=(0, 5))
        self.results_frame.grid_rowconfigure(1, weight=1)
        self.results_frame.grid_columnconfigure(0, weight=1)
        self._setup_results_panel()

        # Right side: Help panel + Log panel (stacked)
        self.right_frame = ctk.CTkFrame(self.main_frame, fg_color="transparent")
        self.right_frame.grid(row=0, column=1, sticky="nsew", padx=(5, 0))
        self.right_frame.grid_rowconfigure(0, weight=1)
        self.right_frame.grid_rowconfigure(1, weight=1)
        self.right_frame.grid_columnconfigure(0, weight=1)

        # Help panel (top right)
        self.help_panel = HelpPanel(self.right_frame, lang=self.lang)
        self.help_panel.grid(row=0, column=0, sticky="nsew", pady=(0, 5))

        # Log panel (bottom right)
        self.log_panel = LogPanel(self.right_frame)
        self.log_panel.grid(row=1, column=0, sticky="nsew", pady=(5, 0))

        # Bottom: Status bar
        self.status_bar = StatusBar(self)
        self.status_bar.grid(row=3, column=0, sticky="ew", padx=10, pady=(0, 10))

    def _setup_input_panel(self) -> None:
        """Setup input configuration panel."""
        content = self.input_panel.content
        content.grid_columnconfigure(1, weight=1)
        content.grid_columnconfigure(3, weight=1)

        # Store tooltip references for later updates
        self._tooltips = {}
        self._label_widgets = {}
        self._checkbox_widgets = {}
        self._radio_widgets = {}
        self._entry_widgets = {}

        def add_tooltip(widget, key):
            """Add tooltip to widget and store reference."""
            tip_text = self._get_tooltip_text(key)
            tooltip = ToolTip(widget, tip_text)
            self._tooltips[key] = tooltip

        def add_label_entry(row, label_text, entry_widget, tooltip_key, label_key=None, entry_key=None, col=0, colspan=1, **kwargs):
            """Helper to add label + entry with tooltip."""
            label = ctk.CTkLabel(content, text=label_text, width=80, anchor="w")
            label.grid(row=row, column=col, padx=5, pady=5, sticky="w")
            entry_widget.grid(row=row, column=col+1, columnspan=colspan, padx=5, pady=5, sticky="ew", **kwargs)
            add_tooltip(entry_widget, tooltip_key)
            if label_key:
                self._label_widgets[label_key] = label
            if entry_key:
                self._entry_widgets[entry_key] = entry_widget
            return entry_widget

        def add_checkbox(row, text, var, tooltip_key, checkbox_key=None, col=0):
            """Helper to add checkbox with tooltip."""
            cb = ctk.CTkCheckBox(content, text=text, variable=var)
            cb.grid(row=row, column=col, padx=5, pady=5, sticky="w")
            add_tooltip(cb, tooltip_key)
            if checkbox_key:
                self._checkbox_widgets[checkbox_key] = cb
            return cb

        def add_radiobutton(frame, text, var, value, radio_key=None, tooltip_key=None):
            """Helper to add radiobutton with tooltip."""
            rb = ctk.CTkRadioButton(frame, text=text, variable=var, value=value)
            rb.pack(side="left", padx=5)
            if tooltip_key:
                add_tooltip(rb, tooltip_key)
            if radio_key:
                self._radio_widgets[radio_key] = rb
            return rb

        row = 0

        # Target
        self.target_entry = add_label_entry(
            row, self._get_label_text("target"), ctk.CTkEntry(content, placeholder_text=self._get_label_text("placeholder_target")),
            "target", label_key="target", entry_key="target", colspan=3
        )

        row += 1

        # TCP Ports
        self.tcp_ports_entry = add_label_entry(
            row, self._get_label_text("tcp_ports"), ctk.CTkEntry(content, placeholder_text=self._get_label_text("placeholder_tcp_ports")),
            "tcp_ports", label_key="tcp_ports", entry_key="tcp_ports", col=0
        )
        self.tcp_ports_entry.insert(0, "top 1000")

        self.udp_ports_entry = add_label_entry(
            row, self._get_label_text("udp_ports"), ctk.CTkEntry(content, placeholder_text=self._get_label_text("placeholder_udp_ports")),
            "udp_ports", label_key="udp_ports", entry_key="udp_ports", col=2
        )

        row += 1

        # Options
        self.tcp_only_var = ctk.BooleanVar(value=False)
        add_checkbox(row, self._get_label_text("tcp_only"), self.tcp_only_var, "tcp_only", checkbox_key="tcp_only", col=0)

        self.udp_only_var = ctk.BooleanVar(value=False)
        add_checkbox(row, self._get_label_text("udp_only"), self.udp_only_var, "udp_only", checkbox_key="udp_only", col=1)

        self.banners_var = ctk.BooleanVar(value=True)
        add_checkbox(row, self._get_label_text("banners"), self.banners_var, "banners", checkbox_key="banners", col=2)

        self.resolve_var = ctk.BooleanVar(value=True)
        add_checkbox(row, self._get_label_text("resolve"), self.resolve_var, "resolve", checkbox_key="resolve", col=3)

        row += 1

        # IP Version
        self._label_widgets["ip_version"] = ctk.CTkLabel(content, text=self._get_label_text("ip_version"), width=80, anchor="w")
        self._label_widgets["ip_version"].grid(row=row, column=0, padx=5, pady=5, sticky="w")
        self.ip_version_var = ctk.StringVar(value="dual")
        ip_frame = ctk.CTkFrame(content, fg_color="transparent")
        ip_frame.grid(row=row, column=1, padx=5, pady=5, sticky="w")
        add_radiobutton(ip_frame, self._get_label_text("ip_dual"), self.ip_version_var, "dual", radio_key="ip_dual", tooltip_key="ip_version")
        add_radiobutton(ip_frame, self._get_label_text("ip_v4"), self.ip_version_var, "4", radio_key="ip_v4", tooltip_key="ip_version")
        add_radiobutton(ip_frame, self._get_label_text("ip_v6"), self.ip_version_var, "6", radio_key="ip_v6", tooltip_key="ip_version")
        self._radio_widgets["enrich_shodan"] = None  # Will be set in enrichment section

        # Concurrency/Timeout
        self.concurrency_entry = add_label_entry(
            row, self._get_label_text("concurrency"), ctk.CTkEntry(content, width=80, placeholder_text=self._get_label_text("placeholder_concurrency")),
            "concurrency", label_key="concurrency", entry_key="concurrency", col=2
        )
        self.concurrency_entry.insert(0, "500")

        row += 1

        self.timeout_entry = add_label_entry(
            row, self._get_label_text("timeout"), ctk.CTkEntry(content, width=80, placeholder_text=self._get_label_text("placeholder_timeout")),
            "timeout", label_key="timeout", entry_key="timeout", col=0
        )
        self.timeout_entry.insert(0, "2.0")

        self.udp_timeout_entry = add_label_entry(
            row, self._get_label_text("udp_timeout"), ctk.CTkEntry(content, width=80, placeholder_text=self._get_label_text("placeholder_udp_timeout")),
            "udp_timeout", label_key="udp_timeout", entry_key="udp_timeout", col=2
        )
        self.udp_timeout_entry.insert(0, "3.0")

        row += 1

        # Enrichment
        self._label_widgets["enrich"] = ctk.CTkLabel(content, text=self._get_label_text("enrich"), width=80, anchor="w")
        self._label_widgets["enrich"].grid(row=row, column=0, padx=5, pady=5, sticky="w")
        self.enrich_var = ctk.BooleanVar(value=False)
        add_checkbox(row, self._get_label_text("enrich"), self.enrich_var, "enrich", checkbox_key="enrich", col=1)

        self.enrich_type_var = ctk.StringVar(value="shodan")
        enrich_frame = ctk.CTkFrame(content, fg_color="transparent")
        enrich_frame.grid(row=row, column=2, columnspan=2, padx=5, pady=5, sticky="w")
        rb_shodan = add_radiobutton(enrich_frame, self._get_label_text("enrich_shodan"), self.enrich_type_var, "shodan", radio_key="enrich_shodan", tooltip_key="enrich_type")
        rb_censys = add_radiobutton(enrich_frame, self._get_label_text("enrich_censys"), self.enrich_type_var, "censys", radio_key="enrich_censys", tooltip_key="enrich_type")
        rb_both = add_radiobutton(enrich_frame, self._get_label_text("enrich_both"), self.enrich_type_var, "both", radio_key="enrich_both", tooltip_key="enrich_type")
        self._radio_widgets["enrich_shodan"] = rb_shodan
        self._radio_widgets["enrich_censys"] = rb_censys
        self._radio_widgets["enrich_both"] = rb_both

        row += 1

        # API Keys
        self.shodan_key_entry = add_label_entry(
            row, self._get_label_text("shodan_key"), ctk.CTkEntry(content, placeholder_text=self._get_label_text("placeholder_shodan_key"), show="*"),
            "shodan_key", label_key="shodan_key", entry_key="shodan_key", colspan=3
        )

        row += 1

        self.censys_id_entry = add_label_entry(
            row, self._get_label_text("censys_id"), ctk.CTkEntry(content, placeholder_text=self._get_label_text("placeholder_censys_id")),
            "censys_id", label_key="censys_id", entry_key="censys_id", col=0
        )

        self.censys_secret_entry = add_label_entry(
            row, self._get_label_text("censys_secret"), ctk.CTkEntry(content, placeholder_text=self._get_label_text("placeholder_censys_secret"), show="*"),
            "censys_secret", label_key="censys_secret", entry_key="censys_secret", col=2
        )

        row += 1

        # Buttons
        btn_frame = ctk.CTkFrame(content, fg_color="transparent")
        btn_frame.grid(row=row, column=0, columnspan=4, pady=10)

        self.scan_btn = ctk.CTkButton(
            btn_frame,
            text="🚀 Start Scan",
            command=self._start_scan,
            width=140,
            height=36,
            font=ctk.CTkFont(size=13, weight="bold"),
        )
        self.scan_btn.pack(side="left", padx=5)

        self.stop_btn = ctk.CTkButton(
            btn_frame,
            text="⏹ Stop",
            command=self._stop_scan,
            width=100,
            height=36,
            state="disabled",
            fg_color="#e74c3c",
            hover_color="#c0392b",
        )
        self.stop_btn.pack(side="left", padx=5)

        self.export_btn = ctk.CTkButton(
            btn_frame,
            text="💾 Export",
            command=self._export_results,
            width=100,
            height=36,
            state="disabled",
        )
        self.export_btn.pack(side="left", padx=5)

        self.clear_btn = ctk.CTkButton(
            btn_frame,
            text="🗑 Clear",
            command=self._clear_results,
            width=100,
            height=36,
        )
        self.clear_btn.pack(side="left", padx=5)

    def _setup_results_panel(self) -> None:
        """Setup results display panel."""
        # Title
        title_frame = ctk.CTkFrame(self.results_frame, fg_color="transparent")
        title_frame.pack(fill="x", padx=10, pady=(10, 5))

        self.results_title = ctk.CTkLabel(
            title_frame,
            text="📊 Scan Results",
            font=ctk.CTkFont(size=14, weight="bold"),
        )
        self.results_title.pack(side="left")

        self.open_count_label = ctk.CTkLabel(
            title_frame,
            text="Open: 0 | Closed: 0 | Filtered: 0",
            text_color=("gray60", "gray50"),
        )
        self.open_count_label.pack(side="right", padx=10)

        # Port table
        self.port_table = PortTable(self.results_frame)
        self.port_table.pack(fill="both", expand=True, padx=10, pady=(0, 10))

    def _setup_bindings(self) -> None:
        """Setup keyboard bindings."""
        self.bind("<Escape>", lambda e: self._stop_scan())
        self.bind("<Control-s>", lambda e: self._export_results())
        self.bind("<Control-l>", lambda e: self.log_panel.clear())

    def _on_language_change(self, lang: str) -> None:
        """Handle language change."""
        self.lang = lang
        # Update help panel
        self.help_panel.set_language(lang)
        # Update all tooltips
        self._update_all_tooltips()
        # Update UI labels
        self._update_ui_labels()

    def _get_tooltip_text(self, key: str) -> str:
        """Get tooltip text for current language."""
        tooltips = {
            "es": {
                "target": "IP o hostname a escanear (ej: 192.168.1.1, example.com)",
                "tcp_ports": "Puertos TCP: lista (22,80,443), rango (1-1000), o 'top 100'",
                "udp_ports": "Puertos UDP: ej: 53,67,123 o 'top 100'",
                "tcp_only": "Escanear solo puertos TCP",
                "udp_only": "Escanear solo puertos UDP",
                "banners": "Captura banners de servicios (identifica versión)",
                "resolve": "Resuelve IP a nombre de host (DNS reverse)",
                "ip_version": "Dual=IPv4+IPv6, 4=solo IPv4, 6=solo IPv6",
                "concurrency": "Conexiones simultáneas (más alto = más rápido, pero más recursos)",
                "timeout": "Segundos de espera por puerto antes de marcar como filtrado",
                "udp_timeout": "Timeout específico para UDP (suele necesitar más tiempo)",
                "enrich": "Activa enriquecimiento con Shodan/Censys",
                "enrich_type": "Shodan, Censys o ambos",
                "shodan_key": "API Key de Shodan (o variable SHODAN_API_KEY)",
                "censys_id": "API ID de Censys (o variable CENSYS_API_ID)",
                "censys_secret": "API Secret de Censys (o variable CENSYS_API_SECRET)",
            },
            "en": {
                "target": "IP or hostname to scan (e.g., 192.168.1.1, example.com)",
                "tcp_ports": "TCP ports: list (22,80,443), range (1-1000), or 'top 100'",
                "udp_ports": "UDP ports: e.g., 53,67,123 or 'top 100'",
                "tcp_only": "Scan TCP ports only",
                "udp_only": "Scan UDP ports only",
                "banners": "Grab service banners (identifies version)",
                "resolve": "Resolve IP to hostname (reverse DNS)",
                "ip_version": "Dual=IPv4+IPv6, 4=IPv4 only, 6=IPv6 only",
                "concurrency": "Simultaneous connections (higher = faster, more resources)",
                "timeout": "Seconds to wait per port before marking as filtered",
                "udp_timeout": "UDP-specific timeout (usually needs more time)",
                "enrich": "Enable Shodan/Censys enrichment",
                "enrich_type": "Shodan, Censys, or both",
                "shodan_key": "Shodan API Key (or SHODAN_API_KEY env var)",
                "censys_id": "Censys API ID (or CENSYS_API_ID env var)",
                "censys_secret": "Censys API Secret (or CENSYS_API_SECRET env var)",
            },
        }
        return tooltips.get(self.lang, tooltips["es"]).get(key, "")

    def _get_label_text(self, key: str) -> str:
        """Get label text for current language."""
        labels = {
            "es": {
                "target": "Objetivo:",
                "tcp_ports": "Puertos TCP:",
                "udp_ports": "Puertos UDP:",
                "tcp_only": "Solo TCP",
                "udp_only": "Solo UDP",
                "banners": "Capturar Banners",
                "resolve": "Resolver Hostname",
                "ip_version": "Versión IP:",
                "concurrency": "Concurrencia TCP:",
                "timeout": "Timeout TCP (s):",
                "udp_timeout": "Timeout UDP (s):",
                "enrich": "Enriquecer",
                "enrich_type": "Tipo:",
                "shodan_key": "Shodan Key:",
                "censys_id": "Censys ID:",
                "censys_secret": "Censys Secret:",
                "scan": "Iniciar Escaneo",
                "stop": "Detener",
                "export": "Exportar",
                "clear": "Limpiar",
                "results_title": "Resultados del Escaneo",
                "config_title": "Configuración del Escaneo",
                "help_title": "Ayuda",
                "lang_label": "Idioma:",
                "open_closed_filtered": "Abiertos: {open} | Cerrados: {closed} | Filtrados: {filtered}",
                "scan_complete": "Escaneo completado: {open} abiertos, {closed} cerrados, {filtered} filtrados",
                "starting_scan": "Iniciando escaneo en {target}...",
                "stopping": "Deteniendo...",
                "error_prefix": "Error: ",
                "warning_prefix": "Advertencia: ",
                "info_prefix": "Info: ",
                "done_prefix": "Hecho: ",
                "scan_status": "Escaneando {protocol}: {done}/{total}",
                "enriching": "Enriqueciendo resultados...",
                "exporting": "Exportando a {path}...",
                "no_target": "Por favor ingrese un objetivo",
                "no_results": "No hay resultados para exportar",
                "ready": "Listo",
                "starting_scan_status": "Iniciando escaneo...",
                "stop_requested": "Deteniendo...",
                "scan_error": "Error en escaneo",
                "export_warning": "Advertencia",
                "no_results_export": "No hay resultados para exportar",
                "export_title": "Exportar Resultados",
                "export_info": "Exportando a {path}...",
                "scan_log_title": "📋 Registro de Escaneo",
                "help_panel_title": "📖 Ayuda",
                "port_table_headers": ["Puerto", "Proto", "Estado", "Servicio", "Banner", "RTT (ms)"],
                "port_states": {"open": "ABIERTO", "closed": "CERRADO", "filtered": "FILTRADO", "error": "ERROR"},
                "task_names": {"tcp": "Escaneo TCP", "udp": "Escaneo UDP", "enrich": "Enriquecimiento", "export": "Exportación"},
                "done_status": "Hecho: {total} puertos escaneados, {open} abiertos",
                "log_info_start": "[INFO] Iniciando escaneo en {target}",
                "log_info_stop": "[INFO] Deteniendo...",
                "log_done": "[DONE] Escaneo completado: {open} abiertos, {closed} cerrados, {filtered} filtrados",
                "log_error": "[ERROR] {error}",
                "log_export": "[INFO] Exportando a {path}...",
                "ip_dual": "Dual (IPv4+IPv6)",
                "ip_v4": "Solo IPv4",
                "ip_v6": "Solo IPv6",
                "placeholder_target": "192.168.1.1 o example.com",
                "placeholder_tcp_ports": "22,80,443 o 1-1000 o 'top 100'",
                "placeholder_udp_ports": "53,67,123 o 'top 100'",
                "placeholder_concurrency": "500",
                "placeholder_timeout": "2.0",
                "placeholder_udp_timeout": "3.0",
                "placeholder_shodan_key": "O variable SHODAN_API_KEY",
                "placeholder_censys_id": "O variable CENSYS_API_ID",
                "placeholder_censys_secret": "O variable CENSYS_API_SECRET",
                "enrich_shodan": "Shodan",
                "enrich_censys": "Censys",
                "enrich_both": "Ambos",
            },
            "en": {
                "target": "Target:",
                "tcp_ports": "TCP Ports:",
                "udp_ports": "UDP Ports:",
                "tcp_only": "TCP Only",
                "udp_only": "UDP Only",
                "banners": "Grab Banners",
                "resolve": "Resolve Hostname",
                "ip_version": "IP Version:",
                "concurrency": "TCP Concurrency:",
                "timeout": "TCP Timeout (s):",
                "udp_timeout": "UDP Timeout (s):",
                "enrich": "Enrich",
                "enrich_type": "Type:",
                "shodan_key": "Shodan Key:",
                "censys_id": "Censys ID:",
                "censys_secret": "Censys Secret:",
                "scan": "Start Scan",
                "stop": "Stop",
                "export": "Export",
                "clear": "Clear",
                "results_title": "Scan Results",
                "config_title": "Scan Configuration",
                "help_title": "Help",
                "lang_label": "Language:",
                "open_closed_filtered": "Open: {open} | Closed: {closed} | Filtered: {filtered}",
                "scan_complete": "Scan completed: {open} open, {closed} closed, {filtered} filtered",
                "starting_scan": "Starting scan on {target}...",
                "stopping": "Stopping...",
                "error_prefix": "Error: ",
                "warning_prefix": "Warning: ",
                "info_prefix": "Info: ",
                "done_prefix": "Done: ",
                "scan_status": "Scanning {protocol}: {done}/{total}",
                "enriching": "Enriching results...",
                "exporting": "Exporting to {path}...",
                "no_target": "Please enter a target",
                "no_results": "No results to export",
                "ready": "Ready",
                "starting_scan_status": "Starting scan...",
                "stop_requested": "Stopping...",
                "scan_error": "Scan Error",
                "export_warning": "Warning",
                "no_results_export": "No results to export",
                "export_title": "Export Results",
                "export_info": "Exporting to {path}...",
                "scan_log_title": "📋 Scan Log",
                "help_panel_title": "📖 Help",
                "port_table_headers": ["Port", "Proto", "State", "Service", "Banner", "RTT (ms)"],
                "port_states": {"open": "OPEN", "closed": "CLOSED", "filtered": "FILTERED", "error": "ERROR"},
                "task_names": {"tcp": "TCP Scan", "udp": "UDP Scan", "enrich": "Enrichment", "export": "Export"},
                "done_status": "Done: {total} ports scanned, {open} open",
                "log_info_start": "[INFO] Starting scan on {target}",
                "log_info_stop": "[INFO] Stop requested...",
                "log_done": "[DONE] Scan completed: {open} open, {closed} closed, {filtered} filtered",
                "log_error": "[ERROR] {error}",
                "log_export": "[INFO] Exporting to {path}...",
                "ip_dual": "Dual (IPv4+IPv6)",
                "ip_v4": "IPv4 Only",
                "ip_v6": "IPv6 Only",
                "placeholder_target": "192.168.1.1 or example.com",
                "placeholder_tcp_ports": "22,80,443 or 1-1000 or 'top 100'",
                "placeholder_udp_ports": "53,67,123 or 'top 100'",
                "placeholder_concurrency": "500",
                "placeholder_timeout": "2.0",
                "placeholder_udp_timeout": "3.0",
                "placeholder_shodan_key": "Or set SHODAN_API_KEY env var",
                "placeholder_censys_id": "Or set CENSYS_API_ID env var",
                "placeholder_censys_secret": "Or set CENSYS_API_SECRET env var",
                "enrich_shodan": "Shodan",
                "enrich_censys": "Censys",
                "enrich_both": "Both",
            },
        }
        return labels.get(self.lang, labels["es"]).get(key, key)

    def _update_all_tooltips(self) -> None:
        """Update all tooltips to current language."""
        # Update each stored tooltip with new text
        for key, tooltip in self._tooltips.items():
            new_text = self._get_tooltip_text(key)
            tooltip.update_text(new_text)

    def _update_ui_labels(self) -> None:
        """Update UI labels for current language."""
        # Window title
        self.title(self._get_window_title())

        # Main window labels
        self.title_label.configure(text=self._get_label_text("results_title"))
        self.input_panel.title_label.configure(text=self._get_label_text("config_title"))
        self.results_title.configure(text=self._get_label_text("results_title"))
        self.help_panel.set_language(self.lang)  # This updates help panel title and content

        # Language label
        self.lang_frame.children['!ctklabel'].configure(text=self._get_label_text("lang_label"))

        # Input panel labels
        self._label_widgets["target"].configure(text=self._get_label_text("target"))
        self._label_widgets["tcp_ports"].configure(text=self._get_label_text("tcp_ports"))
        self._label_widgets["udp_ports"].configure(text=self._get_label_text("udp_ports"))
        self._label_widgets["ip_version"].configure(text=self._get_label_text("ip_version"))
        self._label_widgets["concurrency"].configure(text=self._get_label_text("concurrency"))
        self._label_widgets["timeout"].configure(text=self._get_label_text("timeout"))
        self._label_widgets["udp_timeout"].configure(text=self._get_label_text("udp_timeout"))
        self._label_widgets["enrich"].configure(text=self._get_label_text("enrich"))
        self._label_widgets["shodan_key"].configure(text=self._get_label_text("shodan_key"))
        self._label_widgets["censys_id"].configure(text=self._get_label_text("censys_id"))
        self._label_widgets["censys_secret"].configure(text=self._get_label_text("censys_secret"))

        # Checkboxes
        self._checkbox_widgets["tcp_only"].configure(text=self._get_label_text("tcp_only"))
        self._checkbox_widgets["udp_only"].configure(text=self._get_label_text("udp_only"))
        self._checkbox_widgets["banners"].configure(text=self._get_label_text("banners"))
        self._checkbox_widgets["resolve"].configure(text=self._get_label_text("resolve"))
        self._checkbox_widgets["enrich"].configure(text=self._get_label_text("enrich"))

        # Radio buttons for enrich type
        self._radio_widgets["enrich_shodan"].configure(text=self._get_label_text("enrich_shodan"))
        self._radio_widgets["enrich_censys"].configure(text=self._get_label_text("enrich_censys"))
        self._radio_widgets["enrich_both"].configure(text=self._get_label_text("enrich_both"))

        # Radio buttons for IP version
        self._radio_widgets["ip_dual"].configure(text=self._get_label_text("ip_dual"))
        self._radio_widgets["ip_v4"].configure(text=self._get_label_text("ip_v4"))
        self._radio_widgets["ip_v6"].configure(text=self._get_label_text("ip_v6"))

        # Buttons
        self.scan_btn.configure(text=self._get_label_text("scan"))
        self.stop_btn.configure(text=self._get_label_text("stop"))
        self.export_btn.configure(text=self._get_label_text("export"))
        self.clear_btn.configure(text=self._get_label_text("clear"))

        # Update port table headers and repopulate if there are results
        self.port_table.set_language(self.lang)
        if hasattr(self, '_last_scan_result') and self._last_scan_result:
            self._populate_results(self._last_scan_result.hosts, self._last_scan_result.enrichment_data)

        # Update log panel title
        self.log_panel.set_language(self.lang)

        # Update status bar
        self.status_bar.set_language(self.lang)

        # Update entry placeholders
        for key, entry in self._entry_widgets.items():
            placeholder_key = f"placeholder_{key}"
            entry.configure(placeholder_text=self._get_label_text(placeholder_key))

        # Update open/closed/filtered label
        open_count = self._last_open_count if hasattr(self, '_last_open_count') else 0
        closed_count = self._last_closed_count if hasattr(self, '_last_closed_count') else 0
        filtered_count = self._last_filtered_count if hasattr(self, '_last_filtered_count') else 0
        self.open_count_label.configure(text=self._get_label_text("open_closed_filtered").format(
            open=open_count, closed=closed_count, filtered=filtered_count
        ))

    def _parse_ports(self, text: str, default_func) -> list[int]:
        """Parse port specification."""
        text = text.strip().lower()
        if not text:
            return []

        if text.startswith("top"):
            try:
                n = int(text.split()[-1])
                return default_func(n)
            except (ValueError, IndexError):
                return default_func(100)

        ports = set()
        for part in text.split(","):
            part = part.strip()
            if "-" in part:
                start, end = part.split("-", 1)
                start, end = int(start), int(end)
                if 1 <= start <= 65535 and 1 <= end <= 65535:
                    if start > end:
                        start, end = end, start
                    ports.update(range(start, end + 1))
            else:
                port = int(part)
                if 1 <= port <= 65535:
                    ports.add(port)
        return sorted(ports)

    def _get_ip_version(self) -> int:
        """Get IP version from selection."""
        val = self.ip_version_var.get()
        if val == "4":
            return IPVersion.IPV4
        elif val == "6":
            return IPVersion.IPV6
        return IPVersion.DUAL

    def _build_config(self) -> ScanConfig:
        """Build scan configuration from UI."""
        return ScanConfig(
            target=self.target_entry.get().strip(),
            tcp_ports=self._parse_ports(self.tcp_ports_entry.get(), get_tcp_common_ports) if not self.udp_only_var.get() else [],
            udp_ports=self._parse_ports(self.udp_ports_entry.get(), get_common_udp_ports) if not self.tcp_only_var.get() else [],
            ip_version=self._get_ip_version(),
            concurrency=int(self.concurrency_entry.get() or 500),
            timeout=float(self.timeout_entry.get() or 2.0),
            udp_concurrency=int(self.concurrency_entry.get() or 100),  # Use same for UDP
            udp_timeout=float(self.udp_timeout_entry.get() or 3.0),
            udp_retries=2,
            grab_banners=self.banners_var.get(),
            resolve_hostname=self.resolve_var.get(),
            enrich=self.enrich_var.get(),
            enrich_type=self.enrich_type_var.get(),
            shodan_key=self.shodan_key_entry.get().strip() or None,
            censys_id=self.censys_id_entry.get().strip() or None,
            censys_secret=self.censys_secret_entry.get().strip() or None,
        )

    def _start_scan(self) -> None:
        """Start scan."""
        target = self.target_entry.get().strip()
        if not target:
            messagebox.showerror(self._get_label_text("scan_error"), self._get_label_text("no_target"))
            return

        # Build config
        self.current_config = self._build_config()

        # Disable inputs
        self._set_inputs_enabled(False)
        self.scan_btn.configure(state="disabled")
        self.stop_btn.configure(state="normal")
        self.export_btn.configure(state="disabled")

        # Clear results
        self.port_table.clear()
        self.log_panel.clear()
        self.status_bar.set_status(self._get_label_text("starting_scan_status"))
        self.status_bar.set_progress(0)

        # Create worker
        self.worker = ScanWorker(
            progress_callback=self._on_progress,
            complete_callback=self._on_complete,
            error_callback=self._on_error,
        )

        # Start in thread
        self.scan_thread = threading.Thread(target=self.worker.start, args=(self.current_config,), daemon=True)
        self.scan_thread.start()

        self.log_panel.log(self._get_label_text("log_info_start").format(target=target))

    def _stop_scan(self) -> None:
        """Stop scan."""
        if self.worker:
            self.worker.stop()
            self.log_panel.log(self._get_label_text("log_info_stop"))
            self.status_bar.set_status(self._get_label_text("stop_requested"))

    def _on_progress(self, update: ProgressUpdate) -> None:
        """Handle progress update from worker."""
        # Schedule UI update on main thread
        self.after(0, lambda: self._update_progress_ui(update))

    def _update_progress_ui(self, update: ProgressUpdate) -> None:
        """Update UI with progress."""
        task_names = self._get_label_text("task_names")
        task_name = task_names.get(update.task_type.value, "Scanning")

        if update.total > 0:
            progress = update.done / update.total
            self.status_bar.set_progress(progress)

        message = update.message or f"{task_name}: {update.done}/{update.total}"
        self.status_bar.set_status(message)
        self.log_panel.log(f"[{task_name}] {message}")

    def _on_complete(self, result: ScanComplete) -> None:
        """Handle scan completion."""
        self.after(0, lambda: self._complete_ui(result))

    def _complete_ui(self, result: ScanComplete) -> None:
        """Update UI on completion."""
        self._set_inputs_enabled(True)
        self.scan_btn.configure(state="normal")
        self.stop_btn.configure(state="disabled")
        self.export_btn.configure(state="normal")

        # Store result for language change refresh
        self._last_scan_result = result

        # Update results
        self._populate_results(result.hosts, result.enrichment_data)

        # Summary
        total_ports = sum(len(h.ports) for h in result.hosts)
        open_count = sum(len(h.open_ports) for h in result.hosts)
        closed_count = sum(len([p for p in h.ports if p.state == PortState.CLOSED]) for h in result.hosts)
        filtered_count = sum(len([p for p in h.ports if p.state == PortState.FILTERED]) for h in result.hosts)

        # Store counts for language updates
        self._last_open_count = open_count
        self._last_closed_count = closed_count
        self._last_filtered_count = filtered_count

        self.open_count_label.configure(text=self._get_label_text("open_closed_filtered").format(
            open=open_count, closed=closed_count, filtered=filtered_count
        ))
        self.status_bar.set_status(self._get_label_text("done_status").format(total=total_ports, open=open_count))
        self.status_bar.set_progress(1.0)

        self.log_panel.log(self._get_label_text("log_done").format(
            open=open_count, closed=closed_count, filtered=filtered_count
        ))

    def _on_error(self, error: str) -> None:
        """Handle error."""
        self.after(0, lambda: self._error_ui(error))

    def _error_ui(self, error: str) -> None:
        """Update UI on error."""
        self._set_inputs_enabled(True)
        self.scan_btn.configure(state="normal")
        self.stop_btn.configure(state="disabled")
        self.status_bar.set_status(f"{self._get_label_text('error_prefix')}{error}")
        self.status_bar.set_progress(0)
        self.log_panel.log(self._get_label_text("log_error").format(error=error))
        messagebox.showerror(self._get_label_text("scan_error"), error)

    def _populate_results(self, hosts: list[Host], enrichment_data: dict) -> None:
        """Populate port table with results."""
        self.port_table.clear()

        for host in hosts:
            for port in host.ports:
                if port.state == PortState.CLOSED:
                    continue  # Skip closed by default, could add filter later

                row = PortRow(
                    port=port.number,
                    protocol=port.protocol,
                    state=port.state.value,
                    service=port.service or "—",
                    banner=port.banner or "—",
                    response_time=port.response_time_ms,
                )
                self.port_table.add_port(row)

    def _export_results(self) -> None:
        """Export results to file."""
        if not self.worker or not self.current_config:
            messagebox.showwarning(self._get_label_text("export_warning"), self._get_label_text("no_results_export"))
            return

        filetypes = [("JSON", "*.json"), ("CSV", "*.csv")]
        filepath = filedialog.asksaveasfilename(
            defaultextension=".json",
            filetypes=filetypes,
            title=self._get_label_text("export_title"),
        )
        if not filepath:
            return

        # Export in background
        self.log_panel.log(self._get_label_text("log_export").format(path=filepath))

    def _clear_results(self) -> None:
        """Clear results."""
        self.port_table.clear()
        self.log_panel.clear()
        self._last_open_count = 0
        self._last_closed_count = 0
        self._last_filtered_count = 0
        self._last_scan_result = None
        self.open_count_label.configure(text=self._get_label_text("open_closed_filtered").format(
            open=0, closed=0, filtered=0
        ))
        self.status_bar.set_status(self._get_label_text("ready"))
        self.status_bar.set_progress(0)

    def _set_inputs_enabled(self, enabled: bool) -> None:
        """Enable/disable input fields."""
        state = "normal" if enabled else "disabled"
        for widget in [
            self.target_entry, self.tcp_ports_entry, self.udp_ports_entry,
            self.concurrency_entry, self.timeout_entry, self.udp_timeout_entry,
            self.shodan_key_entry, self.censys_id_entry, self.censys_secret_entry,
        ]:
            widget.configure(state=state)
