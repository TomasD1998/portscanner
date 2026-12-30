"""Custom widgets for Port Scanner GUI."""
import tkinter as tk
from dataclasses import dataclass
from enum import Enum

import customtkinter as ctk


class PortState(str, Enum):
    """Port state for display."""
    OPEN = "open"
    CLOSED = "closed"
    FILTERED = "filtered"
    ERROR = "error"


class ToolTip:
    """Simple tooltip for any widget."""

    def __init__(self, widget, text: str, delay: int = 500):
        self.widget = widget
        self.text = text
        self.delay = delay
        self.tip_window = None
        self.after_id = None

        widget.bind("<Enter>", self._on_enter)
        widget.bind("<Leave>", self._on_leave)
        widget.bind("<ButtonPress>", self._on_leave)

    def _on_enter(self, event=None):
        self.after_id = self.widget.after(self.delay, self._show_tip)

    def _on_leave(self, event=None):
        if self.after_id:
            self.widget.after_cancel(self.after_id)
            self.after_id = None
        self._hide_tip()

    def _show_tip(self):
        if self.tip_window or not self.text:
            return

        x = self.widget.winfo_rootx() + 20
        y = self.widget.winfo_rooty() + self.widget.winfo_height() + 5

        self.tip_window = tw = tk.Toplevel(self.widget)
        tw.wm_overrideredirect(True)
        tw.wm_geometry(f"+{x}+{y}")

        label = tk.Label(
            tw,
            text=self.text,
            justify=tk.LEFT,
            background="#ffffe0",
            relief=tk.SOLID,
            borderwidth=1,
            font=("Segoe UI", 9),
            padx=6,
            pady=3,
        )
        label.pack()

    def _hide_tip(self):
        if self.tip_window:
            self.tip_window.destroy()
            self.tip_window = None

    def update_text(self, text: str):
        self.text = text
        if self.tip_window:
            self._hide_tip()
            self._show_tip()


class HelpPanel(ctk.CTkFrame):
    """Collapsible help panel with searchable content."""

    def __init__(self, master, lang: str = "es", **kwargs):
        super().__init__(master)
        self.lang = lang
        self._init_ui()

    def _init_ui(self):
        self.header = ctk.CTkFrame(self, fg_color="transparent")
        self.header.pack(fill="x", padx=5, pady=5)

        self.title_label = ctk.CTkLabel(
            self.header,
            text="📖 Ayuda" if self.lang == "es" else "📖 Help",
            font=ctk.CTkFont(size=13, weight="bold"),
        )
        self.title_label.pack(side="left", padx=5)

        self.toggle_btn = ctk.CTkButton(
            self.header,
            text="▼",
            width=30,
            command=self._toggle,
            font=ctk.CTkFont(size=12),
        )
        self.toggle_btn.pack(side="right", padx=5)

        self.content = ctk.CTkFrame(self, fg_color="transparent")
        self.content.pack(fill="both", expand=True, padx=5, pady=(0, 5))

        self._build_content()

    def _build_content(self):
        # Clear existing
        for widget in self.content.winfo_children():
            widget.destroy()

        help_text = self._get_help_text()

        self.textbox = ctk.CTkTextbox(
            self.content,
            height=200,
            font=ctk.CTkFont(family="Consolas", size=10),
            wrap="word",
        )
        self.textbox.pack(fill="both", expand=True, padx=5, pady=5)
        self.textbox.insert("1.0", help_text)
        self.textbox.configure(state="disabled")

    def _get_help_text(self) -> str:
        if self.lang == "es":
            return (
                "PORT SCANNER - GUÍA RÁPIDA\n"
                "==========================\n\n"
                "🎯 OBJETIVO (Target)\n"
                "  IP o hostname a escanear (ej: 192.168.1.1, example.com)\n\n"
                "🔌 PUERTOS TCP\n"
                "  - Lista: 22,80,443\n"
                "  - Rango: 1-1000\n"
                "  - Top N: 'top 100' (los 100 más comunes)\n\n"
                "📡 PUERTOS UDP\n"
                "  Igual que TCP. Comunes: 53 (DNS), 67/68 (DHCP),\n"
                "  123 (NTP), 161 (SNMP), 500 (IKE), 514 (Syslog)\n\n"
                "⚙️ OPCIONES\n"
                "  - TCP Only / UDP Only: Escanear solo ese protocolo\n"
                "  - Banner Grabbing: Identifica servicio/versión\n"
                "  - Resolve Hostname: Resuelve IP a nombre\n\n"
                "🌐 VERSIÓN IP\n"
                "  - Dual: IPv4 + IPv6 (default)\n"
                "  - IPv4 Only / IPv6 Only: Forzar versión\n\n"
                "⚡ CONCURRENCIA / TIMEOUT\n"
                "  - Concurrencia: Conexiones simultáneas (TCP: 500, UDP: 100)\n"
                "  - Timeout: Segundos de espera por puerto\n\n"
                "🔍 ENRIQUECIMIENTO (Enrichment)\n"
                "  - Shodan/Censys: Busca info extra de IPs con puertos abiertos\n"
                "  - Requiere API keys (env vars o campos)\n\n"
                "💡 CONSEJOS\n"
                "  - Red local: timeout 1-2s, concurrencia alta\n"
                "  - Internet: timeout 3-5s, concurrencia media\n"
                "  - UDP es más lento (sin handshake, reintentos)\n"
                "  - Exporta resultados (JSON/CSV) para análisis\n"
            )
        else:
            return (
                "PORT SCANNER - QUICK GUIDE\n"
                "=========================\n\n"
                "🎯 TARGET\n"
                "  IP or hostname to scan (e.g., 192.168.1.1, example.com)\n\n"
                "🔌 TCP PORTS\n"
                "  - List: 22,80,443\n"
                "  - Range: 1-1000\n"
                "  - Top N: 'top 100' (most common)\n\n"
                "📡 UDP PORTS\n"
                "  Same as TCP. Common: 53 (DNS), 67/68 (DHCP),\n"
                "  123 (NTP), 161 (SNMP), 500 (IKE), 514 (Syslog)\n\n"
                "⚙️ OPTIONS\n"
                "  - TCP Only / UDP Only: Scan only that protocol\n"
                "  - Banner Grabbing: Identifies service/version\n"
                "  - Resolve Hostname: Resolves IP to hostname\n\n"
                "🌐 IP VERSION\n"
                "  - Dual: IPv4 + IPv6 (default)\n"
                "  - IPv4 Only / IPv6 Only: Force version\n\n"
                "⚡ CONCURRENCY / TIMEOUT\n"
                "  - Concurrency: Simultaneous connections (TCP: 500, UDP: 100)\n"
                "  - Timeout: Seconds to wait per port\n\n"
                "🔍 ENRICHMENT\n"
                "  - Shodan/Censys: Extra info for IPs with open ports\n"
                "  - Requires API keys (env vars or fields)\n\n"
                "💡 TIPS\n"
                "  - Local network: timeout 1-2s, high concurrency\n"
                "  - Internet: timeout 3-5s, medium concurrency\n"
                "  - UDP is slower (no handshake, retries)\n"
                "  - Export results (JSON/CSV) for analysis\n"
            )

    def _toggle(self):
        if self.content.winfo_ismapped():
            self.content.pack_forget()
            self.toggle_btn.configure(text="▶")
        else:
            self.content.pack(fill="both", expand=True, padx=5, pady=(0, 5))
            self.toggle_btn.configure(text="▼")

    def set_language(self, lang: str):
        self.lang = lang
        self.title_label.configure(text="📖 Ayuda" if lang == "es" else "📖 Help")
        self._build_content()


@dataclass
class PortRow:
    """Data for a port row."""
    port: int
    protocol: str
    state: str
    service: str
    banner: str
    response_time: float


class CollapsibleFrame(ctk.CTkFrame):
    """A frame that can be collapsed/expanded."""

    def __init__(self, master, title: str, **kwargs):
        super().__init__(master)
        self._collapsed = False
        self._title = title
        self._lang = "es"

        # Header
        self.header = ctk.CTkFrame(self, fg_color="transparent")
        self.header.pack(fill="x", padx=5, pady=5)

        self.toggle_btn = ctk.CTkButton(
            self.header,
            text="▼",
            width=30,
            command=self._toggle,
            font=ctk.CTkFont(size=12),
        )
        self.toggle_btn.pack(side="left", padx=(0, 5))

        self.title_label = ctk.CTkLabel(
            self.header,
            text=title,
            font=ctk.CTkFont(size=13, weight="bold"),
        )
        self.title_label.pack(side="left")

        # Content
        self.content = ctk.CTkFrame(self, fg_color="transparent")
        self.content.pack(fill="x", padx=5, pady=(0, 5))

    def _toggle(self) -> None:
        if self._collapsed:
            self.content.pack(fill="x", padx=5, pady=(0, 5))
            self.toggle_btn.configure(text="▼")
            self._collapsed = False
        else:
            self.content.pack_forget()
            self.toggle_btn.configure(text="▶")
            self._collapsed = True

    def add_widget(self, widget) -> None:
        widget.pack(fill="x", padx=5, pady=2, in_=self.content)

    def set_language(self, lang: str) -> None:
        """Update language for this widget."""
        self._lang = lang
        # Title is set externally, so we don't change it here
        # But subclasses can override this


class PortTable(ctk.CTkScrollableFrame):
    """Scrollable table for port results."""

    def __init__(self, master, **kwargs):
        super().__init__(master, **kwargs)
        self._rows = []
        self._header_labels = []
        self._lang = "es"
        self._setup_headers()

    def _setup_headers(self) -> None:
        self._default_headers = [
            ("Port", 60),
            ("Proto", 55),
            ("State", 80),
            ("Service", 140),
            ("Banner", 300),
            ("RTT (ms)", 80),
        ]
        self._es_headers = [
            ("Puerto", 60),
            ("Proto", 55),
            ("Estado", 80),
            ("Servicio", 140),
            ("Banner", 300),
            ("RTT (ms)", 80),
        ]
        self.header_frame = ctk.CTkFrame(self, fg_color=("gray85", "gray25"))
        self.header_frame.pack(fill="x", pady=(0, 2))

        headers = self._es_headers if self._lang == "es" else self._default_headers
        for i, (text, width) in enumerate(headers):
            label = ctk.CTkLabel(
                self.header_frame,
                text=text,
                font=ctk.CTkFont(size=11, weight="bold"),
                width=width,
                anchor="w",
            )
            label.grid(row=0, column=i, padx=5, pady=3, sticky="w")
            self._header_labels.append(label)

        # Configure grid weights
        for i, (_, width) in enumerate(headers):
            self.header_frame.grid_columnconfigure(i, weight=1, minsize=width)

    def set_language(self, lang: str) -> None:
        """Update table headers for language."""
        self._lang = lang
        headers = self._es_headers if lang == "es" else self._default_headers
        for i, (text, _) in enumerate(headers):
            if i < len(self._header_labels):
                self._header_labels[i].configure(text=text)
        # Note: Existing rows would need to be recreated to translate state column
        # This is handled by clearing and repopulating on language change in the app

    def _translate_state(self, state: str) -> str:
        """Translate port state to current language."""
        if self._lang == "es":
            translations = {
                "open": "ABIERTO",
                "closed": "CERRADO",
                "filtered": "FILTRADO",
                "error": "ERROR",
            }
        else:
            translations = {
                "open": "OPEN",
                "closed": "CLOSED",
                "filtered": "FILTERED",
                "error": "ERROR",
            }
        return translations.get(state.lower(), state.upper())

    def add_port(self, row: PortRow) -> None:
        """Add a port row to the table."""
        colors = {
            "open": ("#2ecc71", "#27ae60"),
            "closed": ("#e74c3c", "#c0392b"),
            "filtered": ("#f39c12", "#d68910"),
            "error": ("#e67e22", "#d35400"),
        }

        bg_color = ("gray90", "gray20") if len(self._rows) % 2 == 0 else ("gray85", "gray25")
        state_color = colors.get(row.state.lower(), ("white", "white"))

        frame = ctk.CTkFrame(self, fg_color=bg_color)
        frame.pack(fill="x", pady=1)

        # Port
        ctk.CTkLabel(frame, text=str(row.port), width=60, anchor="w").grid(row=0, column=0, padx=5, pady=3, sticky="w")
        # Protocol
        ctk.CTkLabel(frame, text=row.protocol.upper(), width=55, anchor="w").grid(row=0, column=1, padx=5, pady=3, sticky="w")
        # State (translated)
        state_label = ctk.CTkLabel(frame, text=self._translate_state(row.state), width=80, anchor="w")
        state_label.grid(row=0, column=2, padx=5, pady=3, sticky="w")
        state_label.configure(text_color=state_color[0])
        # Service
        ctk.CTkLabel(frame, text=row.service, width=140, anchor="w").grid(row=0, column=3, padx=5, pady=3, sticky="w")
        # Banner
        banner_text = row.banner[:80] + "..." if len(row.banner) > 80 else row.banner
        ctk.CTkLabel(frame, text=banner_text or "—", width=300, anchor="w", text_color=("gray40", "gray60")).grid(row=0, column=4, padx=5, pady=3, sticky="w")
        # RTT
        ctk.CTkLabel(frame, text=f"{row.response_time:.1f}", width=80, anchor="w").grid(row=0, column=5, padx=5, pady=3, sticky="w")

        self._rows.append(frame)

    def clear(self) -> None:
        """Clear all rows."""
        for frame in self._rows:
            frame.destroy()
        self._rows.clear()


class LogPanel(ctk.CTkFrame):
    """Collapsible log panel."""

    def __init__(self, master, **kwargs):
        super().__init__(master)
        self._lang = "es"
        self._init_ui()

    def _init_ui(self) -> None:
        title = "📋 Registro de Escaneo" if self._lang == "es" else "📋 Scan Log"
        self.log_frame = CollapsibleFrame(self, title)
        self.log_frame.pack(fill="both", expand=True)

        self.textbox = ctk.CTkTextbox(
            self.log_frame.content,
            height=150,
            font=ctk.CTkFont(family="Consolas", size=10),
        )
        self.textbox.pack(fill="both", expand=True, padx=5, pady=5)

    def log(self, message: str) -> None:
        """Add a log message."""
        self.textbox.insert("end", message + "\n")
        self.textbox.see("end")

    def clear(self) -> None:
        """Clear log."""
        self.textbox.delete("1.0", "end")

    def set_language(self, lang: str) -> None:
        """Update log panel title for language."""
        self._lang = lang
        title = "📋 Registro de Escaneo" if lang == "es" else "📋 Scan Log"
        self.log_frame.title_label.configure(text=title)


class StatusBar(ctk.CTkFrame):
    """Status bar at bottom."""

    def __init__(self, master, **kwargs):
        super().__init__(master, height=30)
        self.pack_propagate(False)
        self._lang = "es"
        self._init_ui()

    def _init_ui(self) -> None:
        initial_text = "Listo" if self._lang == "es" else "Ready"
        self.status_label = ctk.CTkLabel(self, text=initial_text, anchor="w")
        self.status_label.pack(side="left", padx=10, pady=5)

        self.progress = ctk.CTkProgressBar(self, width=200)
        self.progress.pack(side="right", padx=10, pady=5)
        self.progress.set(0)

    def set_status(self, text: str) -> None:
        self.status_label.configure(text=text)

    def set_progress(self, value: float) -> None:
        self.progress.set(value)

    def set_language(self, lang: str) -> None:
        """Update status bar for language (only initial text if status is default)."""
        self._lang = lang
        # Only update if showing default ready text
        current = self.status_label.cget("text")
        if current in ("Ready", "Listo"):
            new_text = "Listo" if lang == "es" else "Ready"
            self.status_label.configure(text=new_text)
