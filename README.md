# Port Scanner

Fast asynchronous TCP/UDP port scanner with a beautiful Rich TUI (Textual User Interface) and a modern CustomTkinter GUI. Built for security reconnaissance and network administration.

![Python](https://img.shields.io/badge/python-3.8+-blue.svg)
![License](https://img.shields.io/badge/license-MIT-green.svg)

## Features

- **Fast async scanning** - Scans thousands of ports in seconds using `asyncio`
- **Rich TUI** - Live progress bar + real-time results table with colors
- **Modern GUI** - CustomTkinter desktop app with full feature parity
- **Dark/Light themes** - Easy on the eyes, works in any terminal or desktop
- **Banner grabbing** - Identifies services (HTTP, SSH, FTP, Redis, etc.)
- **Flexible port selection** - Ranges, top-N common ports, or full 1-65535
- **TCP & UDP scanning** - Service-specific UDP payloads for accurate detection
- **Shodan/Censys enrichment** - Enrich results with threat intelligence
- **Export results** - JSON and CSV output for further analysis
- **Zero heavy deps** - Only `rich` as runtime dependency (GUI optional)

## Installation

```bash
# Using pip (from source) - CLI only
git clone https://github.com/tu-usuario/portscanner.git
cd portscanner
pip install -e .

# With GUI support (CustomTkinter)
pip install -e ".[gui]"

# Or with pipx (recommended for CLI tools)
pipx install git+https://github.com/tu-usuario/portscanner.git

# Development install (includes test/lint tools)
pip install -e ".[dev]"
```

## Usage

```bash
# Basic scan (top 1000 ports)
portscanner 192.168.1.1

# Scan specific ports
portscanner 192.168.1.1 -p 22,80,443,8080

# Scan port range
portscanner 192.168.1.1 -p 1-1000

# Top N most common ports
portscanner 192.168.1.1 --top 100

# Scan all 65535 ports
portscanner 192.168.1.1 --all

# Adjust concurrency & timeout
portscanner 192.168.1.1 -c 1000 -t 3.0

# Disable banner grabbing (faster)
portscanner 192.168.1.1 --no-banners

# Show filtered/closed ports
portscanner 192.168.1.1 --show-filtered --show-closed

# Light theme
portscanner 192.168.1.1 --light

# Simple output (no TUI)
portscanner 192.168.1.1 --no-tui

# Export results
portscanner 192.168.1.1 -o results.json
portscanner 192.168.1.1 -o results.csv --format csv
```

## GUI Usage

The GUI provides a full-featured desktop application with the same capabilities as the CLI.

```bash
# Launch GUI (requires [gui] extra)
portscanner-gui

# Or from source
python -m portscanner.gui_main
```

**GUI Features:**
- Visual configuration panel with tooltips (Spanish/English)
- Live results table with color-coded port states
- Collapsible help panel with quick reference
- Real-time scan log
- Progress bar with task breakdown (TCP/UDP/Enrichment)
- Export to JSON/CSV with one click
- Dark/Light theme support
- Multi-language support (ES/EN)

The GUI supports all CLI options: TCP/UDP port selection, banner grabbing, hostname resolution, IP version selection, concurrency/timeout tuning, and Shodan/Censys enrichment.

## Examples

### Quick reconnaissance scan
```bash
portscanner example.com --top 200 -o recon.json
```

### Full port scan with high concurrency
```bash
portscanner 10.0.0.1 --all -c 2000 -t 5.0 -o full_scan.json
```

### Service enumeration on specific ports
```bash
portscanner 192.168.1.10 -p 21,22,23,25,53,80,110,143,443,993,995,3306,5432
```

### UDP scanning (DNS, NTP, SNMP, DHCP)
```bash
portscanner 192.168.1.1 -u --udp-top 50
```

### Full TCP+UDP scan with enrichment
```bash
portscanner 10.0.0.1 --all -u --enrich both --shodan-key YOUR_KEY -o full.json
```

### Launch the desktop GUI
```bash
portscanner-gui
```

## Output

### TUI (default)
```
┌Progress────────────────────────────────────────────┐
│ Scanning 192.168.1.1        ████████░░░░░░░░░ 45% │
└────────────────────────────────────────────────────┘
┌Results─────────────────────────────────────────────┐
│ Port  State    Service       Banner                │
│   22  OPEN     ssh           SSH-2.0-OpenSSH_8.9  │
│   80  OPEN     http          Apache/2.4.52        │
│  443  OPEN     https         nginx/1.18.0         │
│ 3306  OPEN     mysql         8.0.33-0ubuntu0.20.04│
└────────────────────────────────────────────────────┘
```

### Simple output (`--no-tui`)
```
Scan results for 192.168.1.1
Scanned 1000 ports in 2.34s

PORT    STATE      SERVICE              BANNER
   22  open       ssh                  SSH-2.0-OpenSSH_8.9
   80  open       http                 Apache/2.4.52
  443  open       https                nginx/1.18.0
 3306  open       mysql                8.0.33-0ubuntu0.20.04
```

### JSON Export
```json
{
  "scan_info": {
    "start_time": "2024-01-15T10:30:00.000000",
    "end_time": "2024-01-15T10:30:02.340000",
    "duration_seconds": 2.34,
    "total_hosts": 1,
    "total_ports_scanned": 1000,
    "total_open_ports": 4
  },
  "hosts": [
    {
      "address": "192.168.1.1",
      "hostname": "router.local",
      "scan_start": "2024-01-15T10:30:00.000000",
      "scan_end": "2024-01-15T10:30:02.340000",
      "duration_seconds": 2.34,
      "ports": [
        {
          "port": 22,
          "protocol": "tcp",
          "state": "open",
          "service": "ssh",
          "banner": "SSH-2.0-OpenSSH_8.9",
          "response_time_ms": 12.5
        }
      ]
    }
  ]
}
```

## Configuration

| Option | Description | Default |
|--------|-------------|---------|
| `-p, --ports` | Port range (e.g., 1-1000, 22,80,443) | top 1000 |
| `--top N` | Scan top N most common ports | 1000 |
| `--all` | Scan all 65535 ports | false |
| `-c, --concurrency` | Max concurrent TCP connections | 500 |
| `-t, --timeout` | TCP connection timeout (seconds) | 2.0 |
| `--no-banners` | Disable banner grabbing | false |
| `--no-resolve` | Disable hostname resolution | false |
| `-4, --ipv4` | Scan IPv4 only | false |
| `-6, --ipv6` | Scan IPv6 only | false |
| `-u, --udp` | Enable UDP scanning | false |
| `--udp-ports` | UDP port range | — |
| `--udp-top N` | Top N common UDP ports | 100 |
| `--udp-only` | Scan UDP only (skip TCP) | false |
| `--udp-concurrency` | Max concurrent UDP connections | 100 |
| `--udp-timeout` | UDP timeout (seconds) | 3.0 |
| `--udp-retries` | UDP retries for filtered ports | 2 |
| `--enrich` | Enrich with Shodan/Censys (shodan, censys, both) | — |
| `--shodan-key` | Shodan API key | env var |
| `--censys-id` | Censys API ID | env var |
| `--censys-secret` | Censys API secret | env var |
| `--show-filtered` | Show filtered ports in output | false |
| `--show-closed` | Show closed ports in output | false |
| `--light` | Use light theme (TUI/GUI) | false |
| `--no-tui` | Disable TUI, use simple output | false |
| `-o, --output` | Output file path | — |
| `--format` | Output format: json or csv | json |

## Performance Tips

- **High concurrency** (`-c 2000+`) for fast LAN scans
- **Lower timeout** (`-t 1.0`) for responsive networks
- **Disable banners** (`--no-banners`) for maximum speed
- **Use `--top N`** instead of full range for quick recon
- **UDP scans are slower** — use lower concurrency (`--udp-concurrency 100`) and higher timeout (`--udp-timeout 3.0`)
- **GUI** — Ideal for interactive exploration; CLI better for automation/scripts

## Requirements

- Python 3.8+
- `rich` (installed automatically)
- `customtkinter>=5.2` (optional, for GUI: `pip install -e ".[gui]"`)

## Development

```bash
# Install dev dependencies
pip install -e ".[dev]"

# Run tests
pytest

# Lint
ruff check src tests

# Type check
mypy src
```

## License

MIT License - see [LICENSE](LICENSE) for details.

## Disclaimer

This tool is for authorized network testing and administration only. Only scan networks you own or have explicit permission to test. Unauthorized port scanning may violate laws and terms of service.