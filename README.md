# Port Scanner

Fast asynchronous TCP port scanner with a beautiful Rich TUI (Textual User Interface). Built for security reconnaissance and network administration.

![Python](https://img.shields.io/badge/python-3.8+-blue.svg)
![License](https://img.shields.io/badge/license-MIT-green.svg)

## Features

- **Fast async scanning** - Scans thousands of ports in seconds using `asyncio`
- **Rich TUI** - Live progress bar + real-time results table with colors
- **Dark/Light themes** - Easy on the eyes, works in any terminal
- **Banner grabbing** - Identifies services (HTTP, SSH, FTP, Redis, etc.)
- **Flexible port selection** - Ranges, top-N common ports, or full 1-65535
- **Export results** - JSON and CSV output for further analysis
- **Zero heavy deps** - Only `rich` as runtime dependency

## Installation

```bash
# Using pip (from source)
git clone https://github.com/tu-usuario/portscanner.git
cd portscanner
pip install -e .

# Or with pipx (recommended for CLI tools)
pipx install git+https://github.com/tu-usuario/portscanner.git

# Development install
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
| `-c, --concurrency` | Max concurrent connections | 500 |
| `-t, --timeout` | Connection timeout (seconds) | 2.0 |
| `--no-banners` | Disable banner grabbing | false |
| `--no-resolve` | Disable hostname resolution | false |
| `--show-filtered` | Show filtered ports | false |
| `--show-closed` | Show closed ports | false |
| `--light` | Use light theme | false |
| `--no-tui` | Disable TUI | false |

## Performance Tips

- **High concurrency** (`-c 2000+`) for fast LAN scans
- **Lower timeout** (`-t 1.0`) for responsive networks
- **Disable banners** (`--no-banners`) for maximum speed
- **Use `--top N`** instead of full range for quick recon

## Requirements

- Python 3.8+
- `rich` (installed automatically)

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