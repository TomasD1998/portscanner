"""Tests for port scanner."""
import asyncio
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from portscanner.banner import _clean_banner, grab_banner
from portscanner.export import export_csv, export_json
from portscanner.models import Host, Port, PortState, ScanResult
from portscanner.scanner import scan_host
from portscanner.services import PORT_SERVICES, get_common_ports, get_service_name


class TestModels:
    def test_port_creation(self):
        port = Port(number=80, service="http", state=PortState.OPEN, banner="Apache")
        assert port.number == 80
        assert port.service == "http"
        assert port.state == PortState.OPEN
        assert port.banner == "Apache"

    def test_port_ordering(self):
        p1 = Port(number=80)
        p2 = Port(number=443)
        assert p1 < p2

    def test_host_open_ports(self):
        host = Host(address="1.2.3.4", ports=[
            Port(number=22, state=PortState.OPEN),
            Port(number=80, state=PortState.CLOSED),
            Port(number=443, state=PortState.OPEN),
        ])
        assert len(host.open_ports) == 2
        assert {p.number for p in host.open_ports} == {22, 443}

    def test_scan_result_aggregation(self):
        result = ScanResult()
        host1 = Host(address="1.1.1.1", ports=[Port(number=80, state=PortState.OPEN)])
        host2 = Host(address="2.2.2.2", ports=[
            Port(number=22, state=PortState.OPEN),
            Port(number=443, state=PortState.OPEN),
        ])
        result.add_host(host1)
        result.add_host(host2)
        assert result.total_ports_scanned == 3
        assert result.total_open_ports == 3


class TestServices:
    def test_get_service_name_known(self):
        assert get_service_name(22) == "ssh"
        assert get_service_name(80) == "http"
        assert get_service_name(443) == "https"

    def test_get_service_name_unknown(self):
        # 9999 is in PORT_SERVICES as "abyss", use a truly unknown port
        assert get_service_name(99999) == ""

    def test_get_common_ports(self):
        ports = get_common_ports(10)
        assert len(ports) == 10
        assert 22 in ports
        assert 80 in ports
        # 443 is not in top 10, check top 20
        ports20 = get_common_ports(20)
        assert 443 in ports20

    def test_port_services_dict_not_empty(self):
        assert len(PORT_SERVICES) > 100


class TestBanner:
    def test_clean_banner_basic(self):
        raw = "  Hello\r\nWorld\t\t!  "
        assert _clean_banner(raw) == "Hello World !"

    def test_clean_banner_control_chars(self):
        raw = "Test\x00\x01\x02String"
        assert _clean_banner(raw) == "TestString"

    def test_clean_banner_truncation(self):
        long = "A" * 250
        cleaned = _clean_banner(long)
        assert len(cleaned) == 200
        assert cleaned.endswith("...")

    @pytest.mark.asyncio
    async def test_grab_banner_timeout(self):
        with patch("asyncio.open_connection", side_effect=asyncio.TimeoutError):
            result = await grab_banner("1.2.3.4", 80, timeout=0.01)
            assert result == ""

    @pytest.mark.asyncio
    async def test_grab_banner_connection_refused(self):
        with patch("asyncio.open_connection", side_effect=ConnectionRefusedError):
            result = await grab_banner("1.2.3.4", 80, timeout=0.01)
            assert result == ""


class TestScanner:
    @pytest.mark.asyncio
    async def test_scan_host_open_port(self):
        mock_reader = AsyncMock()
        mock_writer = MagicMock()
        mock_writer.close = MagicMock()
        mock_writer.wait_closed = AsyncMock()

        with patch("asyncio.open_connection", return_value=(mock_reader, mock_writer)):
            with patch("portscanner.scanner.grab_banner", return_value="Test Banner"):
                hosts = await scan_host("127.0.0.1", [80], concurrency=10, timeout=1.0)

        assert len(hosts) == 1
        host = hosts[0]
        assert len(host.ports) == 1
        port = host.ports[0]
        assert port.number == 80
        assert port.state == PortState.OPEN
        assert port.banner == "Test Banner"

    @pytest.mark.asyncio
    async def test_scan_host_closed_port(self):
        with patch("asyncio.open_connection", side_effect=ConnectionRefusedError):
            hosts = await scan_host("127.0.0.1", [80], concurrency=10, timeout=1.0)

        assert len(hosts) == 1
        assert hosts[0].ports[0].state == PortState.CLOSED

    @pytest.mark.asyncio
    async def test_scan_host_filtered_port(self):
        with patch("asyncio.open_connection", side_effect=asyncio.TimeoutError):
            hosts = await scan_host("127.0.0.1", [80], concurrency=10, timeout=0.01)

        assert len(hosts) == 1
        assert hosts[0].ports[0].state == PortState.FILTERED

    @pytest.mark.asyncio
    async def test_scan_multiple_ports(self):
        async def mock_connect(target, port):
            if port == 22:
                mock_reader = AsyncMock()
                mock_writer = MagicMock()
                mock_writer.close = MagicMock()
                mock_writer.wait_closed = AsyncMock()
                return mock_reader, mock_writer
            raise ConnectionRefusedError

        with patch("asyncio.open_connection", side_effect=mock_connect):
            with patch("portscanner.scanner.grab_banner", return_value="SSH Banner"):
                hosts = await scan_host("127.0.0.1", [22, 80, 443], concurrency=10, timeout=1.0)

        assert len(hosts) == 1
        host = hosts[0]
        states = {p.number: p.state for p in host.ports}
        assert states[22] == PortState.OPEN
        assert states[80] == PortState.CLOSED
        assert states[443] == PortState.CLOSED


class TestExport:
    def test_export_json(self, tmp_path):
        result = ScanResult()
        host = Host(address="1.2.3.4", ports=[
            Port(number=22, state=PortState.OPEN, service="ssh", banner="SSH-2.0"),
            Port(number=80, state=PortState.CLOSED, service="http"),
        ])
        result.add_host(host)

        output = tmp_path / "test.json"
        export_json(result, output)

        import json
        with open(output) as f:
            data = json.load(f)

        assert data["scan_info"]["total_ports_scanned"] == 2
        assert data["scan_info"]["total_open_ports"] == 1
        assert len(data["hosts"]) == 1
        assert data["hosts"][0]["address"] == "1.2.3.4"

    def test_export_csv(self, tmp_path):
        result = ScanResult()
        host = Host(address="1.2.3.4", ports=[
            Port(number=22, state=PortState.OPEN, service="ssh", banner="SSH-2.0"),
            Port(number=80, state=PortState.CLOSED, service="http"),
        ])
        result.add_host(host)

        output = tmp_path / "test.csv"
        export_csv(result, output)

        import csv
        with open(output) as f:
            reader = csv.DictReader(f)
            rows = list(reader)

        assert len(rows) == 2
        assert rows[0]["port"] == "22"
        assert rows[0]["state"] == "open"
        assert rows[0]["service"] == "ssh"
        assert rows[1]["port"] == "80"
        assert rows[1]["state"] == "closed"
