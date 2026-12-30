"""Shodan and Censys API enrichment for scan results."""
import asyncio
import os
from dataclasses import dataclass, field
from typing import Optional

import aiohttp


@dataclass
class EnrichmentData:
    """Enriched data from external APIs."""
    source: str  # "shodan" or "censys"
    ip: str
    hostname: str = ""
    country: str = ""
    city: str = ""
    org: str = ""
    isp: str = ""
    asn: str = ""
    ports: list[int] = field(default_factory=list)
    vulns: list[str] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    last_update: str = ""
    raw: dict = field(default_factory=dict)


class ShodanClient:
    """Async Shodan API client."""

    BASE_URL = "https://api.shodan.io"

    def __init__(self, api_key: str, session: Optional[aiohttp.ClientSession] = None):
        self.api_key = api_key
        self._session = session
        self._own_session = session is None

    async def __aenter__(self):
        if self._own_session:
            self._session = aiohttp.ClientSession()
        return self

    async def __aexit__(self, *args):
        if self._own_session and self._session:
            await self._session.close()

    async def host(self, ip: str) -> Optional[EnrichmentData]:
        """Get host information from Shodan."""
        url = f"{self.BASE_URL}/shodan/host/{ip}"
        params = {"key": self.api_key}

        try:
            async with self._session.get(url, params=params) as resp:
                if resp.status == 404:
                    return None
                if resp.status != 200:
                    return None
                data = await resp.json()
        except Exception:
            return None

        return self._parse_host(data)

    def _parse_host(self, data: dict) -> EnrichmentData:
        return EnrichmentData(
            source="shodan",
            ip=data.get("ip_str", ""),
            hostname=data.get("hostnames", [""])[0] if data.get("hostnames") else "",
            country=data.get("country_name", ""),
            city=data.get("city", ""),
            org=data.get("org", ""),
            isp=data.get("isp", ""),
            asn=str(data.get("asn", "")),
            ports=data.get("ports", []),
            vulns=list(data.get("vulns", {}).keys()) if data.get("vulns") else [],
            tags=data.get("tags", []),
            last_update=data.get("last_update", ""),
            raw=data,
        )


class CensysClient:
    """Async Censys API client (Search API v2)."""

    BASE_URL = "https://search.censys.io/api/v2"

    def __init__(
        self,
        api_id: str,
        api_secret: str,
        session: Optional[aiohttp.ClientSession] = None,
    ):
        self.api_id = api_id
        self.api_secret = api_secret
        self._session = session
        self._own_session = session is None

    async def __aenter__(self):
        if self._own_session:
            self._session = aiohttp.ClientSession()
        return self

    async def __aexit__(self, *args):
        if self._own_session and self._session:
            await self._session.close()

    def _auth(self) -> aiohttp.BasicAuth:
        return aiohttp.BasicAuth(self.api_id, self.api_secret)

    async def host(self, ip: str) -> Optional[EnrichmentData]:
        """Get host information from Censys."""
        url = f"{self.BASE_URL}/hosts/{ip}"

        try:
            async with self._session.get(url, auth=self._auth()) as resp:
                if resp.status == 404:
                    return None
                if resp.status != 200:
                    return None
                data = await resp.json()
        except Exception:
            return None

        return self._parse_host(data.get("result", {}))

    def _parse_host(self, data: dict) -> EnrichmentData:
        location = data.get("location", {})
        autonomous_system = data.get("autonomous_system", {})
        services = data.get("services", [])

        ports = [s.get("port") for s in services if s.get("port")]

        dns_names = data.get("dns", {}).get("names", [])
        hostname = dns_names[0] if dns_names else ""
        return EnrichmentData(
            source="censys",
            ip=data.get("ip", ""),
            hostname=hostname,
            country=location.get("country", ""),
            city=location.get("city", ""),
            org=autonomous_system.get("name", ""),
            isp=autonomous_system.get("name", ""),
            asn=str(autonomous_system.get("asn", "")),
            ports=ports,
            vulns=[],  # Censys vulns need separate query
            tags=data.get("labels", []),
            last_update=data.get("updated_at", ""),
            raw=data,
        )


async def enrich_hosts(
    hosts: list,
    shodan_key: Optional[str] = None,
    censys_id: Optional[str] = None,
    censys_secret: Optional[str] = None,
) -> list:
    """
    Enrich a list of hosts with Shodan and/or Censys data.

    Args:
        hosts: List of Host objects from scan
        shodan_key: Shodan API key
        censys_id: Censys API ID
        censys_secret: Censys API secret

    Returns:
        List of (host, enrichment_data) tuples
    """
    # Collect unique IPs with open ports
    ips_to_enrich = set()
    for host in hosts:
        for port in host.ports:
            if port.state.value == "open":
                ips_to_enrich.add(host.address)

    if not ips_to_enrich:
        return [(h, None) for h in hosts]

    results = {}

    async with aiohttp.ClientSession() as session:
        # Shodan enrichment
        if shodan_key:
            async with ShodanClient(shodan_key, session) as client:
                tasks = [client.host(ip) for ip in ips_to_enrich]
                shodan_results = await asyncio.gather(*tasks, return_exceptions=True)
                for ip, result in zip(ips_to_enrich, shodan_results):
                    if isinstance(result, EnrichmentData):
                        results.setdefault(ip, []).append(result)

        # Censys enrichment
        if censys_id and censys_secret:
            async with CensysClient(censys_id, censys_secret, session) as client:
                tasks = [client.host(ip) for ip in ips_to_enrich]
                censys_results = await asyncio.gather(*tasks, return_exceptions=True)
                for ip, result in zip(ips_to_enrich, censys_results):
                    if isinstance(result, EnrichmentData):
                        results.setdefault(ip, []).append(result)

    # Attach enrichment to hosts
    enriched = []
    for host in hosts:
        enrichment_list = results.get(host.address, [])
        enriched.append((host, enrichment_list))

    return enriched


def get_shodan_key() -> Optional[str]:
    """Get Shodan API key from environment."""
    return os.getenv("SHODAN_API_KEY")


def get_censys_credentials() -> tuple[Optional[str], Optional[str]]:
    """Get Censys API credentials from environment."""
    return os.getenv("CENSYS_API_ID"), os.getenv("CENSYS_API_SECRET")
