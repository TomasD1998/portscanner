"""Banner grabbing for common protocols."""
import asyncio
import re
import ssl

# Ports that typically use SSL/TLS
SSL_PORTS = {
    443, 465, 993, 995, 2083, 2087, 2096, 2376, 2484,
    3269, 5986, 6443, 8243, 8443, 8531, 9443, 9993, 10443,
}

# Protocol-specific banner requests
BANNER_REQUESTS = {
    21: b"USER anonymous\r\n",
    22: b"",
    23: b"\r\n",
    25: b"EHLO example.com\r\n",
    53: b"",
    80: b"HEAD / HTTP/1.0\r\n\r\n",
    110: b"USER test\r\n",
    111: b"",
    135: b"",
    139: b"",
    143: b"a001 CAPABILITY\r\n",
    443: b"",
    445: b"",
    465: b"",
    587: b"EHLO example.com\r\n",
    631: b"GET / HTTP/1.0\r\n\r\n",
    993: b"",
    995: b"",
    1080: b"",
    1433: b"",
    1521: b"",
    1723: b"",
    2049: b"",
    2082: b"HEAD / HTTP/1.0\r\n\r\n",
    2083: b"",
    2086: b"HEAD / HTTP/1.0\r\n\r\n",
    2087: b"",
    2095: b"HEAD / HTTP/1.0\r\n\r\n",
    2096: b"",
    2121: b"USER anonymous\r\n",
    2222: b"",
    2375: b"GET /version HTTP/1.0\r\n\r\n",
    2376: b"",
    2483: b"",
    2484: b"",
    2525: b"EHLO example.com\r\n",
    2717: b"",
    2809: b"",
    3000: b"HEAD / HTTP/1.0\r\n\r\n",
    3128: b"HEAD / HTTP/1.0\r\n\r\n",
    3268: b"",
    3269: b"",
    3306: b"",
    3389: b"",
    3690: b"",
    4000: b"",
    4045: b"",
    4190: b"",
    4321: b"",
    4343: b"",
    4443: b"",
    4444: b"",
    4500: b"",
    4567: b"",
    4662: b"",
    4848: b"HEAD / HTTP/1.0\r\n\r\n",
    5000: b"HEAD / HTTP/1.0\r\n\r\n",
    5001: b"HEAD / HTTP/1.0\r\n\r\n",
    5050: b"",
    5060: b"",
    5061: b"",
    5100: b"",
    5190: b"",
    5222: b"",
    5223: b"",
    5353: b"",
    5355: b"",
    5432: b"",
    5445: b"",
    5500: b"HEAD / HTTP/1.0\r\n\r\n",
    5555: b"",
    5631: b"",
    5632: b"",
    5666: b"",
    5672: b"",
    5679: b"",
    5800: b"HEAD / HTTP/1.0\r\n\r\n",
    5801: b"HEAD / HTTP/1.0\r\n\r\n",
    5802: b"HEAD / HTTP/1.0\r\n\r\n",
    5900: b"",
    5901: b"",
    5902: b"",
    5984: b"HEAD / HTTP/1.0\r\n\r\n",
    5985: b"",
    5986: b"",
    6000: b"",
    6379: b"INFO\r\n",
    6443: b"",
    6543: b"",
    6566: b"",
    6666: b"",
    6667: b"",
    6668: b"",
    6669: b"",
    6697: b"",
    6881: b"",
    6882: b"",
    6883: b"",
    6884: b"",
    6885: b"",
    6886: b"",
    6887: b"",
    6888: b"",
    6889: b"",
    6969: b"",
    7000: b"",
    7070: b"HEAD / HTTP/1.0\r\n\r\n",
    7100: b"",
    7200: b"",
    7396: b"",
    7443: b"",
    7474: b"HEAD / HTTP/1.0\r\n\r\n",
    7547: b"",
    7777: b"",
    7778: b"",
    7800: b"",
    7937: b"",
    7938: b"",
    8000: b"HEAD / HTTP/1.0\r\n\r\n",
    8008: b"HEAD / HTTP/1.0\r\n\r\n",
    8009: b"",
    8010: b"HEAD / HTTP/1.0\r\n\r\n",
    8080: b"HEAD / HTTP/1.0\r\n\r\n",
    8081: b"HEAD / HTTP/1.0\r\n\r\n",
    8082: b"HEAD / HTTP/1.0\r\n\r\n",
    8083: b"HEAD / HTTP/1.0\r\n\r\n",
    8084: b"HEAD / HTTP/1.0\r\n\r\n",
    8085: b"HEAD / HTTP/1.0\r\n\r\n",
    8086: b"HEAD / HTTP/1.0\r\n\r\n",
    8087: b"HEAD / HTTP/1.0\r\n\r\n",
    8088: b"HEAD / HTTP/1.0\r\n\r\n",
    8089: b"HEAD / HTTP/1.0\r\n\r\n",
    8090: b"HEAD / HTTP/1.0\r\n\r\n",
    8140: b"",
    8181: b"HEAD / HTTP/1.0\r\n\r\n",
    8200: b"HEAD / HTTP/1.0\r\n\r\n",
    8222: b"HEAD / HTTP/1.0\r\n\r\n",
    8243: b"",
    8300: b"",
    8301: b"",
    8302: b"",
    8333: b"",
    8400: b"",
    8443: b"HEAD / HTTP/1.0\r\n\r\n",
    8500: b"HEAD / HTTP/1.0\r\n\r\n",
    8530: b"HEAD / HTTP/1.0\r\n\r\n",
    8531: b"",
    8880: b"HEAD / HTTP/1.0\r\n\r\n",
    8888: b"HEAD / HTTP/1.0\r\n\r\n",
    8983: b"HEAD / HTTP/1.0\r\n\r\n",
    9000: b"HEAD / HTTP/1.0\r\n\r\n",
    9001: b"",
    9043: b"",
    9080: b"HEAD / HTTP/1.0\r\n\r\n",
    9090: b"HEAD / HTTP/1.0\r\n\r\n",
    9091: b"HEAD / HTTP/1.0\r\n\r\n",
    9092: b"",
    9100: b"",
    9200: b"HEAD / HTTP/1.0\r\n\r\n",
    9292: b"",
    9300: b"HEAD / HTTP/1.0\r\n\r\n",
    9418: b"",
    9443: b"HEAD / HTTP/1.0\r\n\r\n",
    9500: b"HEAD / HTTP/1.0\r\n\r\n",
    9600: b"HEAD / HTTP/1.0\r\n\r\n",
    9876: b"",
    9990: b"HEAD / HTTP/1.0\r\n\r\n",
    9993: b"HEAD / HTTP/1.0\r\n\r\n",
    9999: b"",
    10000: b"HEAD / HTTP/1.0\r\n\r\n",
    10001: b"",
    10050: b"",
    10051: b"",
    10080: b"",
    10443: b"HEAD / HTTP/1.0\r\n\r\n",
    11211: b"stats\r\n",
    11371: b"",
    12345: b"",
    13720: b"",
    13721: b"",
    13782: b"",
    13783: b"",
    15672: b"HEAD / HTTP/1.0\r\n\r\n",
    16992: b"HEAD / HTTP/1.0\r\n\r\n",
    16993: b"HEAD / HTTP/1.0\r\n\r\n",
    17185: b"",
    17500: b"HEAD / HTTP/1.0\r\n\r\n",
    18080: b"HEAD / HTTP/1.0\r\n\r\n",
    18083: b"HEAD / HTTP/1.0\r\n\r\n",
    1883: b"",
    1884: b"",
    20000: b"",
    27017: b"",
    27018: b"",
    27019: b"",
    28017: b"HEAD / HTTP/1.0\r\n\r\n",
    30000: b"",
    33060: b"",
    50000: b"",
    50030: b"HEAD / HTTP/1.0\r\n\r\n",
    50060: b"HEAD / HTTP/1.0\r\n\r\n",
    50070: b"HEAD / HTTP/1.0\r\n\r\n",
    50075: b"HEAD / HTTP/1.0\r\n\r\n",
    50090: b"HEAD / HTTP/1.0\r\n\r\n",
    50470: b"HEAD / HTTP/1.0\r\n\r\n",
}


async def grab_banner(
    host: str,
    port: int,
    timeout: float = 2.0,
    use_ssl: bool = False,
) -> str:
    """
    Attempt to grab a banner from an open port.

    Args:
        host: Target host address
        port: Target port
        timeout: Connection timeout in seconds
        use_ssl: Whether to use SSL/TLS

    Returns:
        Banner string (truncated) or empty string
    """
    request = BANNER_REQUESTS.get(port, b"")

    try:
        if use_ssl or port in SSL_PORTS:
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE

            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port, ssl=context),
                timeout=timeout,
            )
        else:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port),
                timeout=timeout,
            )

        if request:
            writer.write(request)
            await writer.drain()

        # Read response
        data = await asyncio.wait_for(reader.read(1024), timeout=timeout)
        writer.close()
        await writer.wait_closed()

        return _clean_banner(data.decode("utf-8", errors="ignore"))

    except (asyncio.TimeoutError, ConnectionError, OSError, ssl.SSLError):
        return ""
    except Exception:
        return ""


def _clean_banner(raw: str) -> str:
    """Clean and truncate banner text."""
    # Remove control characters except newlines/tabs
    cleaned = re.sub(r"[\x00-\x08\x0b-\x0c\x0e-\x1f\x7f]", "", raw)
    # Normalize whitespace
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    # Truncate
    if len(cleaned) > 200:
        cleaned = cleaned[:197] + "..."
    return cleaned


async def grab_http_banner(host: str, port: int, timeout: float = 3.0) -> str:
    """Grab HTTP server banner specifically."""
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port),
            timeout=timeout,
        )
        writer.write(b"HEAD / HTTP/1.0\r\nHost: " + host.encode() + b"\r\n\r\n")
        await writer.drain()

        data = await asyncio.wait_for(reader.read(2048), timeout=timeout)
        writer.close()
        await writer.wait_closed()

        response = data.decode("utf-8", errors="ignore")
        # Extract Server header
        for line in response.split("\n"):
            if line.lower().startswith("server:"):
                return line.split(":", 1)[1].strip()
        return _clean_banner(response)

    except Exception:
        return ""
