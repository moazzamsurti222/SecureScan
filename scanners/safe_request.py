import ipaddress
import socket
from urllib.parse import urlparse, urljoin

import requests


def validate_public_url(url):
    try:
        parsed = urlparse(url)

        if parsed.scheme.lower() not in ("http", "https"):
            return False, "Only HTTP and HTTPS URLs are allowed."

        if not parsed.hostname:
            return False, "Invalid website URL."

        if parsed.username or parsed.password:
            return False, "URLs containing login credentials are not allowed."

        if parsed.port and parsed.port not in (80, 443):
            return False, "Only ports 80 and 443 are allowed."

        hostname = parsed.hostname.lower()

        if hostname == "localhost" or hostname.endswith(".localhost"):
            return False, "Localhost addresses are not allowed."

        addresses = socket.getaddrinfo(
            hostname,
            parsed.port or (443 if parsed.scheme == "https" else 80),
            type=socket.SOCK_STREAM
        )

        if not addresses:
            return False, "Website address could not be resolved."

        for address in addresses:
            ip = ipaddress.ip_address(address[4][0])

            if not ip.is_global:
                return False, "Private or non-public IP addresses are not allowed."

        return True, ""

    except (ValueError, socket.gaierror, OSError):
        return False, "Invalid URL or website address could not be reached."


def safe_get(url, timeout=10, max_redirects=5):
    current_url = url

    for redirect_count in range(max_redirects + 1):
        is_valid, error_message = validate_public_url(current_url)

        if not is_valid:
            raise ValueError(error_message)

        response = requests.get(
            current_url,
            timeout=timeout,
            allow_redirects=False
        )

        if response.status_code not in (301, 302, 303, 307, 308):
            return response

        location = response.headers.get("Location")

        if not location:
            return response

        if redirect_count == max_redirects:
            raise requests.exceptions.TooManyRedirects(
                "Too many redirects."
            )

        current_url = urljoin(current_url, location)

    raise requests.exceptions.TooManyRedirects("Too many redirects.")