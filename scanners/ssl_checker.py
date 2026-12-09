
import certifi
import ssl
import socket
from datetime import datetime, timezone
from urllib.parse import urlparse


def check_ssl(url):

    result = {
        "name": "SSL Certificate",
        "status": "Unknown",
        "issuer": "Unknown",
        "expiry": "Unknown",
        "days_remaining": None,
        "message": "",
        "recommendation": ""
    }

    try:
        hostname = urlparse(url).hostname

        if not hostname:
            raise ValueError("Invalid website URL")

        context = ssl.create_default_context(
            cafile=certifi.where()
        )

        with socket.create_connection(
            (hostname, 443), timeout=10
        ) as connection:

            with context.wrap_socket(
                connection,
                server_hostname=hostname
            ) as secure_socket:

                certificate = secure_socket.getpeercert()

        expiry_string = certificate["notAfter"]

        expiry_date = datetime.strptime(
            expiry_string,
            "%b %d %H:%M:%S %Y %Z"
        ).replace(tzinfo=timezone.utc)

        current_date = datetime.now(timezone.utc)

        days_remaining = (
            expiry_date - current_date
        ).days

        issuer_parts = certificate.get("issuer", [])

        issuer = ", ".join(
            value
            for group in issuer_parts
            for key, value in group
            if key == "organizationName"
        )

        result["issuer"] = issuer or "Not provided"
        result["expiry"] = expiry_date.strftime("%d-%m-%Y")
        result["days_remaining"] = days_remaining

        if days_remaining < 0:

            result["status"] = "Fail"
            result["message"] = "SSL certificate has expired."
            result["recommendation"] = (
                "Renew the SSL certificate immediately."
            )

        elif days_remaining <= 30:

            result["status"] = "Warning"
            result["message"] = (
                "SSL certificate is expiring soon."
            )
            result["recommendation"] = (
                "Renew the SSL certificate before it expires."
            )

        else:

            result["status"] = "Pass"
            result["message"] = (
                "SSL certificate is currently valid."
            )
            result["recommendation"] = (
                "Continue monitoring the certificate expiry date."
            )

    except (OSError, ValueError, ssl.SSLError, KeyError) as error:

        result["status"] = "Error"
        result["message"] = str(error)
        result["recommendation"] = (
            "Check the website URL and SSL certificate configuration."
        )

    return result
