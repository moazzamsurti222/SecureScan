
import requests
from urllib.parse import urlparse, urlunparse


def check_https(url):

    result = {
        "name": "HTTPS Security",
        "status": "Unknown",
        "message": "",
        "https_available": False,
        "http_redirect": False,
        "redirect_url": ""
    }

    try:
        parsed_url = urlparse(url)

        if not parsed_url.hostname:
            raise ValueError("Invalid website URL.")

        # Check HTTPS availability
        https_url = urlunparse(
            parsed_url._replace(scheme="https")
        )

        https_response = requests.get(
            https_url,
            timeout=10,
            allow_redirects=True
        )

        final_https_scheme = urlparse(
            https_response.url
        ).scheme.lower()

        if final_https_scheme != "https":
            result["status"] = "Fail"
            result["message"] = (
                "Website does not maintain a secure HTTPS connection."
            )
            return result

        result["https_available"] = True

        # Check HTTP-to-HTTPS redirection
        http_url = urlunparse(
            parsed_url._replace(scheme="http")
        )

        http_response = requests.get(
            http_url,
            timeout=10,
            allow_redirects=True
        )

        final_http_scheme = urlparse(
            http_response.url
        ).scheme.lower()

        result["redirect_url"] = http_response.url

        if final_http_scheme == "https":
            result["http_redirect"] = True
            result["status"] = "Pass"
            result["message"] = (
                "HTTPS is available and HTTP traffic "
                "successfully redirects to HTTPS."
            )
        else:
            result["status"] = "Warning"
            result["message"] = (
                "HTTPS is available, but HTTP traffic "
                "does not redirect to HTTPS."
            )

    except requests.exceptions.SSLError:
        result["status"] = "Fail"
        result["message"] = (
            "SSL certificate verification failed."
        )

    except (requests.exceptions.RequestException, ValueError) as error:
        result["status"] = "Error"
        result["message"] = str(error)

    return result
