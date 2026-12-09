
import requests


SECURITY_HEADERS = {
    "Content-Security-Policy":
        "Helps prevent certain content injection attacks.",

    "Strict-Transport-Security":
        "Enforces HTTPS connections.",

    "X-Content-Type-Options":
        "Helps prevent MIME-type sniffing.",

    "X-Frame-Options":
        "Helps protect against clickjacking.",

    "Referrer-Policy":
        "Controls referrer information.",

    "Permissions-Policy":
        "Controls access to browser features."
}


def check_headers(url):

    results = []

    try:
        response = requests.get(
            url,
            timeout=10,
            allow_redirects=True
        )

        for header, description in SECURITY_HEADERS.items():

            value = response.headers.get(header)

            if not value:
                status = "Fail"
                message = "Security header is missing."
                recommendation = (
                    f"Configure {header} on your web server."
                )

            else:
                status = "Pass"
                message = "Security header is present."
                recommendation = "Continue monitoring this header."

                # Check specific header values

                if header == "X-Content-Type-Options":
                    if value.lower().strip() != "nosniff":
                        status = "Warning"
                        message = "Unexpected header value."
                        recommendation = (
                            "Set X-Content-Type-Options to nosniff."
                        )

                elif header == "X-Frame-Options":
                    if value.upper().strip() not in [
                        "DENY",
                        "SAMEORIGIN"
                    ]:
                        status = "Warning"
                        message = "Potentially weak header value."
                        recommendation = (
                            "Use DENY or SAMEORIGIN, or consider "
                            "frame-ancestors in Content-Security-Policy."
                        )

                elif header == "Strict-Transport-Security":
                    if "max-age=" not in value.lower():
                        status = "Warning"
                        message = "HSTS max-age directive is missing."
                        recommendation = (
                            "Configure an appropriate max-age directive."
                        )

                    elif "max-age=0" in value.lower():
                        status = "Warning"
                        message = "HSTS is effectively disabled."
                        recommendation = (
                            "Configure a positive HSTS max-age value."
                        )

                elif header == "Content-Security-Policy":
                    if "default-src" not in value.lower():
                        status = "Warning"
                        message = "CSP does not contain default-src."
                        recommendation = (
                            "Review the policy and consider adding "
                            "an appropriate default-src directive."
                        )

                elif header == "Referrer-Policy":
                    if value.lower().strip() in [
                        "unsafe-url",
                        "no-referrer-when-downgrade"
                    ]:
                        status = "Warning"
                        message = "Potentially permissive referrer policy."
                        recommendation = (
                            "Consider strict-origin-when-cross-origin "
                            "or no-referrer."
                        )

            results.append({
                "header": header,
                "status": status,
                "message": message,
                "description": description,
                "value": value or "Not Present",
                "recommendation": recommendation
            })

    except requests.exceptions.RequestException as error:

        results.append({
            "header": "HTTP Request",
            "status": "Error",
            "message": str(error),
            "description": "Unable to retrieve website headers.",
            "value": "Unavailable",
            "recommendation": "Check the website URL and connection."
        })

    return results
