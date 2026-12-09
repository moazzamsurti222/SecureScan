
import requests


def check_cookies(url):

    results = []

    try:
        response = requests.get(
            url,
            timeout=10,
            allow_redirects=True
        )

        cookies = response.cookies

        if not cookies:
            return [{
                "cookie": "No cookies found",
                "status": "Info",
                "message": "The website did not set any cookies in this response.",
                "recommendation": "No cookie configuration was available to assess."
            }]

        for cookie in cookies:

            attributes = {
                key.lower(): value
                for key, value in cookie._rest.items()
            }

            secure = cookie.secure
            httponly = "httponly" in attributes
            samesite = attributes.get("samesite")

            issues = []
            recommendations = []

            # Check Secure attribute
            if not secure:
                issues.append("Secure attribute is missing")
                recommendations.append(
                    "Enable the Secure attribute."
                )

            # Check HttpOnly attribute
            if not httponly:
                issues.append("HttpOnly attribute is missing")
                recommendations.append(
                    "Enable the HttpOnly attribute."
                )

            # Check SameSite attribute
            if not samesite:
                issues.append("SameSite attribute is missing")
                recommendations.append(
                    "Configure SameSite=Lax or Strict where appropriate."
                )

            elif str(samesite).lower() not in ["strict", "lax", "none"]:
                issues.append("Invalid SameSite value")
                recommendations.append(
                    "Use a valid SameSite value: Strict, Lax or None."
                )

            elif str(samesite).lower() == "none" and not secure:
                issues.append("SameSite=None requires Secure")
                recommendations.append(
                    "Add Secure when using SameSite=None."
                )

            if issues:
                status = "Warning"
                message = "; ".join(issues)
                recommendation = " ".join(recommendations)
            else:
                status = "Pass"
                message = "Checked cookie security attributes are present."
                recommendation = "Continue monitoring cookie configuration."

            results.append({
                "cookie": cookie.name,
                "status": status,
                "message": message,
                "secure": secure,
                "httponly": httponly,
                "samesite": samesite or "Not Set",
                "recommendation": recommendation
            })

    except requests.exceptions.RequestException as error:

        results.append({
            "cookie": "HTTP Request",
            "status": "Error",
            "message": str(error),
            "recommendation": "Check the website URL and connection."
        })

    return results
