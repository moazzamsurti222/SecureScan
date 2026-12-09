
def generate_recommendations(results):

    recommendations = []

    # HTTPS Recommendation
    https = results.get("https", {})

    if isinstance(https, dict):
        status = str(https.get("status", "")).lower()

        if status in ["fail", "error"]:
            recommendations.append({
                "title": "Enable HTTPS",
                "description": "Install an SSL certificate and configure your website to use HTTPS.",
                "priority": "High"
            })

    # SSL Certificate Recommendations
    ssl = results.get("ssl", {})

    if isinstance(ssl, dict):
        status = str(ssl.get("status", "")).lower()

        if status in ["fail", "error"]:
            recommendations.append({
                "title": "Fix SSL Certificate",
                "description": ssl.get(
                    "recommendation",
                    "Renew or properly configure your SSL certificate."
                ),
                "priority": "High"
            })

        elif status == "warning":
            recommendations.append({
                "title": "SSL Certificate Expiring Soon",
                "description": ssl.get(
                    "recommendation",
                    "Renew your SSL certificate before it expires."
                ),
                "priority": "Medium"
            })

    # Security Headers Recommendations
    headers = results.get("headers", [])

    if isinstance(headers, dict):
        headers = [headers]

    if isinstance(headers, list):

        for header in headers:

            if not isinstance(header, dict):
                continue

            status = str(header.get("status", "")).lower()

            if status in ["fail", "warning"]:

                header_name = header.get(
                    "header",
                    "Security Header"
                )

                recommendations.append({
                    "title": f"Improve {header_name}",
                    "description": header.get(
                        "recommendation",
                        f"Review and properly configure {header_name}."
                    ),
                    "priority": (
                        "High" if status == "fail" else "Medium"
                    )
                })

    # Cookie Security Recommendations
    cookies = results.get("cookies", [])

    if isinstance(cookies, dict):
        cookies = [cookies]

    if isinstance(cookies, list):

        for cookie in cookies:

            if not isinstance(cookie, dict):
                continue

            status = str(cookie.get("status", "")).lower()

            if status in ["warning", "fail"]:

                cookie_name = cookie.get(
                    "cookie",
                    "Website Cookie"
                )

                recommendations.append({
                    "title": f"Improve Cookie Security: {cookie_name}",
                    "description": cookie.get(
                        "recommendation",
                        "Use Secure, HttpOnly and appropriate SameSite attributes."
                    ),
                    "priority": "Medium"
                })

    # Remove duplicate recommendations
    unique_recommendations = []
    seen_titles = set()

    for recommendation in recommendations:

        title = recommendation["title"]

        if title not in seen_titles:
            unique_recommendations.append(recommendation)
            seen_titles.add(title)

    # No issues found
    if not unique_recommendations:

        unique_recommendations.append({
            "title": "Good Security Configuration",
            "description": "No major security issues were detected. Continue monitoring your website.",
            "priority": "Low"
        })

    return unique_recommendations
