
def _status(value):
    """Return a normalized status string."""
    return str(value or "").strip().lower()


def _status_points(status):
    status = _status(status)

    if status == "pass":
        return 1.0
    elif status == "warning":
        return 0.5
    else:
        return 0.0


def calculate_security_score(results):

    score = 0.0

    # 1. HTTPS Security — 20 points
    https_result = results.get("https") or {}

    score += (
        _status_points(https_result.get("status")) * 20
    )

    # 2. SSL Certificate — 25 points
    ssl_result = results.get("ssl") or {}

    score += (
        _status_points(ssl_result.get("status")) * 25
    )

    # 3. Security Headers — 35 points
    headers = results.get("headers") or []

    if isinstance(headers, list) and headers:
        header_points = sum(
            _status_points(item.get("status"))
            for item in headers
            if isinstance(item, dict)
        )

        valid_headers = sum(
            1 for item in headers
            if isinstance(item, dict)
        )

        if valid_headers:
            score += (header_points / valid_headers) * 35

    # 4. Cookie Security — 20 points
    cookies = results.get("cookies") or []

    if isinstance(cookies, dict):

        score += (
            _status_points(cookies.get("status")) * 20
        )

    elif isinstance(cookies, list) and cookies:

        valid_cookies = [
            item for item in cookies
            if isinstance(item, dict)
        ]

        if valid_cookies:
            cookie_points = sum(
                _status_points(item.get("status"))
                for item in valid_cookies
            )

            score += (
                cookie_points / len(valid_cookies)
            ) * 20

    # Keep score between 0 and 100
    score = round(max(0.0, min(100.0, score)), 1)

    # Assign security grade
    if score >= 90:
        grade = "A"
    elif score >= 75:
        grade = "B"
    elif score >= 60:
        grade = "C"
    elif score >= 40:
        grade = "D"
    else:
        grade = "F"

    return {
        "score": score,
        "grade": grade
    }
