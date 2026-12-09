
from scanners.https_checker import check_https
from scanners.ssl_checker import check_ssl
from scanners.headers_checker import check_headers
from scanners.cookie_checker import check_cookies


def run_security_audit(url):

    print("Starting Security Audit...")

    results = {}

    print("Checking HTTPS...")
    results["https"] = check_https(url)

    print("Checking SSL Certificate...")
    results["ssl"] = check_ssl(url)

    print("Checking Security Headers...")
    results["headers"] = check_headers(url)

    print("Checking Cookies...")
    results["cookies"] = check_cookies(url)

    print("Security Audit Completed!")

    return results
