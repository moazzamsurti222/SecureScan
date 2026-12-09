from flask import Flask, render_template, request, send_file, redirect, url_for
from urllib.parse import urlparse
from database import (
    init_db,
    save_scan,
    get_scan_history,
    get_scan_by_id,
    delete_scan,
    delete_all_scans,
    get_all_scans_for_comparison
)
from scanners.security_engine import run_security_audit
from scanners.score_calculator import calculate_security_score
from scanners.recommendations import generate_recommendations
from scanners.pdf_generator import generate_pdf_report
APPROVED_DOMAINS = {
    "wevasai.netlify.app"
}
app = Flask(__name__)
init_db()

@app.route("/")
def home():
    return render_template("index.html")


@app.route("/scan", methods=["POST"])
def scan():
    website_url = request.form.get("url", "").strip()

    if not website_url:
        return "Please enter a website URL.", 400

    # Validate URL format
    parsed_url = urlparse(website_url)

    if (
        parsed_url.scheme.lower() not in ("http", "https")
        or not parsed_url.hostname
        or parsed_url.username
        or parsed_url.password
    ):
        return "Please enter a valid HTTP or HTTPS URL.", 400

    # Check approved testing domain
    hostname = parsed_url.hostname.lower().rstrip(".")

    if hostname not in APPROVED_DOMAINS:
        return (
            "This website is outside the approved testing scope.",
            403
        )

    # Run security audit
    results = run_security_audit(website_url)
    score_data = calculate_security_score(results)
    recommendations = generate_recommendations(results)

    save_scan(
        website_url,
        results,
        score_data,
        recommendations
    )

    return render_template(
        "dashboard.html",
        website=website_url,
        results=results,
        score_data=score_data,
        recommendations=recommendations
    )


@app.route("/download-report", methods=["POST"])
def download_report():
    website_url = request.form.get("website", "").strip()

    if not website_url:
        return "Website URL is required", 400

    parsed_url = urlparse(website_url)

    if parsed_url.scheme not in ("http", "https") or not parsed_url.hostname:
        return "Invalid website URL", 400

    results = run_security_audit(website_url)
    score_data = calculate_security_score(results)
    recommendations = generate_recommendations(results)

    pdf_buffer = generate_pdf_report(
        website_url,
        results,
        score_data,
        recommendations
    )

    return send_file(
        pdf_buffer,
        as_attachment=True,
        download_name="SecureScan_Report.pdf",
        mimetype="application/pdf"
    )

@app.route("/history")
def history():
    scans = get_scan_history()

    return render_template(
        "history.html",
        scans=scans
    )

@app.route("/compare")
def compare_scans():
    scans = get_all_scans_for_comparison()

    return render_template(
        "compare.html",
        scans=scans
    )


@app.route("/compare-results", methods=["POST"])
def compare_results():

    scan1_id = request.form.get("scan1", type=int)
    scan2_id = request.form.get("scan2", type=int)

    if not scan1_id or not scan2_id:
        return "Please select two scans.", 400

    if scan1_id == scan2_id:
        return "Please select two different scans.", 400

    scan1 = get_scan_by_id(scan1_id)
    scan2 = get_scan_by_id(scan2_id)

    if scan1 is None or scan2 is None:
        return "One or both scan records were not found.", 404

    if scan1["website"].rstrip("/").lower() != scan2["website"].rstrip("/").lower():
        return "Please select scans of the same website.", 400

    score_difference = scan2["score"] - scan1["score"]

    def summarize_security(data):
        counts = {"Pass": 0, "Warning": 0, "Fail": 0}

        def collect(item):
            if isinstance(item, dict):
                status = item.get("status")

                if isinstance(status, str):
                    status = status.title()
                    if status in counts:
                        counts[status] += 1

                for value in item.values():
                    if isinstance(value, (dict, list)):
                        collect(value)

            elif isinstance(item, list):
                for value in item:
                    collect(value)

        collect(data)
        return counts

    detailed_comparison = {}

    for category in ["https", "ssl", "headers", "cookies"]:

        previous = summarize_security(scan1["results"].get(category))
        latest = summarize_security(scan2["results"].get(category))

        old_level = (
            previous["Pass"] * 2
            - previous["Fail"] * 2
            - previous["Warning"]
        )

        new_level = (
            latest["Pass"] * 2
            - latest["Fail"] * 2
            - latest["Warning"]
        )

        if new_level > old_level:
            change = "Improved"
        elif new_level < old_level:
            change = "Declined"
        else:
            change = "Unchanged"

        detailed_comparison[category] = {
            "previous": previous,
            "latest": latest,
            "change": change
        }

    improved_count = sum(
        1 for item in detailed_comparison.values()
        if item["change"] == "Improved"
    )

    declined_count = sum(
        1 for item in detailed_comparison.values()
        if item["change"] == "Declined"
    )

    unchanged_count = sum(
        1 for item in detailed_comparison.values()
        if item["change"] == "Unchanged"
    )

    if score_difference > 0:
        comparison_status = "Improved"
    elif score_difference < 0:
        comparison_status = "Declined"
    else:
        comparison_status = "No Change"

    return render_template(
        "comparison_result.html",
        scan1=scan1,
        scan2=scan2,
        score_difference=score_difference,
        comparison_status=comparison_status,
        detailed_comparison=detailed_comparison,
        improved_count=improved_count,
        declined_count=declined_count,
        unchanged_count=unchanged_count
    )


@app.route("/delete-scan/<int:scan_id>", methods=["POST"])
def remove_scan(scan_id):
    delete_scan(scan_id)
    return redirect(url_for("history"))

@app.route("/clear-history", methods=["POST"])
def clear_history():
    delete_all_scans()
    return redirect(url_for("history"))

@app.route("/report/<int:scan_id>")
def view_previous_report(scan_id):
    scan = get_scan_by_id(scan_id)

    if scan is None:
        return "Scan report not found", 404

    score_data = {
        "score": scan["score"],
        "grade": scan["grade"]
    }

    return render_template(
        "dashboard.html",
        website=scan["website"],
        results=scan["results"],
        score_data=score_data,
        recommendations=scan["recommendations"]
    )

if __name__ == "__main__":
    app.run(debug=True)