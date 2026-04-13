from flask import Flask, render_template, request
import re
from collections import Counter

app = Flask(__name__)

def analyze_logs(log_text: str):
    lines = [line.strip() for line in log_text.splitlines() if line.strip()]
    findings = []
    suspicious_ips = []
    failed_logins = 0
    privilege_events = 0

    ip_pattern = r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b'

    for line in lines:
        lower_line = line.lower()

        if "failed password" in lower_line or "failed login" in lower_line:
            failed_logins += 1
            findings.append(f"Failed login detected: {line}")

        if "sudo" in lower_line or "privilege" in lower_line or "admin" in lower_line:
            privilege_events += 1
            findings.append(f"Privilege-related activity detected: {line}")

        ips = re.findall(ip_pattern, line)
        suspicious_ips.extend(ips)

    ip_counts = Counter(suspicious_ips)
    repeated_ips = {ip: count for ip, count in ip_counts.items() if count >= 3}

    summary_parts = []
    if failed_logins:
        summary_parts.append(f"{failed_logins} failed login attempt(s) detected")
    if privilege_events:
        summary_parts.append(f"{privilege_events} privilege-related event(s) detected")
    if repeated_ips:
        summary_parts.append(f"{len(repeated_ips)} repeated IP address(es) detected")

    if not summary_parts:
        summary = "No major suspicious patterns were detected."
    else:
        summary = "Suspicious activity detected: " + ", ".join(summary_parts) + "."

    recommendations = []
    if failed_logins:
        recommendations.append("Review authentication logs for brute-force attempts.")
    if repeated_ips:
        recommendations.append("Investigate repeated IP addresses and consider blocking suspicious sources.")
    if privilege_events:
        recommendations.append("Verify whether privilege-related events were authorized.")
    if not recommendations:
        recommendations.append("Continue monitoring and improve detection rules over time.")

    return {
        "findings": findings,
        "summary": summary,
        "repeated_ips": repeated_ips,
        "recommendations": recommendations
    }

@app.route("/", methods=["GET", "POST"])
def index():
    result = None
    log_text = ""

    if request.method == "POST":
        log_text = request.form.get("log_text", "")
        result = analyze_logs(log_text)

    return f"""
    <h1>AI Security Log Analyzer</h1>
    <form method='post'>
        <textarea name='log_text' rows='15' cols='100'>{log_text}</textarea><br><br>
        <button type='submit'>Analyze Logs</button>
    </form>
    <hr>
    <pre>{result if result else ''}</pre>
    """

if __name__ == "__main__":
    app.run(debug=True)
