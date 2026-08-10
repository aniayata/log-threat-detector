import argparse
from collections import defaultdict
from datetime import datetime
import json
import re
import sys


ATTACK_PATTERNS = {
    "SQL Injection": {
        "pattern": r"(\%27|\'|\-\-|\%23|UNION\s+SELECT|SELECT\s+.*FROM|INSERT\s+INTO|DELETE\s+FROM)",
        "severity": "HIGH",
    },
    "Cross-Site Scripting (XSS)": {
        "pattern": r"(<script>|%3Cscript%3E|javascript:|onload=|onerror=)",
        "severity": "HIGH",
    },
    "Directory Traversal": {
        "pattern": r"(\.\.\/|\.\.\\|%2e%2e%2f|%2e%2e\/)",
        "severity": "HIGH",
    },
    "Command Injection": {
        "pattern": r"(;|\|\||&&)\s*(cat|ls|whoami|nc|bash|curl|wget)\b",
        "severity": "CRITICAL",
    },
}

KNOWN_SCANNERS = [
    "sqlmap",
    "nikto",
    "nmap",
    "gobuster",
    "dirbuster",
    "masscan",
]

LOG_REGEX = r'^(?P<ip>\S+) \S+ \S+ \[(?P<timestamp>[^\]]+)\] "(?P<method>\S+) (?P<url>\S+) \S+" (?P<status>\d{3}) (?P<bytes>\d+)(?: "(?P<referrer>[^"]*)" "(?P<user_agent>[^"]*)")?'


def analyze_log_file(filepath, brute_force_threshold=5):
    findings = []
    ip_failed_logins = defaultdict(int)
    total_lines = 0

    try:
        with open(filepath, "r", encoding="utf-8") as file:
            for line_num, line in enumerate(file, 1):
                total_lines += 1
                match = re.match(LOG_REGEX, line)
                if not match:
                    continue

                data = match.groupdict()
                ip = data["ip"]
                url = data["url"]
                status = data["status"]
                user_agent = data.get("user_agent", "") or ""

              
                for threat_type, details in ATTACK_PATTERNS.items():
                    if re.search(details["pattern"], url, re.IGNORECASE):
                        findings.append(
                            {
                                "line": line_num,
                                "timestamp": data["timestamp"],
                                "ip": ip,
                                "type": threat_type,
                                "severity": details["severity"],
                                "evidence": url,
                                "user_agent": user_agent,
                            }
                        )

                
                for scanner in KNOWN_SCANNERS:
                    if scanner in user_agent.lower():
                        findings.append(
                            {
                                "line": line_num,
                                "timestamp": data["timestamp"],
                                "ip": ip,
                                "type": "Automated Security Scanner",
                                "severity": "MEDIUM",
                                "evidence": f"User-Agent: {user_agent}",
                                "user_agent": user_agent,
                            }
                        )
                        break

                
                if "login" in url.lower() and status == "401":
                    ip_failed_logins[ip] += 1
                    if ip_failed_logins[ip] == brute_force_threshold:
                        findings.append(
                            {
                                "line": line_num,
                                "timestamp": data["timestamp"],
                                "ip": ip,
                                "type": "Brute-Force Attack",
                                "severity": "CRITICAL",
                                "evidence": f"Exceeded {brute_force_threshold} failed login attempts",
                                "user_agent": user_agent,
                            }
                        )

    except FileNotFoundError:
        print(f"[!] Error: File '{filepath}' not found.")
        sys.exit(1)

    return total_lines, findings


def generate_html_report(findings, total_lines, output_filepath):
    html_content = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Security Threat Analysis Report</title>
    <style>
        body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #0f172a; color: #f8fafc; padding: 2rem; }}
        h1 {{ color: #38bdf8; }}
        .meta {{ background: #1e293b; padding: 1rem; border-radius: 8px; margin-bottom: 2rem; display: flex; gap: 2rem; }}
        table {{ width: 100%; border-collapse: collapse; background: #1e293b; border-radius: 8px; overflow: hidden; }}
        th, td {{ padding: 12px 16px; text-align: left; border-bottom: 1px solid #334155; }}
        th {{ background: #090d16; color: #94a3b8; }}
        .badge {{ padding: 4px 8px; border-radius: 4px; font-weight: bold; font-size: 0.8rem; }}
        .CRITICAL {{ background: #ef4444; color: white; }}
        .HIGH {{ background: #f97316; color: white; }}
        .MEDIUM {{ background: #eab308; color: black; }}
        code {{ background: #090d16; padding: 2px 6px; border-radius: 4px; color: #f43f5e; }}
    </style>
</head>
<body>
    <h1>Security Threat Analysis Report</h1>
    <div class="meta">
        <div><strong>Generated:</strong> {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</div>
        <div><strong>Log Lines Processed:</strong> {total_lines}</div>
        <div><strong>Threats Flagged:</strong> {len(findings)}</div>
    </div>
    <table>
        <thead>
            <tr>
                <th>Line</th>
                <th>Timestamp</th>
                <th>Source IP</th>
                <th>Threat Type</th>
                <th>Severity</th>
                <th>Evidence</th>
            </tr>
        </thead>
        <tbody>
"""
    for f in findings:
        html_content += f"""
            <tr>
                <td>{f['line']}</td>
                <td>{f['timestamp']}</td>
                <td>{f['ip']}</td>
                <td>{f['type']}</td>
                <td><span class="badge {f['severity']}">{f['severity']}</span></td>
                <td><code>{f['evidence']}</code></td>
            </tr>"""

    html_content += """
        </tbody>
    </table>
</body>
</html>"""

    with open(output_filepath, "w", encoding="utf-8") as out_file:
        out_file.write(html_content)


def main():
    parser = argparse.ArgumentParser(
        description="CLI Security Log Analyzer & Threat Engine"
    )
    parser.add_argument(
        "-i",
        "--input",
        default="sample_access.log",
        help="Path to the access.log file",
    )
    parser.add_argument(
        "-o",
        "--output",
        default="threat_report.json",
        help="Path to save output JSON report",
    )
    parser.add_argument(
        "--html",
        action="store_true",
        help="Generate an HTML visual report alongside JSON",
    )
    args = parser.parse_args()

    print(f"[*] Processing log file: {args.input}...")
    total_lines, findings = analyze_log_file(args.input)

    
    with open(args.output, "w", encoding="utf-8") as out:
        json.dump(findings, out, indent=4)
    print(f"[+] JSON report saved to {args.output}")

    
    if args.html:
        html_path = args.output.replace(".json", "") + ".html"
        generate_html_report(findings, total_lines, html_path)
        print(f"[+] HTML visual report saved to {html_path}")

    print(
        f"\n[✓] Complete! Processed {total_lines} lines and detected {len(findings)} threats."
    )


if __name__ == "__main__":
    main()