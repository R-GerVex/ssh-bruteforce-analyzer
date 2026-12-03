import os
from datetime import datetime
from typing import List, Tuple

def generate_html_report(attackers: List[Tuple[str, int, str]], output_path: str = "reports/security_report.html"):
    """Generates a dark-themed HTML security audit report with UFW mitigation rules."""
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    
    rows_html = ""
    ufw_commands = ""
    
    for ip, attempts, users in attackers:
        severity = "CRITICAL" if attempts >= 5 else "WARNING"
        badge_color = "#ff4d4d" if severity == "CRITICAL" else "#ffa64d"
        
        rows_html += f"""
        <tr>
            <td><code>{ip}</code></td>
            <td><strong>{attempts}</strong></td>
            <td>{users}</td>
            <td><span class="badge" style="background-color: {badge_color};">{severity}</span></td>
        </tr>
        """
        ufw_commands += f"sudo ufw deny from {ip} to any\n"

    if not attackers:
        rows_html = "<tr><td colspan='4' style='text-align:center;'>No bruteforce activity exceeding the threshold was detected.</td></tr>"
        ufw_commands = "# No firewall rules required"

    html_content = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>SSH Security Audit Report</title>
    <style>
        body {{ font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; background-color: #0d1117; color: #c9d1d9; margin: 0; padding: 30px; }}
        .container {{ max-width: 900px; margin: auto; background: #161b22; padding: 25px; border-radius: 8px; border: 1px solid #30363d; }}
        h1, h2 {{ color: #58a6ff; border-bottom: 1px solid #30363d; padding-bottom: 10px; }}
        table {{ width: 100%; border-collapse: collapse; margin: 20px 0; }}
        th, td {{ padding: 12px; text-align: left; border-bottom: 1px solid #30363d; }}
        th {{ background-color: #21262d; color: #f0f6fc; }}
        .badge {{ padding: 4px 8px; border-radius: 4px; color: #0d1117; font-weight: bold; font-size: 12px; }}
        pre {{ background: #0d1117; padding: 15px; border-radius: 6px; border: 1px solid #30363d; color: #7ee787; overflow-x: auto; }}
        .meta {{ color: #8b949e; font-size: 14px; }}
    </style>
</head>
<body>
    <div class="container">
        <h1>SSH Bruteforce Detection Report</h1>
        <p class="meta">Generated on: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
        
        <h2>Detected Attack Sources</h2>
        <table>
            <thead>
                <tr>
                    <th>Attacker IP</th>
                    <th>Failed Attempts</th>
                    <th>Targeted Users</th>
                    <th>Severity</th>
                </tr>
            </thead>
            <tbody>
                {rows_html}
            </tbody>
        </table>

        <h2>Recommended Mitigation Rules (UFW / Linux)</h2>
        <pre>{ufw_commands}</pre>
    </div>
</body>
</html>
"""
    with open(output_path, "w", encoding="utf-8") as f:
        f.write(html_content)
