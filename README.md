# 🛡️ SSH Bruteforce Log Analyzer

A lightweight Python CLI security tool designed to parse Linux SSH authentication logs (`/var/log/auth.log`), store suspicious events in an SQLite database, detect bruteforce attacks, and generate actionable HTML incident reports with ready-to-use UFW firewall rules.

## Features
- **Regex Log Parsing:** Extracts timestamps, targeted usernames, and source IP addresses from failed `sshd` authentication attempts.
- **SQLite Aggregation:** Stores parsed events in a local relational database and aggregates attack frequency per IP address.
- **Automated Mitigation Rules:** Generates copy-pasteable `ufw` commands to block malicious IPs.
- **Visual Incident Report:** Outputs a clean, dark-themed HTML dashboard categorizing threats by severity (`WARNING` / `CRITICAL`).

## Project Structure
```text
ssh-bruteforce-analyzer/
├── data/
│   └── sample_auth.log       # Sample Linux auth.log for testing
├── reports/                  # Generated HTML reports output directory
├── src/
│   ├── __init__.py
│   ├── parser.py             # Regex log extraction engine
│   ├── database.py           # SQLite storage and SQL analytics
│   └── reporter.py           # HTML report builder
├── main.py                   # CLI entry point
└── README.md
```

## Quick Start

1. **Clone the repository:**
   ```bash
   git clone https://github.com
   cd ssh-bruteforce-analyzer
   ```

2. **Run with sample logs (zero external dependencies required):**
   ```bash
   python main.py
   ```

3. **Analyze a real Linux server log with a custom threshold:**
   ```bash
   python main.py -f /var/log/auth.log -t 5
   ```

4. **View the report:**
   Open `reports/security_report.html` in any web browser.

## License
MIT
