# SSH Bruteforce Log Analyzer

![Python](https://shields.io)
![SQLite](https://shields.io)
![Platform](https://shields.io)
![License](https://shields.io)

A lightweight Python CLI security tool designed to parse Linux SSH authentication logs (`/var/log/auth.log`), store suspicious events in a relational SQLite database, detect bruteforce attacks, and generate actionable HTML incident reports with ready-to-use UFW firewall rules.

## Key Features
- **Regex Log Parsing:** Extracts timestamps, targeted usernames (both valid and invalid users), and source IP addresses from failed `sshd` authentication attempts.
- **SQLite Aggregation:** Stores parsed security events in a local SQLite database and aggregates attack frequency per source IP using SQL queries.
- **Automated Mitigation Rules:** Generates copy-pasteable `ufw` firewall commands to immediately block malicious IP addresses.
- **Visual Incident Report:** Outputs a clean, dark-themed HTML dashboard categorizing threats by severity (`WARNING` / `CRITICAL`).

## How It Works
1. **Ingestion (`src/parser.py`):** Scans the target log file line-by-line using compiled regular expressions to filter out legitimate logins and extract `Failed password` events.
2. **Storage & Analytics (`src/database.py`):** Bulk-inserts extracted events into `data/attacks.db` and groups attempts by IP address against a configurable threshold.
3. **Reporting (`src/reporter.py`):** Compiles an offline HTML security report with severity badges and ready-to-apply Linux firewall rules.

## Project Structure
```text
ssh-bruteforce-analyzer/
|-- assets/

|   |-- cli_output.png        # Terminal execution preview
|   \-- html_report.png       # Generated HTML report preview
|-- data/
|   \-- sample_auth.log       # Sample Linux auth.log for testing
|-- reports/                  # Generated HTML reports output directory
|-- src/

|   |-- __init__.py
|   |-- parser.py             # Regex log extraction engine
|   |-- database.py           # SQLite storage and SQL analytics
|   \-- reporter.py           # HTML report builder
|-- main.py                   # CLI entry point
|-- run.bat                   # One-click Windows launcher
\-- README.md
```

## Quick Start

1. **Clone the repository:**
```bash
git clone https://github.com/R-GerVex/ssh-bruteforce-analyzer.git
cd ssh-bruteforce-analyzer
```

2. **Run with sample logs (zero external dependencies required):**
* **Linux / macOS:**
```bash
python3 main.py
```
* **Windows (CLI or double-click `run.bat`):**
```cmd
py main.py
```

3. **Analyze a real Linux server log with a custom threshold:**
```bash
python3 main.py -f /var/log/auth.log -t 5
```

## CLI Arguments

| Flag | Long Flag | Default | Description |
| :--- | :--- | :--- | :--- |
| `-f` | `--file` | `data/sample_auth.log` | Path to the SSH authentication log file |
| `-t` | `--threshold` | `3` | Minimum failed login attempts to flag an IP as an attacker |

## Screenshots

### CLI Execution
![CLI Output](assets/cli_output.png)

### Generated HTML Security Report
![HTML Report](assets/html_report.png)

## Roadmap
- [ ] Add GeoIP lookup to identify the country and ASN of attacking IPs.
- [ ] Implement real-time log tailing (`tail -f` mode) with Telegram webhook alerts.
- [ ] Add CSV/JSON export options for SIEM integration.

## License
MIT
