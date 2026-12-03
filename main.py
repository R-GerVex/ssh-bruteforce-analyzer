import argparse
from src.parser import parse_auth_log
from src.database import SecurityDatabase
from src.reporter import generate_html_report

def main():
    parser = argparse.ArgumentParser(description="Linux SSH log analyzer for detecting bruteforce attacks.")
    parser.add_argument("-f", "--file", default="data/sample_auth.log", help="Path to the auth.log file (default: data/sample_auth.log)")
    parser.add_argument("-t", "--threshold", type=int, default=3, help="Failed login threshold to flag an IP (default: 3)")
    args = parser.parse_args()

    print(f"[*] Parsing authentication logs from {args.file}...")
    events = parse_auth_log(args.file)
    print(f"[+] Total failed login attempts extracted: {len(events)}")

    if not events:
        print("[-] No failed login events found.")
        return

    db = SecurityDatabase()
    db.insert_events(events)
    
    attackers = db.get_attackers_summary(threshold=args.threshold)
    print(f"[!] Detected IP addresses exceeding threshold (>= {args.threshold} attempts): {len(attackers)}")
    
    for ip, attempts, users in attackers:
        print(f"    -> IP: {ip:<16} | Attempts: {attempts:<3} | Targeted Users: {users}")

    report_path = "reports/security_report.html"
    generate_html_report(attackers, report_path)
    print(f"[+] HTML security report saved to: {report_path}")

if __name__ == "__main__":
    main()
