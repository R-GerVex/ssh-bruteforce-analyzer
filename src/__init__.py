import re
from typing import List, Dict

# Regex pattern to match failed SSH login attempts in Linux auth.log
FAILED_SSH_PATTERN = re.compile(
    r"^(?P<timestamp>[A-Z][a-z]{2}\s+\d+\s\d{2}:\d{2}:\d{2})\s+"
    r"\S+\s+sshd\[\d+\]:\s+Failed password for (?:invalid user )?"
    r"(?P<username>\S+)\s+from\s+(?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
)

def parse_auth_log(file_path: str) -> List[Dict[str, str]]:
    """Reads an authentication log file and extracts failed SSH login events."""
    parsed_events = []
    
    try:
        with open(file_path, "r", encoding="utf-8") as file:
            for line in file:
                match = FAILED_SSH_PATTERN.search(line.strip())
                if match:
                    parsed_events.append(match.groupdict())
    except FileNotFoundError:
        print(f"[ERROR] Log file not found: {file_path}")
        
    return parsed_events
