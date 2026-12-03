import sqlite3
from typing import List, Dict, Tuple

class SecurityDatabase:
    """Handles SQLite storage and aggregation for parsed SSH security events."""
    
    def __init__(self, db_path: str = "data/attacks.db"):
        self.db_path = db_path
        self._init_db()

    def _init_db(self):
        """Creates the failed_logins table if it does not exist and resets old records."""
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS failed_logins (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    username TEXT NOT NULL,
                    ip_address TEXT NOT NULL
                )
            """)
            cursor.execute("DELETE FROM failed_logins")
            conn.commit()

    def insert_events(self, events: List[Dict[str, str]]):
        """Bulk-inserts extracted failed login events into the database."""
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            cursor.executemany(
                "INSERT INTO failed_logins (timestamp, username, ip_address) VALUES (:timestamp, :username, :ip)",
                events
            )
            conn.commit()

    def get_attackers_summary(self, threshold: int = 3) -> List[Tuple[str, int, str]]:
        """Queries IP addresses that exceeded the failed login threshold."""
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            cursor.execute("""
                SELECT 
                    ip_address, 
                    COUNT(*) as attempts,
                    GROUP_CONCAT(DISTINCT username) as targeted_users
                FROM failed_logins
                GROUP BY ip_address
                HAVING attempts >= ?
                ORDER BY attempts DESC
            """, (threshold,))
            return cursor.fetchall()
