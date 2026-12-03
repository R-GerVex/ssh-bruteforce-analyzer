import os
import tempfile
import unittest
from src.parser import parse_auth_log
from src.database import SecurityDatabase


class TestSSHBruteforceAnalyzer(unittest.TestCase):
    def test_parse_valid_and_invalid_logs(self):
        """Verifies parsing of valid/invalid usernames and ignoring irrelevant log lines."""
        sample_logs = (
            "Dec  8 10:15:01 server sshd[1234]: Failed password for root from 45.33.32.156 port 22 ssh2\n"
            "Dec  8 10:15:05 server sshd[1235]: Failed password for invalid user admin from 91.240.118.172 port 54321 ssh2\n"
            "Dec  8 10:16:00 server sshd[1236]: Accepted password for roman from 192.168.1.10 port 22 ssh2\n"
            "Corrupted random log line without sshd info\n"
        )

        with tempfile.NamedTemporaryFile(mode="w", delete=False, encoding="utf-8") as tmp_log:
            tmp_log.write(sample_logs)
            tmp_path = tmp_log.name

        try:
            events = parse_auth_log(tmp_path)
            self.assertEqual(len(events), 2)
            self.assertEqual(events[0]["username"], "root")
            self.assertEqual(events[0]["ip"], "45.33.32.156")
            self.assertEqual(events[1]["username"], "admin")
            self.assertEqual(events[1]["ip"], "91.240.118.172")
        finally:
            os.remove(tmp_path)

    def test_parse_missing_file(self):
        """Ensures an empty list is returned without crashing when the log file is missing."""
        events = parse_auth_log("non_existent_file.log")
        self.assertEqual(events, [])

    def test_database_aggregation_and_threshold(self):
        """Tests SQLite event insertion and IP filtering by failed attempt threshold."""
        with tempfile.NamedTemporaryFile(delete=False) as tmp_db:
            db_path = tmp_db.name

        try:
            db = SecurityDatabase(db_path=db_path)
            mock_events = [
                {"timestamp": "Dec  8 10:01:00", "username": "root", "ip": "10.0.0.1"},
                {"timestamp": "Dec  8 10:01:05", "username": "admin", "ip": "10.0.0.1"},
                {"timestamp": "Dec  8 10:01:10", "username": "root", "ip": "10.0.0.1"},
                {"timestamp": "Dec  8 10:02:00", "username": "guest", "ip": "10.0.0.2"},
            ]
            db.insert_events(mock_events)

            attackers = db.get_attackers_summary(threshold=3)
            self.assertEqual(len(attackers), 1)
            self.assertEqual(attackers[0][0], "10.0.0.1")
            self.assertEqual(attackers[0][1], 3)
            self.assertIn("root", attackers[0][2])
            self.assertIn("admin", attackers[0][2])
        finally:
            if os.path.exists(db_path):
                os.remove(db_path)


if __name__ == "__main__":
    unittest.main()
