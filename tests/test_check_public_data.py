import json
import tempfile
import unittest
from pathlib import Path

from scripts.check_public_data import main


class CheckPublicDataTests(unittest.TestCase):
    def write(self, folder, data):
        path = Path(folder) / "data.json"
        path.write_text(json.dumps(data), encoding="utf-8")
        return str(path)

    def test_committed_website_data_is_clean(self):
        self.assertEqual(main([]), 0)

    def test_clean_data_passes(self):
        with tempfile.TemporaryDirectory() as folder:
            path = self.write(folder, {"alerts": [{"principal": "user-1 (masked)", "resource": "service account"}]})
            self.assertEqual(main([path]), 0)

    def test_each_kind_of_leak_fails(self):
        leaks = [
            {"principal": "alice@realcompany.com"},
            {"resource": "projects/real-project-123/serviceAccounts/x"},
            {"note": "project number 123456789012"},
        ]
        for leak in leaks:
            with self.subTest(leak=leak), tempfile.TemporaryDirectory() as folder:
                self.assertEqual(main([self.write(folder, {"alerts": [leak]})]), 1)


if __name__ == "__main__":
    unittest.main()
