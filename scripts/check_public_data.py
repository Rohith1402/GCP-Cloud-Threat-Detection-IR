"""Leak check for the website data committed to the public repository.

  python scripts/check_public_data.py [path ...]

Runs the publisher's own leak check over the committed JSON (default:
website/data/soc_alerts.json, emulation.json and incident_reports.json) and exits with status 1 if an unmasked email,
GCP resource name, project identifier or long numeric ID is found. Used by
the GitHub Actions workflow on every push.
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from detection.publish_website_data import Sanitiser, SanitisationError, check_for_leaks  # noqa: E402

DEFAULT_FILES = [ROOT / "website" / "data" / name for name in ("soc_alerts.json", "emulation.json", "incident_reports.json")]


def check_file(path):
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    check_for_leaks(data, Sanitiser(data))


def main(argv=None):
    paths = [Path(p) for p in (argv if argv is not None else sys.argv[1:])] or DEFAULT_FILES
    failed = False
    for path in paths:
        try:
            check_file(path)
            print(f"OK    {path.name}: no identifiers found")
        except SanitisationError as error:
            print(f"LEAK  {path.name}: {error}")
            failed = True
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
