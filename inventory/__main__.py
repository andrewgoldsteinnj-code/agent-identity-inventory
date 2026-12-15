import argparse
import json
import sys
from datetime import date

from .checks import run_checks
from .discover import discover
from .report import csv_text, markdown


def main(argv=None):
    ap = argparse.ArgumentParser(prog="python -m inventory")
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("report")
    r.add_argument("file")
    r.add_argument("--as-of", required=True, help="date to check against, YYYY-MM-DD")
    r.add_argument("--csv", action="store_true")
    d = sub.add_parser("discover")
    d.add_argument("path")
    a = ap.parse_args(argv)
    if a.cmd == "report":
        ids = json.load(open(a.file))["identities"]
        as_of = date.fromisoformat(a.as_of)
        f = run_checks(ids, as_of)
        sys.stdout.write(csv_text(ids, f) if a.csv else markdown(ids, f, as_of))
        return 1 if any(x.severity in ("high", "critical") for x in f) else 0
    print(json.dumps({"identities": discover(a.path)}, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
