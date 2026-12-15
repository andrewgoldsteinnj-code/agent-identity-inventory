import csv
import io

from .checks import Finding


def markdown(identities, findings, as_of):
    sev = ["critical", "high", "medium", "low"]
    counts = {s: sum(f.severity == s for f in findings) for s in sev}
    risky = {f.identity for f in findings}
    L = ["# Agent identity inventory report", "",
         "Sample data. Checked as of %s. %d identities, %d with at least one finding." % (as_of, len(identities), len(risky)), "",
         "| Severity | Findings |", "|---|---|"] + ["| %s | %d |" % (s, counts[s]) for s in sev] + ["", "## Findings", ""]
    for f in findings:
        L.append("- **%s** `%s` %s: %s (%s). Fix: %s" % (f.severity, f.rule, f.identity, f.title, f.detail, f.fix))
    L += ["", "## Inventory", "", "| Identity | Agent | Kind | Owner | Env | Scopes | Findings |", "|---|---|---|---|---|---|---|"]
    for i in identities:
        n = ", ".join(sorted(f.rule for f in findings if f.identity == i["id"])) or "none"
        L.append("| %s | %s | %s | %s | %s | %s | %s |" % (i["id"], i["agent"], i.get("kind", ""), i.get("owner") or "NONE",
                                                          i.get("environment", ""), ", ".join(i.get("scopes", [])), n))
    return "\n".join(L) + "\n"


def csv_text(identities, findings):
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(["identity", "agent", "kind", "owner", "environment", "findings"])
    for i in identities:
        w.writerow([i["id"], i["agent"], i.get("kind", ""), i.get("owner") or "", i.get("environment", ""),
                    " ".join(sorted(f.rule for f in findings if f.identity == i["id"]))])
    return buf.getvalue()
