from dataclasses import dataclass
from datetime import date

RULES = {
    "AII-001": ("high", "No owner", "Name a person or team who answers for this identity."),
    "AII-002": ("medium", "No expiry date", "Give every agent credential an expiry and a rotation date."),
    "AII-003": ("medium", "Not used for 60 days or more", "Confirm the agent still needs it. Remove it if not."),
    "AII-004": ("high", "Same credential used by more than one agent", "Give each agent its own identity so access and audit trails are separate."),
    "AII-005": ("high", "Wildcard or admin scope", "Replace it with the narrowest scopes the agent needs."),
    "AII-006": ("high", "Agent runs on a person's token", "Use a service identity. A person's token carries all of that person's access and leaves with them."),
    "AII-007": ("critical", "Used after it expired", "Expiry is not enforced. Revoke it and find out why it still works."),
    "AII-008": ("low", "Created more than 180 days ago", "Rotate it."),
    "AII-009": ("medium", "Never used", "A credential nobody uses is risk with no value. Remove it."),
}
BROAD = ("*", "admin", "owner", "root")


@dataclass(frozen=True)
class Finding:
    rule: str
    identity: str
    detail: str

    @property
    def severity(self):
        return RULES[self.rule][0]

    @property
    def title(self):
        return RULES[self.rule][1]

    @property
    def fix(self):
        return RULES[self.rule][2]


def _d(s):
    return date.fromisoformat(s) if s else None


def _broad(scope):
    s = scope.lower()
    return s in BROAD or s.endswith(":*") or s.endswith(".*") or s.endswith(":admin") or s.endswith(".admin")


def run_checks(identities, as_of):
    out = []
    by_fp = {}
    for i in identities:
        if i.get("fingerprint"):
            by_fp.setdefault(i["fingerprint"], set()).add(i["agent"])
    for i in identities:
        iid = i["id"]
        created, last, exp = _d(i.get("created")), _d(i.get("last_used")), _d(i.get("expires"))
        if not i.get("owner"):
            out.append(Finding("AII-001", iid, "agent %s" % i["agent"]))
        if exp is None:
            out.append(Finding("AII-002", iid, "kind %s" % i.get("kind")))
        if last is not None and (as_of - last).days >= 60:
            out.append(Finding("AII-003", iid, "last used %s, %d days ago" % (last, (as_of - last).days)))
        agents = by_fp.get(i.get("fingerprint"), set())
        if len(agents) > 1:
            out.append(Finding("AII-004", iid, "shared by " + ", ".join(sorted(agents))))
        broad = [s for s in i.get("scopes", []) if _broad(s)]
        if broad:
            out.append(Finding("AII-005", iid, "scopes " + ", ".join(broad)))
        if i.get("kind") == "user_token":
            out.append(Finding("AII-006", iid, "agent %s" % i["agent"]))
        if exp is not None and last is not None and last > exp:
            out.append(Finding("AII-007", iid, "expired %s, last used %s" % (exp, last)))
        if created is not None and (as_of - created).days > 180:
            out.append(Finding("AII-008", iid, "created %s, %d days ago" % (created, (as_of - created).days)))
        if last is None and created is not None and (as_of - created).days > 30:
            out.append(Finding("AII-009", iid, "created %s, never used" % created))
    order = ["info", "low", "medium", "high", "critical"]
    out.sort(key=lambda f: (-order.index(f.severity), f.identity, f.rule))
    return out
