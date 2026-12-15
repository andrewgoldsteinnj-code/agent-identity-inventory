"""Make inventory stubs from MCP-style config files. Secret values are hashed, never stored or shown."""
import hashlib
import json
import os
import re

KEYWORDS = re.compile(r"(token|key|secret|password|pat)$", re.I)
SKIP = {".git", "node_modules", ".venv", "__pycache__"}


def discover(root):
    stubs = []
    for dp, dns, fns in os.walk(root):
        dns[:] = sorted(d for d in dns if d not in SKIP)
        for fn in sorted(fns):
            if not (fn.endswith(".json") and ("mcp" in fn.lower() or fn == "claude_desktop_config.json")):
                continue
            path = os.path.join(dp, fn)
            if os.path.islink(path) or os.path.getsize(path) > 1_000_000:
                continue
            try:
                cfg = json.load(open(path, encoding="utf-8"))
            except ValueError:
                continue
            servers = cfg.get("mcpServers", {}) if isinstance(cfg, dict) else {}
            for name, s in sorted(servers.items()):
                for k, v in sorted((s.get("env") or {}).items() if isinstance(s, dict) else []):
                    if KEYWORDS.search(k) and isinstance(v, str) and v and not v.startswith("$"):
                        stubs.append({"id": "found-%s-%s" % (name, k.lower()), "agent": name, "kind": "api_key",
                                      "owner": None, "environment": "unknown", "created": None, "last_used": None,
                                      "expires": None, "scopes": [], "source": os.path.relpath(path, root),
                                      "fingerprint": hashlib.sha256(v.encode()).hexdigest()[:12]})
    return stubs
