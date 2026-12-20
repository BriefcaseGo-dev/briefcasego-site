#!/usr/bin/env python3
"""Pre-publish security checks for the briefcasego.com static site.

Run from the repo root:   python3 .github/scripts/security_check.py
Exit code 0 = all checks pass, 1 = at least one failure.

Checks (each maps to a finding from the 2026-12-20 security audit):
  secrets        no credential-shaped strings in any tracked file
  sensitive      no private working files tracked (CLAUDE.md, .claude/, .env, keys)
  insecure-load  no http:// in src= / action= / stylesheet links (mixed content)
  tab-nabbing    every static <a target="_blank"> carries rel="noopener"
  analytics      every index.html carries the Cloudflare beacon (site convention)
  commit-email   commits after BASELINE use a GitHub noreply author email
  denylist       optional: no personal strings from a local, untracked list

Matched secret values are never printed, only their file, line and kind.
"""
import os
import re
import subprocess
import sys

# Last commit authored with a personal email, before the repo switched to the
# GitHub noreply address. Only commits after it are checked. If history is
# ever rewritten, update this SHA (or set it to "" to check every commit).
BASELINE = "96716a2"

NOREPLY = re.compile(r"@users\.noreply\.github\.com$")
# GitHub's own web-UI merges are committed as noreply@github.com.
GITHUB_COMMITTER = "noreply@github.com"

SECRET_PATTERNS = {
    "AWS access key": re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"),
    "GitHub token": re.compile(r"\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b|\bgithub_pat_[A-Za-z0-9_]{40,}\b"),
    "OpenAI/Anthropic key": re.compile(r"\bsk-(ant-|proj-)?[A-Za-z0-9_-]{20,}\b"),
    "Stripe secret key": re.compile(r"\b(sk|rk)_live_[A-Za-z0-9]{16,}\b"),
    "Google API key": re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
    "Slack token": re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"),
    "Private key block": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
}

SENSITIVE_PATHS = [
    re.compile(r"(^|/)CLAUDE\.md$"),
    re.compile(r"(^|/)\.claude/"),
    re.compile(r"(^|/)\.env(\..*)?$"),
    re.compile(r"\.(pem|key|p12|pfx)$"),
    re.compile(r"(^|/)id_(rsa|ed25519|ecdsa)$"),
]

INSECURE_LOAD = re.compile(
    r"""<(?:script|img|iframe|source|audio|video|embed)\b[^>]*\bsrc\s*=\s*["']http://"""
    r"""|<form\b[^>]*\baction\s*=\s*["']http://"""
    r"""|<link\b[^>]*\bhref\s*=\s*["']http://""",
    re.IGNORECASE,
)
ANCHOR_BLANK = re.compile(r"<a\b[^>]*\btarget\s*=\s*[\"']_blank[\"'][^>]*>", re.IGNORECASE)
REL_NOOPENER = re.compile(r"\brel\s*=\s*[\"'][^\"']*\bnoopener\b", re.IGNORECASE)

# Personal strings that must never be published. Kept OUTSIDE this public
# repo (listing them here would publish them). One string per line, '#' comments.
DEFAULT_DENYLIST = os.path.expanduser("~/briefcasego/content-planning/tools/security-denylist.txt")


def git(*args):
    return subprocess.run(["git", *args], capture_output=True, text=True, check=True).stdout


def tracked_files():
    return [p for p in git("ls-files", "-z").split("\0") if p]


def read_text(path):
    try:
        with open(path, "rb") as f:
            data = f.read()
    except OSError:
        return None
    if b"\0" in data[:8192]:  # binary (images)
        return None
    return data.decode("utf-8", errors="replace")


def line_of(text, pos):
    return text.count("\n", 0, pos) + 1


def check_secrets(files, texts):
    out = []
    for path in files:
        text = texts.get(path)
        if text is None:
            continue
        for kind, rx in SECRET_PATTERNS.items():
            for m in rx.finditer(text):
                out.append(f"{path}:{line_of(text, m.start())}: possible {kind} (value not shown)")
    return out


def check_sensitive(files):
    return [f"{p}: private working file is tracked; remove it with git rm --cached"
            for p in files if any(rx.search(p) for rx in SENSITIVE_PATHS)]


def check_insecure_load(files, texts):
    out = []
    for path in files:
        if not path.endswith(".html") or texts.get(path) is None:
            continue
        for m in INSECURE_LOAD.finditer(texts[path]):
            out.append(f"{path}:{line_of(texts[path], m.start())}: resource loaded over http://")
    return out


def check_tab_nabbing(files, texts):
    out = []
    for path in files:
        if not path.endswith(".html") or texts.get(path) is None:
            continue
        for m in ANCHOR_BLANK.finditer(texts[path]):
            if not REL_NOOPENER.search(m.group(0)):
                out.append(f"{path}:{line_of(texts[path], m.start())}: target=\"_blank\" link without rel=\"noopener\"")
    return out


def check_analytics(files, texts):
    return [f"{p}: missing Cloudflare Web Analytics beacon"
            for p in files
            if os.path.basename(p) == "index.html" and texts.get(p) is not None
            and "cloudflareinsights" not in texts[p]]


def check_commit_emails(baseline=BASELINE):
    rev = f"{baseline}..HEAD" if baseline else "HEAD"
    try:
        log = git("log", "--no-merges", "--format=%h%x09%ae%x09%ce", rev)
    except subprocess.CalledProcessError:
        return [f"cannot read commits {rev} (shallow clone? fetch full history)"]
    out = []
    for line in log.splitlines():
        sha, author, committer = line.split("\t")
        if not NOREPLY.search(author):
            out.append(f"commit {sha}: author email is not a GitHub noreply address")
        if not (NOREPLY.search(committer) or committer == GITHUB_COMMITTER):
            out.append(f"commit {sha}: committer email is not a GitHub noreply address")
    return out


def check_denylist(files, texts, denylist_path):
    if not denylist_path or not os.path.isfile(denylist_path):
        return []
    with open(denylist_path, encoding="utf-8") as f:
        terms = [t.strip() for t in f if t.strip() and not t.lstrip().startswith("#")]
    out = []
    for path in files:
        text = texts.get(path)
        if text is None:
            continue
        low = text.lower()
        for i, term in enumerate(terms, 1):
            pos = low.find(term.lower())
            if pos != -1:
                out.append(f"{path}:{line_of(text, pos)}: matches denylist entry #{i}")
    return out


def run(denylist_path=None, baseline=BASELINE):
    files = tracked_files()
    texts = {p: read_text(p) for p in files}
    results = {
        "secrets": check_secrets(files, texts),
        "sensitive": check_sensitive(files),
        "insecure-load": check_insecure_load(files, texts),
        "tab-nabbing": check_tab_nabbing(files, texts),
        "analytics": check_analytics(files, texts),
        "commit-email": check_commit_emails(baseline),
        "denylist": check_denylist(files, texts, denylist_path),
    }
    failed = False
    for name, problems in results.items():
        status = "FAIL" if problems else "ok"
        print(f"[{status:>4}] {name}")
        for p in problems:
            print(f"       {p}")
        failed = failed or bool(problems)
    if denylist_path and not os.path.isfile(denylist_path):
        print("       (denylist: no local list found, skipped)")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(run(os.environ.get("SECURITY_DENYLIST", DEFAULT_DENYLIST)))
