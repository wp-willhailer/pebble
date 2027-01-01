"""Scan every file in every commit of this repo for secrets, and refuse files that should never be committed.

Run by .github/workflows/secret-scan.yml. Prints the rule, the path and the last 4 characters only, never a value.
Exit 1 = something found. A real hit counts as leaked: rotate the key first, then remove it.
A false alarm or a dead key goes in ALLOW below as (rule, last 4, path), with the reason.
"""
import re
import subprocess
import sys

ALLOW = set()

RULES = {k: re.compile(v) for k, v in {
    "private_key": rb"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----(?:\\n|\s)*[A-Za-z0-9+/=]{40,}",
    "aws_key": rb"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
    "github_token": rb"\bgh[pousr]_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{60,}",
    "model_api_key": rb"\bsk-(?:ant-|proj-)?[A-Za-z0-9_\-]{32,}",
    "stripe": rb"\b[sr]k_live_[A-Za-z0-9]{20,}",
    "resend": rb"\bre_[A-Za-z0-9]{8,}_[A-Za-z0-9]{16,}",
    "supabase_secret": rb"\bsb_secret_[A-Za-z0-9_\-]{20,}",
    "supabase_token": rb"\bsbp_[A-Za-z0-9]{36,}",
    "slack": rb"\bxox[abposr]-[A-Za-z0-9\-]{10,}",
    "google_api": rb"\bAIza[0-9A-Za-z_\-]{35}\b",
    "service_role_jwt": rb"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]*(?:InNlcnZpY2Vfcm9sZS|JzZXJ2aWNlX3JvbGUi|ic2VydmljZV9yb2xlI)[A-Za-z0-9_\-]*\.[A-Za-z0-9_\-]{20,}",
    "db_url_password": rb"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?)://[^:\s/@]+:[^@\s'\"$<{]{6,}@",
    "sendgrid": rb"\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}\b",
    "netlify_token": rb"\bnfp_[A-Za-z0-9]{36,}",
    "generic_assign": rb"(?i)\b(?:api[_-]?key|secret|token|passw(?:or)?d|service_role)[A-Za-z_]*\s*[:=]\s*['\"]([A-Za-z0-9_\-/+=.]{20,})['\"]",
}.items()}
PLACEHOLDER = re.compile(rb"(?i)x{6,}|your[_-]|example|placeholder|changeme|dummy")
PLAIN_NAME = re.compile(rb"[A-Za-z]+[0-9]*(?:[_\-.][A-Za-z]+[0-9]*)+$")  # a key's name, such as a Vault entry, not its value
FORBIDDEN = re.compile(r"(^|/)(\.claude/(.*\.)?settings\.local\.json|\.claude/.*\.local\.[^/]+|CLAUDE\.local\.md|\.env(\.(?!example$)[^/]+)?|[^/]+\.(pem|p12|pfx))$")
SKIP = re.compile(r"(package-lock\.json|yarn\.lock|pnpm-lock\.yaml|\.min\.js)$|(^|/)node_modules/")
MAX_BYTES = 5_000_000


def git(repo, *args):
    return subprocess.run(["git", "-C", repo, *args], capture_output=True, check=True).stdout


def scan(data, path):
    for name, rx in RULES.items():
        for m in rx.finditer(data):
            val = m.group(1) if m.groups() else m.group(0)
            if PLACEHOLDER.search(val) or (name == "generic_assign" and (PLAIN_NAME.match(val) or len(set(val)) < 10)):
                continue
            hit = (name, val[-4:].decode(errors="replace"), path)
            if hit not in ALLOW:
                yield hit


def main(repo):
    paths = {}
    for line in git(repo, "rev-list", "--all", "--objects").splitlines():
        sha, _, path = line.partition(b" ")
        if path:
            paths.setdefault(sha, path.decode(errors="replace"))
    hits = {("forbidden_file", "", p) for p in paths.values() if FORBIDDEN.search(p)}
    count = 0
    with subprocess.Popen(["git", "-C", repo, "cat-file", "--batch"], stdin=subprocess.PIPE, stdout=subprocess.PIPE) as proc:
        for sha, path in paths.items():
            proc.stdin.write(sha + b"\n")
            proc.stdin.flush()
            _, kind, size = proc.stdout.readline().split()
            data = proc.stdout.read(int(size) + 1)[:-1]
            if kind != b"blob" or len(data) > MAX_BYTES or b"\0" in data[:8000] or SKIP.search(path):
                continue
            count += 1
            hits.update(scan(data, path))
    for name, last4, path in sorted(hits):
        print(f"::error::{name} ...{last4} {path}")
    print(f"{count} files read, {len(hits)} found")
    if not count:
        print("::error::nothing was read; the scan did not work")
    return 1 if hits or not count else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "."))
