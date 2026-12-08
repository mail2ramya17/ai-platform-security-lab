#!/usr/bin/env python3
"""
Authorization matrix test: every identity x every endpoint, compared to expected.
Catches horizontal (IDOR) and vertical (BFLA) access-control flaws.
Exit code 1 if any cell is wrong -> drop straight into a CI gate.

Usage: python3 scripts/authz_matrix.py [base_url]
"""
import sys
import urllib.error
import urllib.request

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://localhost:8080"

IDENTITIES = {"anon": None, "alice": "token-alice", "bob": "token-bob", "admin": "token-admin"}

# (method, path, {identity: allowed?})  -- alice/admin are org acme, bob is globex
MATRIX = [
    ("GET", "/api/jobs/101", {"anon": False, "alice": True, "bob": False, "admin": True}),
    ("GET", "/api/jobs/102", {"anon": False, "alice": False, "bob": True, "admin": False}),
    ("GET", "/api/admin/users", {"anon": False, "alice": False, "bob": False, "admin": True}),
    ("POST", "/api/admin/rotate-model-key", {"anon": False, "alice": False, "bob": False, "admin": True}),
]


def call(method, path, token):
    req = urllib.request.Request(BASE + path, method=method, data=b"" if method == "POST" else None)
    req.add_header("User-Agent", "authz-matrix/1.0")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code


def main():
    failures = 0
    print(f"{'endpoint':<40}{'who':<8}{'status':<8}{'expected':<10}result")
    for method, path, expect in MATRIX:
        for who, token in IDENTITIES.items():
            status = call(method, path, token)
            allowed = 200 <= status < 300
            ok = allowed == expect[who]
            failures += not ok
            kind = ""
            if not ok and allowed:
                kind = "  <-- VERTICAL (BFLA)" if "admin" in path else "  <-- HORIZONTAL (IDOR)"
            print(f"{method + ' ' + path:<40}{who:<8}{status:<8}{'allow' if expect[who] else 'deny':<10}"
                  f"{'PASS' if ok else 'FAIL'}{kind}")
    print(f"\n{failures} failure(s)")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
