"""
Deliberately vulnerable "AI platform" API for local authorization testing.

SECURE=0 (default): contains an IDOR (horizontal) and a BFLA (vertical) flaw.
SECURE=1          : same endpoints with proper object- and function-level checks.

Every request is logged as one JSON line to stdout so Datadog (or `docker logs`)
can parse it: user, role, path, status, decision.
"""
import json
import os
import time

from flask import Flask, abort, g, jsonify, request

app = Flask(__name__)
SECURE = os.getenv("SECURE", "0") == "1"

# Static demo tokens -> identity (stand-in for Okta-issued JWT claims)
TOKENS = {
    "token-alice": {"user": "alice", "role": "user", "org": "acme"},
    "token-bob": {"user": "bob", "role": "user", "org": "globex"},
    "token-admin": {"user": "root", "role": "admin", "org": "acme"},
}

# Model-training jobs owned by different tenants
JOBS = {
    101: {"owner": "alice", "org": "acme", "model": "fraud-v2", "dataset": "s3://acme-pii/train.csv"},
    102: {"owner": "bob", "org": "globex", "model": "churn-v1", "dataset": "gs://globex-raw/events.parquet"},
}


def log(decision, status):
    ident = getattr(g, "ident", None) or {}
    print(json.dumps({
        "ts": time.time(),
        "service": "ai-api",
        "user": ident.get("user"),
        "role": ident.get("role"),
        "method": request.method,
        "path": request.path,
        "status": status,
        "decision": decision,
        "client_ip": request.headers.get("X-Forwarded-For", request.remote_addr),
        "ua": request.headers.get("User-Agent"),
    }), flush=True)


@app.before_request
def authenticate():
    if request.path == "/health":
        return
    auth = request.headers.get("Authorization", "")
    g.ident = TOKENS.get(auth.removeprefix("Bearer ").strip())
    if not g.ident:
        log("deny-authn", 401)
        abort(401)


@app.get("/health")
def health():
    return {"ok": True, "secure_mode": SECURE}


@app.get("/api/jobs/<int:job_id>")
def get_job(job_id):
    job = JOBS.get(job_id)
    if not job:
        log("not-found", 404)
        abort(404)
    # IDOR: in vulnerable mode any authenticated user can read any tenant's job
    if SECURE and job["org"] != g.ident["org"]:
        log("deny-authz-horizontal", 404)  # 404, not 403: don't confirm existence
        abort(404)
    log("allow", 200)
    return jsonify(job)


@app.get("/api/admin/users")
def admin_users():
    # BFLA: vulnerable mode only checks that the caller is logged in
    if SECURE and g.ident["role"] != "admin":
        log("deny-authz-vertical", 403)
        abort(403)
    log("allow", 200)
    return jsonify(sorted({v["user"] for v in TOKENS.values()}))


@app.post("/api/admin/rotate-model-key")
def rotate_key():
    if SECURE and g.ident["role"] != "admin":
        log("deny-authz-vertical", 403)
        abort(403)
    log("allow", 200)
    return {"rotated": True}


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
