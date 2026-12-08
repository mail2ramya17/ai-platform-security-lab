#!/usr/bin/env bash
# Multi-cloud posture with open-source tools (Prowler covers AWS, GCP and Azure).
# Use free-tier / sandbox accounts with READ-ONLY credentials:
#   AWS:   SecurityAudit + ViewOnlyAccess managed policies
#   GCP:   roles/viewer + roles/iam.securityReviewer
#   Azure: Reader + Security Reader
set -euo pipefail
OUT=./posture/output
mkdir -p "$OUT"

# pip install prowler   (or: docker run -it toniblyx/prowler)
prowler aws   --compliance cis_2.0_aws          -M csv json-ocsf -o "$OUT" || true
prowler gcp   --project-ids "${GCP_PROJECT:?set GCP_PROJECT}" -M csv -o "$OUT" || true
prowler azure --az-cli-auth                      -M csv -o "$OUT" || true

# Focus areas from the brief: IAM over-privilege, network exposure, logging gaps
for f in "$OUT"/*.csv; do
  echo "== $f"
  grep -iE 'FAIL' "$f" | grep -iE 'iam|admin|wildcard|0\.0\.0\.0|public|logging|cloudtrail|flow' \
    | cut -d';' -f1-12 | head -n 25 || true
done

# Unused-permission evidence (AWS): IAM Access Analyzer
#   aws accessanalyzer create-analyzer --analyzer-name org-unused --type ACCOUNT_UNUSED_ACCESS
#   aws accessanalyzer list-findings-v2 --analyzer-arn <arn>
# GCP: gcloud recommender recommendations list --recommender=google.iam.policy.Recommender ...
# Azure: az advisor recommendation list --category Security
