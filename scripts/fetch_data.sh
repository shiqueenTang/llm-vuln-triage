#!/usr/bin/env bash
# Download the public data the knowledge base is built from.
# Everything lands in data/raw/ and is treated as untrusted input:
# it is only parsed (with `python -I`), never executed.
#
# Needs: curl, unzip, and results/pip-audit.json (run `make scan` first)
# for the list of advisories to fetch from OSV.
set -euo pipefail
cd "$(dirname "$0")/.."

RAW=data/raw
UA="llm-vuln-triage-data-fetch/0.1"
mkdir -p "$RAW/cwe" "$RAW/kev" "$RAW/epss" "$RAW/osv"
TODAY=$(date -u +%Y-%m-%d)

echo "CWE list (MITRE)"
curl -fsSL --retry 5 --retry-all-errors --retry-delay 3 -A "$UA" -o "$RAW/cwe/cwec_latest.xml.zip" https://cwe.mitre.org/data/xml/cwec_latest.xml.zip
rm -f "$RAW"/cwe/*.xml
unzip -o -q "$RAW/cwe/cwec_latest.xml.zip" -d "$RAW/cwe"

echo "CISA KEV catalog"
curl -fsSL --retry 5 --retry-all-errors --retry-delay 3 -A "$UA" -o "$RAW/kev/known_exploited_vulnerabilities-$TODAY.json" \
  https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json

echo "OSV advisories for the pip-audit findings"
.venv/bin/python -I scripts/list_advisories.py results/pip-audit.json > "$RAW/osv/ids.txt"
while read -r id; do
  curl -fsSL --retry 5 --retry-all-errors --retry-delay 3 -A "$UA" -o "$RAW/osv/$id.json" "https://api.osv.dev/v1/vulns/$id"
done < "$RAW/osv/ids.txt"
# The GitHub (GHSA) records carry CWE IDs and a severity; the PYSEC ones do not.
.venv/bin/python -I scripts/list_advisories.py --ghsa "$RAW/osv" > "$RAW/osv/ghsa-ids.txt"
while read -r id; do
  curl -fsSL --retry 5 --retry-all-errors --retry-delay 3 -A "$UA" -o "$RAW/osv/$id.json" "https://api.osv.dev/v1/vulns/$id"
done < "$RAW/osv/ghsa-ids.txt"

echo "EPSS scores (FIRST API) for the CVEs in those advisories"
CVES=$(.venv/bin/python -I scripts/list_advisories.py --cves "$RAW/osv")
curl -fsSL --retry 5 --retry-all-errors --retry-delay 3 -A "$UA" -o "$RAW/epss/first-epss-$TODAY.json" \
  "https://api.first.org/data/v1/epss?cve=$CVES&limit=500"

echo "done: $(ls "$RAW/osv" | wc -l | tr -d ' ') OSV files, snapshot date $TODAY"
