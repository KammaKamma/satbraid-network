#!/usr/bin/env bash
#
# Prints a Markdown table of VirusTotal links for every file in a directory. With VT_API_KEY set it
# uploads each file first. Uploads are visible to third parties and cannot be withdrawn: only ever
# point this at files that are being published anyway.
#
# Usage: scripts/virustotal.sh <directory>
set -euo pipefail

dir="${1:?usage: scripts/virustotal.sh <directory>}"
api="https://www.virustotal.com/api/v3"

printf '## VirusTotal\n\n'
if [ -z "${VT_API_KEY:-}" ]; then
    printf 'Not uploaded by this release. A link shows a report once anyone has submitted that file.\n\n'
fi
printf '| File | Report |\n| --- | --- |\n'
for file in "$dir"/*; do
    [ -f "$file" ] || continue
    name="$(basename "$file")"
    case "$name" in SHA256SUMS | *.md | *.sh | *.ps1) continue ;; esac
    hash="$(sha256sum "$file" | cut -d' ' -f1)"
    if [ -n "${VT_API_KEY:-}" ]; then
        # The free tier allows four requests a minute, and files over 32 MB need their own URL.
        url="$api/files"
        if [ "$(wc -c <"$file")" -gt 32000000 ]; then
            url="$(curl -fsS -H "x-apikey: $VT_API_KEY" "$api/files/upload_url" | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"])')"
            sleep 16
        fi
        curl -fsS -H "x-apikey: $VT_API_KEY" -F "file=@$file" "$url" >/dev/null ||
            echo "warning: VirusTotal refused $name" >&2
        sleep 16
    fi
    printf '| `%s` | [report](https://www.virustotal.com/gui/file/%s) |\n' "$name" "$hash"
done
