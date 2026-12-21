#!/usr/bin/env bash
# The mechanical half of the Gateway's pre-review gate (review.gate_script in .agents/profile.yaml): facts about pull requests that need no judgement.
# Prints Markdown. Read-only: gh read commands only. Needs gh and jq.
#
#   check.sh [--wait <minutes>] <pr url> [<pr url> ...]
#
# For each pull request: state, base, head SHA, when CI first saw the head, every check with its
# bucket (waited for with --wait), the failing checks split into the systemic list and the rest,
# the annotations of failing check runs (Visor writes its findings there), comments and reviews
# dated against the head, the acceptance criteria table from the body, and the paired
# repositories: a branch of the same name, where its pull request merges, and whether the base
# matches this pull request's base.
#
# Text that comes from GitHub (titles, bodies, comments, annotations) is printed with < and >
# escaped, so the report renders it as text, never as HTML.
#
# The two lists below are copies of .agents/profile.yaml, the source: review.known_failing_checks
# (which says why each entry is there), and repositories plus review.paired_repos. Change the
# profile first, then these. Override with KV_SYSTEMIC (check names separated by |) and KV_PAIRED (owner/repo, space
# separated); both are validated before use.
set -euo pipefail

SYSTEMIC=${KV_SYSTEMIC:-'drift / drift-check|dep-guard|Unit Tests|Aggregated CI Status|validate|Visor'}
PAIRED=${KV_PAIRED:-'TykTechnologies/tyk TykTechnologies/tyk-analytics'}

# Plain names joined by |: letters, digits, spaces and - _ / . ( ) only. No other regex syntax.
[[ "$SYSTEMIC" =~ ^[A-Za-z0-9\ _./()-]+(\|[A-Za-z0-9\ _./()-]+)*$ ]] || { echo "KV_SYSTEMIC: check names separated by |" >&2; exit 2; }
read -r -a PAIRED_REPOS <<<"$PAIRED"
for r in "${PAIRED_REPOS[@]}"; do
  [[ "$r" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] || { echo "KV_PAIRED: not owner/repo: $r" >&2; exit 2; }
done

WAIT=0
if [[ "${1:-}" = "--wait" ]]; then
  [[ "${2:-}" =~ ^[0-9]{1,3}$ ]] || { echo "--wait takes whole minutes, 0 to 999" >&2; exit 2; }
  WAIT="$2"; shift 2
fi
[[ $# -ge 1 ]] || { sed -n '2,12p' "$0"; exit 2; }
if ! command -v gh >/dev/null || ! command -v jq >/dev/null; then echo "needs gh and jq" >&2; exit 2; fi

# jq helper: one line of untrusted text, HTML-escaped and cut. The $ belongs to jq.
# shellcheck disable=SC2016
ESC='def esc($n): (. // "") | gsub("[\r\n]+"; " ") | gsub("&"; "&amp;") | gsub("<"; "&lt;") | gsub(">"; "&gt;") | .[0:$n];'

parse() {
  local url=$1
  [[ "$url" =~ ^https://github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)/pull/([0-9]+)$ ]] || { echo "not a pull request url: $url" >&2; exit 2; }
  REPO=${BASH_REMATCH[1]}; NUM=${BASH_REMATCH[2]}
}

# gh pr checks exits 1 when a check fails and 8 when none exist; both still print the JSON.
checks_json() {
  local out
  out=$(gh pr checks "$NUM" -R "$REPO" --json name,bucket,link) || { status=$?; [[ $status -eq 1 || $status -eq 8 ]]; }
  echo "${out:-[]}"
}

for url in "$@"; do
  parse "$url"
  pr=$(gh api "repos/$REPO/pulls/$NUM")
  read -r head base hb < <(jq -r '[.head.sha, .base.ref, .head.ref] | @tsv' <<<"$pr")
  pushed=$(gh api "repos/$REPO/commits/$head" --jq .commit.committer.date)
  seen=$(gh api "repos/$REPO/commits/$head/check-suites?per_page=100" --jq '[.check_suites[].created_at] | min // "never"')
  echo "## $REPO#$NUM"
  jq -r "$ESC"' "- title: \(.title|esc(200))\n- state: \(.state)\(if .draft then " (draft)" else "" end)\n- base: \(.base.ref) <- \(.head.ref)\n- url: \(.html_url)"' <<<"$pr"
  echo "- head: $head, committed $pushed, first seen by CI $seen"
  echo "- mergeable: $(jq -r '.mergeable_state // "unknown"' <<<"$pr") (dirty means conflicts: GitHub runs no pull_request workflow, so no checks appear)"
  if [[ "$base" != master && "$base" != main ]]; then
    behind=$(gh api "repos/$REPO/compare/$base...master" --jq .ahead_by 2>/dev/null || echo unknown)
    echo "- $base is $behind commits behind master"
  fi

  checks=$(checks_json)
  if [[ "$WAIT" != 0 ]]; then
    end=$(( $(date +%s) + WAIT * 60 ))
    while [[ "$(jq '[.[] | select(.bucket=="pending")] | length' <<<"$checks")" != 0 && "$(date +%s)" -lt "$end" ]]; do
      sleep 30; checks=$(checks_json)
    done
  fi
  echo
  echo "### Checks on $head"
  { read -r pend; read -r sys; read -r other; } < <(jq -r --arg s "^($SYSTEMIC)" "$ESC"'
    ([.[] | select(.bucket=="pending")] | length),
    ([.[] | select(.bucket=="fail" and (.name|test($s)))] | map(.name|esc(80)) | join(", ") | if .=="" then "none" else . end),
    ([.[] | select(.bucket=="fail" and (.name|test($s)|not))] | map(.name|esc(80)) | join(", ") | if .=="" then "none" else . end)' <<<"$checks")
  if [[ "$(jq length <<<"$checks")" = 0 ]]; then echo "- none reported"; else jq -r "$ESC"' .[] | "- \(.bucket): \(.name|esc(80)) \(.link|esc(200))"' <<<"$checks"; fi
  echo "- pending: $pend"
  echo "- failing, on the systemic list: $sys"
  echo "- failing, other: $other"

  echo
  echo "### Annotations of failing check runs"
  # One call per failing run that is not on the systemic list, at most ten: annotations have no list endpoint.
  gh api "repos/$REPO/commits/$head/check-runs?per_page=100" --jq '.check_runs[] | select(.conclusion=="failure") | "\(.id)\t\(.name)"' |
  grep -v -E $'\t'"($SYSTEMIC)" | head -10 |
  while IFS=$'\t' read -r id name; do
    gh api "repos/$REPO/check-runs/$id/annotations" | jq -r --arg n "$name" "$ESC"' .[] | select(.annotation_level!="notice") | "- \($n|esc(80)): \(.annotation_level) \(.path|esc(120)):\(.start_line) :: \(.message|esc(220))"'
  done | grep . || echo "- none"

  echo
  echo "### Comments and reviews, against the head ($pushed)"
  # Streamed page by page; ISO dates compare as strings.
  {
    gh api "repos/$REPO/issues/$NUM/comments" --paginate --jq '.[] | [.updated_at, (if .updated_at != .created_at then ", edited" else "" end), .user.login, "comment", .body] | @json'
    gh api "repos/$REPO/pulls/$NUM/reviews" --paginate --jq '.[] | [.submitted_at, "", .user.login, ("review " + .state), .body] | @json'
  } | jq -r --arg p "$pushed" "$ESC"' "- \(.[0]) \(if .[0] > $p then "after" else "BEFORE" end) the head\(.[1]), \(.[2]|esc(60)) \(.[3]): \(.[4]|esc(110))"' | sort
  echo "- inline review comments: $(jq -r .review_comments <<<"$pr") (gh api repos/$REPO/pulls/$NUM/comments --paginate)"

  echo
  echo "### Acceptance criteria table in the body"
  # From the heading, the rows of the first table; stops at the first line after it that is not a row.
  jq -r '.body // ""' <<<"$pr" | tr -d '\r' |
  awk 'tolower($0) ~ /^#{2,3} acceptance criteria/ {f=1; next} f && /^\|/ {t=1; if ($0 !~ /^\| *-/) print; next} f && t {exit}' |
  sed -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g' | grep . || echo "- none"

  echo
  echo "### Paired repositories"
  for r in "${PAIRED_REPOS[@]}"; do
    [[ "$r" = "$REPO" ]] && continue
    other_json=$(gh pr list -R "$r" --head "$hb" --state all --json number,baseRefName,state,headRefOid,mergeCommit --jq '.[0] // empty')
    if gh api "repos/$r/branches/$hb" --jq .name >/dev/null 2>&1; then
      other_pr=$(printf '%s' "${other_json:-null}" | jq -r 'select(. != null) | "#\(.number) \(.state) -> \(.baseRefName)"')
      ob=${other_pr##*-> }
      note=""
      if [[ -n "$other_pr" && "$ob" != "$base" ]]; then note=" (base differs from this pull request's $base)"; fi
      echo "- $r: branch $hb exists; pull request: ${other_pr:-none}$note"
    else
      echo "- $r: no branch $hb"
    fi
    if [[ "$base" != master && "$base" != main ]]; then
      if gh api "repos/$r/branches/$base" --jq .name >/dev/null 2>&1; then echo "  - $r has a branch named $base (this pull request's base)"; else echo "  - $r has no branch named $base"; fi
    fi
  done
  echo
done
