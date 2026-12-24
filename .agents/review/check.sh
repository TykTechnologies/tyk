#!/usr/bin/env bash
# The mechanical half of the Gateway's pre-review gate (review.gate_script in .agents/profile.yaml): facts about pull requests that need no judgement.
# Prints Markdown. Read-only: gh read commands only. Needs jq, and a gh whose pr checks takes --json.
#
#   check.sh [--wait <minutes>] <pr url> [<pr url> ...]
#
# For each pull request: state, base, head SHA, when CI first saw the head, labels, how many .github/, ci/ and
# go.mod/go.sum files change, every check with its bucket (waited for with --wait), the failing checks split into the systemic list
# and the rest, the annotations of failing check runs (Visor writes its findings there), comments and reviews dated
# against the head, the acceptance criteria table from the body, and the pull request of the same branch name in each
# paired repository. The gate judges each known failure's condition in the profile from these facts; this script does
# not.
#
# Text that comes from GitHub (titles, bodies, comments, annotations) is printed with < and >
# escaped, so the report renders it as text, never as HTML.
#
# The two lists below are copies of .agents/profile.yaml, the source: review.known_failing_checks
# (which says why each entry is there), and repositories plus review.paired_repos. Change the
# profile first; docs/agents/guides_test.go fails when the two differ. Override with KV_SYSTEMIC (check names separated
# by |) and KV_PAIRED (owner/repo, space separated); both are validated before use.
set -euo pipefail

SYSTEMIC=${KV_SYSTEMIC:-'drift / drift-check|dep-guard|Unit Tests|Aggregated CI Status|validate|Visor|SonarCloud Code Analysis'}
PAIRED=${KV_PAIRED:-'TykTechnologies/tyk TykTechnologies/tyk-analytics TykTechnologies/tyk-sink'}

# Plain names joined by |: letters, digits, spaces and - _ / only, so no name is read as regex syntax.
[[ "$SYSTEMIC" =~ ^[A-Za-z0-9\ _/-]+(\|[A-Za-z0-9\ _/-]+)*$ ]] || { echo "KV_SYSTEMIC: check names separated by |" >&2; exit 2; }
read -r -a PAIRED_REPOS <<<"$PAIRED"
for r in "${PAIRED_REPOS[@]}"; do
  [[ "$r" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] || { echo "KV_PAIRED: not owner/repo: $r" >&2; exit 2; }
done

WAIT=0
if [[ "${1:-}" = "--wait" ]]; then
  [[ "${2:-}" =~ ^[0-9]{1,3}$ ]] || { echo "--wait takes whole minutes, 0 to 999" >&2; exit 2; }
  WAIT=$((10#$2)); shift 2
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

# gh pr checks exits 1 when a check fails and 8 when checks are pending, and still prints the JSON. It also exits 1 on
# its own errors with nothing printed: stop then, since an empty list would read as "nothing failing".
checks_json() {
  local out err status=0
  err=$(mktemp)
  out=$(gh pr checks "$NUM" -R "$REPO" --json name,bucket,link 2>"$err") || status=$?
  if jq -e 'type == "array"' >/dev/null 2>&1 <<<"$out"; then echo "$out"
  elif grep -q 'no checks reported' "$err"; then echo '[]'
  else echo "gh pr checks failed (exit $status) for $REPO#$NUM: $(head -1 "$err")" >&2; rm -f "$err"; exit 1; fi
  rm -f "$err"
}

for url in "$@"; do
  parse "$url"
  pr=$(gh api "repos/$REPO/pulls/$NUM")
  read -r head base hb fork < <(jq -r '[.head.sha, .base.ref, .head.ref, (.head.repo.full_name != .base.repo.full_name)] | @tsv' <<<"$pr")
  committed=$(gh api "repos/$REPO/commits/$head" --jq .commit.committer.date)
  seen=$(gh api "repos/$REPO/commits/$head/check-suites?per_page=100" --jq '[.check_suites[].created_at] | min // "never"')
  # The first check suite is created on push, so it dates the head better than the commit, which can be older.
  pushed=${seen/#never/$committed}
  changed_files=$(gh api "repos/$REPO/pulls/$NUM/files" --paginate --jq '.[].filename')
  echo "## $REPO#$NUM"
  jq -r "$ESC"' "- title: \(.title|esc(200))\n- state: \(.state)\(if .draft then " (draft)" else "" end)\n- base: \(.base.ref|esc(200)) <- \(.head.ref|esc(200))\n- url: \(.html_url)"' <<<"$pr"
  echo "- head: $head, committed $committed, first seen by CI $seen"
  echo "- mergeable: $(jq -r '.mergeable_state // "unknown"' <<<"$pr") (dirty means conflicts: GitHub runs no pull_request workflow, so no checks appear)"
  jq -r "$ESC"' "- labels: \([.labels[].name | esc(60)] | if length == 0 then "none" else join(", ") end)"' <<<"$pr"
  echo "- files changed under .github/: $(grep -c '^\.github/' <<<"$changed_files" || true); under ci/: $(grep -c '^ci/' <<<"$changed_files" || true); go.mod or go.sum: $(grep -cE '(^|/)go\.(mod|sum)$' <<<"$changed_files" || true)"
  if [[ "$base" != master && "$base" != main ]]; then
    behind=$(gh api "repos/$REPO/compare/$base...master" --jq .ahead_by 2>/dev/null || echo unknown)
    echo "- $(jq -rn --arg s "$base" "$ESC"'$s|esc(200)') is $behind commits behind master"
  fi

  checks=$(checks_json)
  if [[ "$WAIT" != 0 ]]; then
    end=$(( $(date +%s) + WAIT * 60 ))
    while [[ "$(jq 'length == 0 or any(.[]; .bucket == "pending")' <<<"$checks")" = true && "$(date +%s)" -lt "$end" ]]; do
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
  # One call per failing run, at most ten: annotations have no list endpoint. Runs on the systemic list are left out,
  # except Visor's, whose annotations are its findings.
  # Collected first: with head cutting the list short, pipefail would otherwise add "- none" after real annotations.
  notes=$(gh api "repos/$REPO/commits/$head/check-runs?per_page=100" --paginate --jq '.check_runs[] | select(.conclusion=="failure" or .conclusion=="timed_out") | "\(.id)\t\(.name)"' |
  awk -F'\t' -v s="^($SYSTEMIC)" '$2 ~ /^Visor/ || $2 !~ s' | head -10 |
  while IFS=$'\t' read -r id name; do
    gh api "repos/$REPO/check-runs/$id/annotations?per_page=100" | jq -r --arg n "$name" "$ESC"' .[] | select(.annotation_level!="notice") | "- \($n|esc(80)): \(.annotation_level) \(.path|esc(120)):\(.start_line) :: \(.message|esc(220))"'
  done || true)
  echo "${notes:-- none}"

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
  # The rows of the first table under the heading, never past the next heading. awk reads to the end, so pipefail
  # never sees a SIGPIPE.
  criteria=$(jq -r '.body // ""' <<<"$pr" | tr -d '\r' |
    awk 'done {next} tolower($0) ~ /^###? acceptance criteria/ {f=1; next} f && /^#/ {done=1; next} f && /^\|/ {t=1; if ($0 !~ /^[|: -]+$/) print; next} f && t {done=1}' |
    sed -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g')
  echo "${criteria:-- none}"

  echo
  echo "### Paired repositories"
  hb_e=$(jq -rn --arg s "$hb" "$ESC"'$s|esc(200)')
  # The pull request from a branch of the same name. A fork's branch or a base branch matches unrelated ones, so skip it.
  if [[ "$fork" = true || "$hb" = master || "$hb" = main || "$hb" == release-* ]]; then
    echo "- not checked: the head branch $hb_e is a fork's or a base branch"
  else
    for r in "${PAIRED_REPOS[@]}"; do
      [[ "$r" = "$REPO" ]] && continue
      other=$(gh pr list -R "$r" --head "$hb" --state all --json number,state,baseRefName \
        --jq "$ESC"'.[0] // empty | "#\(.number) \(.state) -> \(.baseRefName|esc(200))"' 2>/dev/null) || other="could not list its pull requests"
      echo "- $r: ${other:-no pull request from a branch named $hb_e}"
    done
  fi
  echo
done
