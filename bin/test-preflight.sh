#!/usr/bin/env bash
#
# Checks what `task test:local` needs on this machine before it builds anything.
# It installs nothing: it lists every missing dependency with the command that
# installs it on this OS, then exits 1. gotestsum is not checked here;
# test:local installs it with `go install`.
#
# The Python requirements match CI (.github/workflows/ci-tests.yml):
# - Python 3.11 or older, because coprocess/python imports `imp`, removed in 3.12.
# - python3.X-config in a */bin directory on PATH, which dlpython uses to find
#   libpython (dlpython/main.go).
# - protobuf 4.24.4 and setuptools.
#
# Redis must already run on localhost:6379 and the test httpbin on 127.0.0.1:3123
# (or HTTPBIN_IMAGE); the tests use those addresses. It also checks cgo for the
# test plugins, the fixed ports the tests need free, and TMPDIR.

set -uo pipefail

PROTOBUF_VERSION="4.24.4"
REDIS_HOST="127.0.0.1"
REDIS_PORT="6379"

case "$(uname -s)" in
	Darwin) os="macos" ;;
	Linux) os="linux" ;;
	*) os="other" ;;
esac

missing=()

# add <what is missing> <macos hint> <linux hint>
add() {
	local hint
	case "$os" in
		macos) hint="$2" ;;
		linux) hint="$3" ;;
		*) hint="see the macOS or Linux command: $3" ;;
	esac
	missing+=("$1"$'\n'"    $hint")
}

# shellcheck disable=SC2016 # printed for the user to run, not expanded here
brew_python='brew install python@3.11 && export PATH="$(brew --prefix python@3.11)/libexec/bin:$PATH"'
pip_install="python3 -m pip install --no-deps setuptools google 'protobuf==${PROTOBUF_VERSION}'"

if ! command -v go >/dev/null 2>&1; then
	add "go" "brew install go" "install Go from https://go.dev/dl/"
else
	# test:local installs gotestsum with `go install`, which puts it in GOBIN or
	# the first GOPATH's bin; that directory has to be on PATH to run it.
	go_bin="$(go env GOBIN)"
	if [[ -z "$go_bin" ]]; then
		go_bin="$(go env GOPATH)"
		go_bin="${go_bin%%:*}/bin"
	fi
	if [[ ":${PATH:-}:" != *":${go_bin}:"* ]]; then
		add "${go_bin} on PATH (go install puts gotestsum there)" \
			"export PATH=\"${go_bin}:\$PATH\"" \
			"export PATH=\"${go_bin}:\$PATH\""
	fi
fi

command -v jq >/dev/null 2>&1 ||
	add "jq" "brew install jq" "sudo apt-get install jq"

if ! command -v python3 >/dev/null 2>&1; then
	add "python3 (3.11)" \
		"$brew_python" \
		"sudo apt-get install python3.11 python3.11-dev"
else
	py_version="$(python3 -c 'import sys; print("%d.%d" % sys.version_info[:2])')"
	py_minor="${py_version#3.}"
	if [[ "$py_version" != 3.* || "$py_minor" -gt 11 ]]; then
		add "python3 is $py_version; the Python plugin tests need 3.11 or older" \
			"$brew_python" \
			"sudo apt-get install python3.11 python3.11-dev, then put a python3 that is 3.11 first on PATH"
	else
		found_config=""
		IFS=':' read -r -a path_dirs <<<"${PATH:-}"
		for dir in "${path_dirs[@]}"; do
			if [[ "$dir" == */bin && -x "$dir/python${py_version}-config" ]]; then
				found_config="$dir/python${py_version}-config"
				break
			fi
		done
		[[ -n "$found_config" ]] ||
			add "python${py_version}-config (a */bin directory on PATH)" \
				"$brew_python" \
				"sudo apt-get install python${py_version}-dev"

		if ! python3 -c 'import setuptools' >/dev/null 2>&1; then
			add "Python package setuptools" "$pip_install --break-system-packages" "$pip_install"
		fi
		pb_version="$(python3 -c 'import google.protobuf as p; print(p.__version__)' 2>/dev/null)"
		if [[ -z "$pb_version" ]]; then
			add "Python package protobuf ${PROTOBUF_VERSION}" "$pip_install --break-system-packages" "$pip_install"
		elif [[ "$pb_version" != "$PROTOBUF_VERSION" ]]; then
			add "Python package protobuf is $pb_version; CI uses ${PROTOBUF_VERSION}" \
				"$pip_install --break-system-packages" "$pip_install"
		fi
	fi
fi

# listening <host> <port> — whether something accepts TCP connections there.
listening() {
	(exec 3<>"/dev/tcp/$1/$2") 2>/dev/null
}

if ! listening "$REDIS_HOST" "$REDIS_PORT"; then
	add "Redis on ${REDIS_HOST}:${REDIS_PORT}" \
		"start one, for example: task services:up" \
		"start one, for example: task services:up"
fi

# tests/regression proxies to this httpbin (tests/regression/regression_test.go).
httpbin="${HTTPBIN_IMAGE:-127.0.0.1:3123}"
if ! listening "${httpbin%:*}" "${httpbin##*:}"; then
	add "httpbin on ${httpbin} (tests/regression)" \
		"start it: cd docker/services && docker compose up -d httpbin" \
		"start it: cd docker/services && docker compose up -d httpbin"
fi

# The test plugins in test/goplugins are built with -buildmode=plugin, which needs cgo.
if command -v go >/dev/null 2>&1; then
	if [[ "$(go env CGO_ENABLED)" != "1" ]]; then
		add "cgo (go env CGO_ENABLED is not 1; the test plugins need it)" \
			"unset CGO_ENABLED, or: go env -w CGO_ENABLED=1" \
			"unset CGO_ENABLED, or: go env -w CGO_ENABLED=1"
	elif ! command -v "$(go env CC)" >/dev/null 2>&1; then
		add "C compiler $(go env CC) (cgo, for the test plugins)" \
			"xcode-select --install" \
			"sudo apt-get install build-essential"
	fi
fi

# Ports the tests listen on, or expect nothing to listen on, at fixed addresses.
# 16501: the tests use it as a port with nothing behind it.
for port in 6001 6005 6666 8003 8005 16500 16501; do
	listening 127.0.0.1 "$port" || continue
	owner=""
	command -v lsof >/dev/null 2>&1 &&
		owner="$(lsof +c 0 -nP -iTCP:"$port" -sTCP:LISTEN 2>/dev/null | awk 'NR==2 {print $1}')"
	hint="stop ${owner:-the process using it}"
	add "port ${port} must be free${owner:+ (used by ${owner})}" "$hint" "$hint"
done

# On macOS TMPDIR sits behind the /var -> /private/var symlink, and pkg/osutil's
# tests compare a resolved path with the unresolved one.
tmp="${TMPDIR:-/tmp}"
tmp="${tmp%/}"
if [[ -d "$tmp" && "$(cd "$tmp" && pwd -P)" != "$tmp" ]]; then
	add "TMPDIR ${tmp} is a symlinked path (pkg/osutil tests)" \
		"export TMPDIR=\"$(cd "$tmp" && pwd -P)/\"" \
		"export TMPDIR=\"$(cd "$tmp" && pwd -P)/\""
fi

if [[ ${#missing[@]} -gt 0 ]]; then
	echo "test preflight: missing dependencies" >&2
	for item in "${missing[@]}"; do
		echo "  - $item" >&2
	done
	echo "Install them and run the task again. This check installs nothing." >&2
	exit 1
fi

echo "test preflight: ok (python ${py_version}, protobuf ${pb_version}, redis ${REDIS_HOST}:${REDIS_PORT}, httpbin ${httpbin})"
