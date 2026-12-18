#!/usr/bin/env python3
"""Audit Node.js 26 for CVE-2026-143945 (V8 JSON.parse) over SSH."""

import re
import sys

from ssh_audit import Rows, run_check

# https://nodejs.org/en/blog/vulnerability/december-2026-json-parse-vulnerability
FIRST_AFFECTED = (26, 0, 0)
LAST_AFFECTED = (26, 15, 0)

PROBE = r"""
export LC_ALL=C
unset NODE_OPTIONS NODE_V8_COVERAGE NODE_COMPILE_CACHE
emit() { printf '\000nodejs-audit\000%s\000%s\000%s\000' "$1" "$2" "$3"; }
seen='
'
check_binary() {
    # Distinguish a replaced executable still in use from the new one on disk.
    key=$(stat -Lc '%d:%i' "$1" 2>/dev/null) || key=$(realpath "$1" 2>/dev/null) || key=$1
    case "$seen" in *"
$key
"*) return ;; esac
    seen="$seen$key
"
    if [ "$3" = installed ]; then
        if version=$("$1" --version </dev/null); then
            emit version "$2" "$version"
        else
            emit error "$2" "node --version failed (exit $?)"
        fi
        return
    fi

    # Never execute an image discovered via another process. Read the
    # embedded process.release.sourceUrl, including on deleted Linux images.
    version=$(grep -aoE 'https://nodejs[.]org/download/release/v[0-9][[:alnum:].+-]*/node-v' "$1" |
              cut -d/ -f6 | sort -u)
    if [ -n "$version" ]; then
        emit version "$2" "$version"
    else
        emit error "$2" "cannot identify Node.js version from executable"
    fi
}

for name in node nodejs; do
    installed=$(command -v "$name") || installed=
    for path in "$installed" "/usr/bin/$name" "/usr/local/bin/$name" "/opt/homebrew/bin/$name"; do
        [ -f "$path" ] && [ -x "$path" ] && check_binary "$path" "$path" installed
    done
done
for path in "${NVM_DIR:-$HOME/.nvm}"/versions/node/*/bin/node /opt/node*/bin/node; do
    [ -f "$path" ] && [ -x "$path" ] && check_binary "$path" "$path" image
done

if [ -d /proc/self ]; then
    for proc in /proc/[0-9]*; do
        link=$proc/exe
        if path=$(readlink "$link" 2>/dev/null); then
            case "${path% (deleted)}" in
                */node|*/nodejs) check_binary "$link" "$path [$link]" image ;;
            esac
        elif IFS= read -r name 2>/dev/null < "$proc/comm"; then
            case "$name" in
                node|nodejs) emit error "$link" "cannot read executable (try --sudo/--doas)" ;;
            esac
        fi
    done
elif processes=$(ps -Aww -o pid= -o comm=); then
    while read -r pid path; do
        case "$path" in
            /node|/nodejs|/*/node|/*/nodejs) check_binary "$path" "$path [pid $pid]" image ;;
            node|nodejs|*/node|*/nodejs) emit error "pid $pid" "ps did not report an absolute Node.js path" ;;
        esac
    done <<EOF
$processes
EOF
else
    emit error ps "cannot list processes"
fi
emit done "" ""
"""

HELP = """Usage: ssh_nodejs.py [--sudo | --doas] [HOST ...]
       ssh_nodejs.py --list

With no hosts, audit literal Host aliases from ~/.ssh/config and its Includes.
--list prints those aliases without connecting. --sudo/--doas are noninteractive.
Requires local Python 3.10+ and ssh. Stdout is TSV; diagnostics and summary use stderr.

AT_RISK       Node.js 26.0.0 through 26.15.0 inclusive (V8, CVE-2026-143945).
OUT_OF_RANGE  Stable release outside that range. Fixed in 26.15.1 on the 26.x line.
NOT_FOUND     No node/nodejs found in the checked locations or visible processes.
UNKNOWN       SSH/probe error, unreadable version, or prerelease build.

Checks PATH, standard system locations, the current user's nvm and /opt/node*.
Running images are identified via /proc/PID/exe on Linux, on-disk ps paths elsewhere.
Version check only: does not detect vendor backports or test exploitability.
Exit: 2 = any AT_RISK; 1 = errors/UNKNOWN; 0 = otherwise.
"""


def classify_version(value: str) -> tuple[str, str]:
    match = re.fullmatch(r"v?([0-9]+\.[0-9]+\.[0-9]+)", value)
    if not match:
        return "UNKNOWN", f"unrecognized Node.js version: {value!r}"
    version = tuple(map(int, match[1].split(".")))
    status = "AT_RISK" if FIRST_AFFECTED <= version <= LAST_AFFECTED else "OUT_OF_RANGE"
    return status, f"Node.js v{match[1]}"


def findings(output: str, failure: str = "") -> Rows:
    rows = []
    done = False
    for kind, path, value in re.findall(r"\x00nodejs-audit\x00([^\x00]+)\x00([^\x00]*)\x00([^\x00]*)\x00", output):
        if kind == "done":
            done = True
            continue
        status, detail = classify_version(value) if kind == "version" else ("UNKNOWN", value)
        rows.append((status, f"{path}: {detail}".replace("\t", " ").replace("\r", " ").replace("\n", " ")))
    if failure or not done:
        rows.append(("UNKNOWN", failure or "incomplete Node.js probe response"))
    return rows or [("NOT_FOUND", "no node/nodejs found in checked locations or visible processes")]


def main() -> int:
    return run_check(
        help_text=HELP,
        probe=PROBE,
        findings=findings,
        ok_statuses={"OUT_OF_RANGE", "NOT_FOUND"},
    )


if __name__ == "__main__":
    sys.exit(main())
