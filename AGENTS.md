# Repository Guidelines

## Project Structure

All three Python modules live at the repository root. `ssh_audit.py` handles SSH
alias discovery, parallel execution, reporting, and exit codes. The two entry
points, `ssh_nginx.py` and `ssh_sshhole.py`, each define a read-only shell
probe (`PROBE`), a results parser (`findings`), and CLI help (`HELP`).
Keep checker-specific logic in those files and reuse `run_check()` for transport.

## Development Commands

Use Python 3.10+ and the OpenSSH client. There is no build step. The SSHhole
checker uses the standard library. For nginx, `uv` installs Rich from the
script's inline dependency declaration.

- `python3 ssh_sshhole.py --help` shows the SSHhole statuses and exit codes.
- `uv run ssh_nginx.py --help` shows the nginx checker’s options.
- `python3 ssh_sshhole.py --list` lists literal aliases from `~/.ssh/config`
  and its included files without connecting.

For a live check, specify an authorized host explicitly, for example
`uv run ssh_nginx.py lab-host`. **Omitting the host runs the audit against
every discovered alias.** Keep probes read-only and preserve strict host key
checking.

## Coding Style

Use four spaces, type annotations on function signatures, `snake_case` for
functions and variables, and `UPPER_CASE` for constants. Keep embedded shell
compatible with `sh`. No formatter or linter is configured.

## Testing Guidelines

Run `python3 -m py_compile ssh_audit.py ssh_nginx.py ssh_sshhole.py` to check
syntax, then run both help commands above. There is no automated test suite
or coverage threshold.

For parser changes, call `findings()` with synthetic output. Check that an
empty response produces `UNKNOWN`. For reporting changes, verify that
redirected stdout contains only TSV with the columns `SSH_ALIAS`, `STATUS`,
and `DETAILS`. Diagnostics and the summary belong on stderr.

## Commits and Pull Requests

The only commit is `init`, so there is no established message format. Use
a short imperative subject, such as `Handle recursive SSH includes`. In the
PR, describe the behavior change, note any status or exit-code changes,
and list the checks you ran. Redact hostnames and account names from examples.
