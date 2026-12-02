set windows-shell := ["powershell.exe", "-NoLogo", "-NoProfile", "-Command"]

npm := if os() == "windows" { "npm.cmd" } else { "npm" }

# List recipes
default:
    @just --list

# Type-check, test, and build
check:
    {{npm}} run typecheck
    {{npm}} test
    {{npm}} run build

# TODO: Implement release preparation (status | beta | stable).
# Publishing is handled by the release workflow after maintainer approval.
publish:
    @echo "TODO: release preparation is not implemented."
