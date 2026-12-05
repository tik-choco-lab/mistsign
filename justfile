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

# Prepare an npm release on develop. CI stages it after a push to main.
#   just publish status                              # current and next versions (also the default)
#   just publish beta [minor|patch|major] [--push]     # 0.1.1 -> 0.2.0-beta.1 -> 0.2.0-beta.2
#   just publish stable [patch|minor|major] [--push] [--allow-changes]  # 0.2.0-beta.N -> 0.2.0, or 0.1.1 -> 0.1.2
#   just publish beta --dry-run                      # preview the version and commands
# Without --push, the release commit is pushed to develop. With --push, guru also merges it into main.
publish *args:
    node scripts/publish.mjs {{args}}
