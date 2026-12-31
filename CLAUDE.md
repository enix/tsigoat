# CLAUDE.md

@AGENTS.md

Claude Code also has the skills of `.claude/skills/`: `verify` picks and runs
the checks that a change needs, `release` cuts a release and follows it to
its publication, `deps` runs a dependency round, which every release
starts with, and triages the vulnerabilities. `.claude/settings.json` holds the permissions of the project.
