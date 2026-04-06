# security-checker

A Claude Code plugin that scans your project for security vulnerabilities and helps you fix them.

## Installation

```bash
/install security-checker
```

Or manually: copy this directory to your Claude Code plugins folder and run `/install` from the plugin directory.

## Supported Stacks

- **JS/Node** — npm audit + semgrep
- **Java** — semgrep + OWASP Dependency-Check
- **PHP/MySQL** — semgrep + phpcs-security-audit
- **Web server** (optional) — nikto

## Commands

### `/check-security [--stack <stack>] [--url <url>]`

Scans the project and saves a report to `docs/security/YYYY-MM-DD-security-report.md`.

Missing tools are installed automatically. Stack is auto-detected from project files (`package.json`, `pom.xml`, `composer.json`). Use `--stack` to override.

### `/write-plan`

Reads the latest report and presents an interactive list of vulnerabilities with their proposed fixes. You choose which ones to include in the fix plan. Skipped items are recorded as accepted risks with optional justification.

Saves the plan to `docs/security/YYYY-MM-DD-fix-plan.md`.

### `/execute-plan`

Reads the latest fix plan and applies each fix to your local source files (with confirmation per fix). Server/web findings are shown as diffs only — you apply those manually.

## Pre-commit Hook (optional)

Blocks commits when unresolved CRITICAL vulnerabilities exist. To activate, add to `.claude/settings.json` in your project:

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [{ "type": "command", "command": "bash .claude/hooks/pre-commit-security.sh" }]
      }
    ]
  }
}
```

Then copy `hooks/pre-commit-security.sh` from this plugin to `.claude/hooks/` in your project.
