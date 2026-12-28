# Aider / Copilot CLI Shell Wrappers & Git Hooks

Captures Aider (`aider`), GitHub Copilot CLI (`gh copilot`), Git commits/checkouts, and terminal build/test exit-code transitions (`non-zero -> 0`).

## Shell Integration

- **bash / zsh:** Add `source /path/to/struggle-shell.sh` to `~/.bashrc` or `~/.zshrc`.
- **PowerShell:** Add `. C:\path\to\struggle-shell.ps1` to `$PROFILE`.

Use `st <command...>` (or `struggle wrap -- <command...>`) to explicitly wrap any build/test command with exact exit-code reporting.

## Git Hooks (Global or Per-Repo)

```sh
git config --global core.hooksPath ~/.struggle/git-hooks
mkdir -p ~/.struggle/git-hooks
cp post-commit post-checkout ~/.struggle/git-hooks/
chmod +x ~/.struggle/git-hooks/post-commit ~/.struggle/git-hooks/post-checkout
```
