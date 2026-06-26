# CLAUDE.md

Harness-specific shim — intentionally generic and project-agnostic so it can be dropped into any repo as-is.
It deliberately holds **no project knowledge**.

**The source of truth is this repository's own documentation: the harness-agnostic Markdown files at the
repository root, alongside this file.** At the start of every session, read them and treat them as binding —
they override anything you infer or remember. If this file ever conflicts with them, they win.

Rules of engagement:
- Read the root project docs **before acting**; treat them as your real instructions for this repo.
- Do **not** copy project design, status, or rules into this file or into assistant memory — keep this shim
  empty of project knowledge so it stays reusable, and keep a single authoritative copy in the root docs.
- If a rule must change, change it in the root documentation (with the owner's approval) so every tool and
  teammate sees the one source of truth.

Companion shims for other assistants (e.g. `AGENTS.md`, `copilot-instructions.md`) point to the same root docs.
