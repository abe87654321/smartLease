# Compute Lease Platform — opencode build kit

Copy these files into the root of a new, empty git repository, then run `opencode` there.

| File | Purpose |
|---|---|
| `AGENTS.md` | Rules opencode loads automatically: priorities, commands, 12 hard security rules, conventions |
| `docs/DESIGN.md` | Product/API spec v1.1 (behaviour) |
| `docs/IMPLEMENTATION.md` | How to build: stack, layout, data model, algorithms, security invariants, task list |
| `docs/PROGRESS.md` | Task status, updated by the agent |
| `docs/DECISIONS.md` | Deviations, new dependencies, answers to open questions |
| `.opencode/agents/security-reviewer.md` | Read-only subagent that reviews sensitive diffs |

Suggested first prompt in opencode:

> Read AGENTS.md, docs/DESIGN.md and docs/IMPLEMENTATION.md. Then start task A0-01. Write the acceptance tests first, run `make check`, and update docs/PROGRESS.md.

After each sensitive task:

> @security-reviewer review the diff for this task.

Answer the open questions in `docs/IMPLEMENTATION.md` §12 (in `docs/DECISIONS.md`) before task A1-06.
