# Contributing Guidelines

Contributions to the **Intelligent Web Security System** must follow disciplined engineering, security, and Team Lead review practices across all code, configuration, and documentation updates.

---

## A. Project Contribution Expectations

- Understand the existing architecture, API contracts, and operational boundaries before making changes.
- Keep contributions focused and strictly scoped to the assigned task or approved files.
- Follow established implementation patterns across backend modules, frontend components, migrations, and documentation.
- Avoid unrelated refactoring or unapproved formatting churn outside task scope.
- Document significant technical decisions, known limitations, and handoff notes clearly.

---

## B. Team Identification

- **TM1** — Tharun G
- **TM2** — Rohan M

### Roles & Authority
- **TM2 (Team Lead)** retains final approval authority for:
  - Project scope
  - Architecture
  - Security boundaries
  - Database changes
  - Dependency changes
  - Git publication
  - Deployment
- **TM1** performs assigned implementation, documentation, source review, and verification work.

---

## C. Branch and Code-Change Discipline

- Work only on authorized branches (verify active branch before making changes).
- Inspect the current branch, `HEAD`, remote state, and working-tree status before editing.
- Keep all modifications strictly limited to explicitly approved files.
- Preserve existing unrelated work; never discard or clean another contributor's changes without authorization.
- Avoid destructive Git commands (`reset --hard`, `clean -fd`, `checkout --`).
- Do not rewrite shared history or force-push (`--force`, `--force-with-lease`).
- Coordinate shared API contract, schema, and setup changes with affected teammates.
- Do not add AI attribution trailers to commits.

---

## D. Testing and Verification

Relevant changes must undergo appropriate verification prior to source review:

- **Focused Tests:** Targeted unit or integration tests covering modified components.
- **Full Backend Tests:** Complete Pytest suite (`python -m pytest backend/tests -v`) when applicable.
- **Frontend Tests:** Complete Vitest suite (`npm run test`) when applicable.
- **TypeScript Checks:** `npx tsc --noEmit` when frontend TypeScript code is affected.
- **Production Frontend Build:** `npm run build` when frontend code or build arguments change.
- **Configuration & Documentation Validation:** YAML syntax checks, Markdown code-fence validation, and internal repository link checks.
- **Git Diff Hygiene:** `git diff --check` before staging or committing.

Always report **actual** command outputs and real pass/fail/skipped/not-run counts. Never present expected behavior or historical runs as newly executed verification.

---

## E. Source and Diff Review

Before requesting publication authorization:

- Inspect the exact list of modified and untracked files.
- Review the complete line-by-line source diff (`git diff` / `git diff --cached`).
- Perform a security impact review (CORS, validation, fail-closed error handling, least privilege, and secret protection).
- Confirm that only authorized files were created or modified.
- Explicitly report any unresolved issues, unavailable validators, or skipped/`NOT RUN` checks.

---

## F. Security Boundaries

All contributors must strictly enforce these boundaries:

- **No Secrets in Version Control:** Never commit `.env` files, passwords, API keys, credentials, tokens, or local database files. Use `.env.example` strictly for non-secret configuration templates.
- **No Unauthorized Database Access:** Keep local SQLite databases isolated per developer; never access shared/production databases or run destructive SQL/database operations without explicit approval.
- **Schema Changes via Alembic:** Use Alembic migrations for schema updates; never rely on runtime `create_all()` or commit `*.db` files.
- **No Unauthorized Network Scanning:** Never initiate unauthorized live network scanning or target communication outside explicitly approved offline/authorized scope.
- **No Weakening of Security Controls:** Never disable validation, bypass authorization grants, weaken CORS restrictions, or relax assertions to make tests pass.
- **No Unapproved Structural Changes:** Do not alter dependencies, database schemas, CI workflows, or architecture without explicit Team Lead authorization.
- **No Public Deployment Without Controls:** Never expose the application to public or untrusted networks while authentication, RBAC, and persistent authorization controls remain incomplete.

---

## G. Git Publication Approval

Implementation approval authorizes local editing and verification only; it does **not** automatically authorize staging, committing, pushing, or deployment. Publication requires a separate Team Lead authorization step following this sequence:

1. Inspect active branch, `HEAD`, remote state, and working tree.
2. Complete implementation and required verification checks.
3. Review exact diffs and confirm strict file scope.
4. Obtain explicit **TM2 (Team Lead)** approval for Git publication.
5. Stage only explicitly authorized file paths (`git add -- <paths>`).
6. Review the staged diff (`git diff --cached` and `git diff --cached --check`).
7. Commit using the exact Team Lead-approved commit message (no `--amend` on shared history).
8. Push to the target remote branch only with explicit authorization (fast-forward only; never force-push).
9. Verify post-publication local `HEAD`, remote branch SHA synchronization, and a clean working tree.

---

## Handoff Summary Requirements

Before handoff, summarize what changed, list exact verification commands and outcomes, identify any `NOT RUN` checks, and note anything TM2 or the next contributor needs to verify.
