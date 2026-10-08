# Contributing

Keep contributions focused and coordinate changes to shared API contracts or README setup instructions.

## Branches and changes

- Use a focused feature branch for each change and keep it limited to its purpose.
- Do not rewrite shared history or force-push.
- Coordinate shared API and README changes with affected teammates.
- TM1/TM2 ownership for future feature areas is to be assigned/confirmed by the team.

## Review and validation

- Inspect `git status` and the complete diff before committing.
- Review generated and untracked files; stage only files that belong to the change.
- Run relevant frontend and backend tests. Run `npm run build` when changing frontend code.
- Run `git diff --check` before committing.
- Do not commit unrelated changes.

## Commits

- Use clear conventional-style messages consistent with repository history, such as `feat: add assessment lifecycle workflows` or `docs: clarify local setup`.
- Do not amend or otherwise rewrite history unless the project lead explicitly requires it.
- Do not add AI attribution trailers.

## Secrets and local data

- Never commit `.env` files, credentials, API keys, tokens, or local databases.
- Use `.env.example` for non-secret configuration templates only.
- Keep a separate local SQLite database per developer. Do not manually modify shared database state.
- Use Alembic migrations for schema changes; do not commit SQLite database files.

## Testing and handoff

- Run relevant frontend and backend tests; run the frontend build when frontend code changes.
- Before handoff, summarize what changed, list validation performed, and identify anything the next teammate needs to know.
- Coordinate shared README or API contract changes with affected teammates.
