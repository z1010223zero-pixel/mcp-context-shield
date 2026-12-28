# Independent Audit & Review Tracker

## Workflow Rules
- **Development (`main`)**: Maintained by Gemini.
- **Independent Audit (`dot-audit` -> `DOT-REVIEW.md`)**: Initialized and maintained exclusively by Dot. Never create, overwrite, reset, or merge `dot-audit` into `main` from the development side.
- **Status Lifecycle**:
  - `OPEN`: Newly logged finding from `dot-audit/DOT-REVIEW.md` after independent verification.
  - `READY_FOR_REVIEW`: Fix committed on `main` with reproducible verification commands, outputs, and explicitly listed untested items.
  - `VERIFIED`: Marked **only** after Dot's independent re-verification.
  - `REOPENED`: Marked when Dot's re-verification fails.
  - `WONTFIX / DISPUTED`: Documented technical disagreement with evidence (never silently ignored).

## Issue Log

| DOT ID | Severity | Review SHA | Summary | Fix SHA | Changed Files | Verification Command & Result | Untested / Scope Limits | Status |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| *(pending initial `dot-audit/DOT-REVIEW.md`)* | — | — | Awaiting first independent audit by Dot | — | — | — | — | `OPEN` |
