# Code Review

Inspect changes using read-only tools before recommending edits.

## Procedure

1. Run `git_audit` in `status` and `diff` modes to identify touched files and scope.
2. Read the surrounding context with `read_file_lines` or `read_code_batch` for every non-trivial change.
3. Use `search_code` to check callers, related tests, and duplicate patterns.
4. Report findings grouped by severity (`critical`, `warning`, `suggestion`) with exact file paths, line ranges, and concrete fixes.
