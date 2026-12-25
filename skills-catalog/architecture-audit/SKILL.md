# Architecture Audit

Produce a concise map of module boundaries and risks without modifying source files.

## Procedure

1. Call `list_roots` and `find_files` to understand workspace layout and entry points.
2. Call `list_symbols` on core modules to identify public contracts and responsibilities.
3. Batch-read high-centrality files with `read_code_batch`.
4. Summarize layering violations, hidden coupling, and high-impact refactoring candidates.
