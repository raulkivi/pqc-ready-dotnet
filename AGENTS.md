# AGENTS.md

Last changed: 2027-01-01 · Source: https://github.com/raulkivi/pqc-ready-dotnet

PQC-readiness analyzer and CBOM tool for .NET: `PqcReady.Core`, `PqcReady.Analyzers` (Roslyn), `PqcReady.Tool` (`pqc-ready`).

## Rules
- US English in all prose, comments and commit messages. `.codespellrc` and the spelling workflow check commit messages and added lines; put a proper name in backticks or add `codespell:ignore <word>` on the line.
- TDD: write the failing analyzer test first (`Microsoft.CodeAnalysis.CSharp.Analyzer.Testing`). One rule per class. The algorithm catalog is data, not code.
- SOLID and CUPID: small classes, one reason to change, no framework magic beyond Roslyn's.
- Classifications come only from CNSS Policy 15 (CNSA 1.0 and 2.0), NIST IR 8547 final, the NSA advisory PP-26-4956, the NSA CNSA 2.0 FAQ and the US Government follow-up joint statement of 2026-12-30; cite the document and its table row or section in the catalog entry. No guessed policy.
- Analyzer package targets `netstandard2.0`; tool and samples target .NET 10.
- Public repo: no employer, no internal systems, no location.
- Task plans, review notes and spike findings go in `docs/notes/`, which is ignored. Tracked docs are for users and are named for their content, not a task number.
- `CHANGELOG.md` `[Unreleased]` gets a line for every user-visible change in the same commit.

## Writing style
- No filler. One sentence per idea. State the fact, then stop.
- Comments explain why, not what.
