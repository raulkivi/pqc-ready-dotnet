# Contributing

Last changed: 2026-12-03 · Source: https://github.com/raulkivi/pqc-ready-dotnet

- Write the failing test first. Analyzer tests use `Microsoft.CodeAnalysis.CSharp.Analyzer.Testing`.
- One rule per class. The algorithm catalog is data, not code.
- Use US English in code, comments, documentation and commit messages.
- The Spelling workflow enforces `.codespellrc` on commit messages and added lines.
- Every user-visible change gets a line under `[Unreleased]` in `CHANGELOG.md`, in the same commit.
- Classifications come only from CNSS Policy 15 (the NSA advisory appendix) and NIST IR 8547 final. Cite the table row in the catalog entry.
