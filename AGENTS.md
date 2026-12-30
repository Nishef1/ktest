# Agent instructions

## Branching

Work only on `main`. Do not create, switch to, or commit to feature/fix branches
unless the user explicitly asks for one.

## Code style

- Do not write comments in any file. If you wrote a comment, delete it. Compiler
  directives (`//go:build`, `//go:embed`, `//export`, cgo preambles, shebangs)
  are not comments and stay.
- Do not use `any` (Go `any` or `interface{}`, Kotlin `Any`, TypeScript `any`).
  Use concrete types.
