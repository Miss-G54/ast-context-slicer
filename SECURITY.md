# Security Policy

## Scope & Design

`ast-context-slicer` performs strictly local, read-only syntactic parsing using Python's built-in `ast.parse()` (which never executes code). Malformed files or syntax errors degrade safely to bounded line output without arbitrary execution.

## Reporting a Vulnerability

If you discover a denial-of-service vector, unexpected parser crash, or path-handling bug:
- Open a private **GitHub Security Advisory** in this repository, or
- Email `gemas54@keemail.me` with a minimal reproducible input.
