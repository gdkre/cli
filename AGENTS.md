# Project guidelines

## Rust code style

- Before writing, reviewing, or refactoring Rust code, follow [Google's Rust Style Guide](https://google.github.io/styleguide/rustguide.html).
- Apply the guide's platform-specific rules only to their named platforms, retain this project's Cargo layout, toolchain, and explicit architecture requirements.

## CLI contract

- Preserve strict stdout/stderr separation when `--json` is passed: `stdout` emits only valid JSON envelopes, logs and progress go to `stderr`.
- Keep exit codes deterministic (`0` success, `2` invalid usage, `3` auth/license required, `4` not found, `5` runtime/engine failure).
- Use `example.*` and `example.com` for placeholder IDs, domains, and emails in tests and examples.

## Commit messages

- Format commit subjects as `<module>: <verb> <summary>` in lowercase imperative form (e.g., `auth: fix windows browser callback quoting`, `install: sort versions by semver`).
- Use the narrowest accurate module prefix (`cli`, `install`, `auth`, `plugins`, `mcp`, `scripts`, `packaging`, `ci`, `docs`, `deps`).

## Temporary files

- Put all temporary files and folders in the project-root `tmp/` directory, keep only `tmp/.gitkeep` in Git.
