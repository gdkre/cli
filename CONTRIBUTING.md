# Contributing to GDK CLI

Thanks for contributing to `gdk-cli` and `gdk-install`.

## Prerequisites

- **Rust** (Edition 2024 / stable toolchain via [rustup](https://rustup.rs))

## Guidelines

- Follow [Google's Rust Style Guide](https://google.github.io/styleguide/rustguide.html) for Rust formatting and style.
- Preserve strict `stdout` / `stderr` separation when `--json` is passed: `stdout` must emit a single valid JSON envelope and logs/progress must go strictly to `stderr`.
- Keep exit codes deterministic (`0` success, `2` invalid usage, `3` auth/license required, `4` not found, `5` runtime/engine failure).
- Use `example.*` and `example.com` for placeholder plugin IDs, organizations, and emails in tests and examples.
- Keep commits and pull requests focused on a single change with clear, concise descriptions.
- Format commit subjects as `<module>: <verb> <summary>` in lowercase imperative form (for example, `auth: fix windows browser callback quoting` or `install: sort versions by semver`), using a module prefix such as `cli`, `install`, `auth`, `plugins`, `mcp`, `scripts`, `packaging`, `ci`, `docs`, or `deps`.
- Do not commit temporary files, build artifacts, or credentials (use `tmp/` locally if needed, only `tmp/.gitkeep` stays tracked).

## Building & Testing

Run checks from the repository root:

```sh
cargo test --locked --workspace
cargo clippy --locked --workspace --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --locked --workspace --no-deps
python3 packaging/generate_package_manifests.py --self-test
```

## License

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in the work by you, as defined in the Apache-2.0 license, shall be
dual licensed under the [Apache License, Version 2.0](LICENSE-APACHE) and the
[MIT License](LICENSE-MIT), without any additional terms or conditions.
