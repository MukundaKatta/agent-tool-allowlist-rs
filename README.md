# agent-tool-allowlist

[![CI](https://github.com/MukundaKatta/agent-tool-allowlist-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/MukundaKatta/agent-tool-allowlist-rs/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](./LICENSE)

A small, dependency-free **allowlist / blocklist guard for LLM agent tool calls**, written in Rust.

When an LLM agent can invoke tools (functions, shell commands, API calls), you
usually want a policy layer that decides *which* tools are permitted **before**
they are dispatched. `agent-tool-allowlist` is exactly that layer: pick an
allow-all or deny-all default, then block or allow individual tools by name, and
gate dispatch with a single `check` call.

## Features

- **Two policy modes**
  - `AllowAll` — every tool is permitted except those you explicitly block.
  - `DenyAll` — every tool is denied except those you explicitly allow (fail closed).
- **Fast checks** backed by a `HashSet`.
- **Ergonomic gating** — `check` returns a `ToolDenied` error implementing
  `std::error::Error`, so it composes with the `?` operator.
- **Built-in audit log** of denied tool calls.
- **Bulk and runtime updates** — `block_many` / `allow_many` / `remove`, plus
  convenience constructors `allow_all_except` / `deny_all_except`.
- **Zero external dependencies.** `#![forbid(unsafe_code)]`.

## Installation

```toml
[dependencies]
agent-tool-allowlist = "0.1"
```

Or pin to the Git repository while it is developed from source:

```toml
[dependencies]
agent-tool-allowlist = { git = "https://github.com/MukundaKatta/agent-tool-allowlist-rs" }
```

## Usage

### Deny-all with an explicit allowlist (recommended)

```rust
use agent_tool_allowlist::ToolAllowlist;

// Nothing runs unless explicitly allowed.
let mut guard = ToolAllowlist::deny_all_except(["search", "calculator"]);

assert!(guard.is_allowed("search"));
assert!(!guard.is_allowed("delete_database"));
```

### Allow-all with a blocklist

```rust
use agent_tool_allowlist::ToolAllowlist;

let mut guard = ToolAllowlist::allow_all();
guard.block("shutdown").block("rm"); // chainable

assert!(guard.is_allowed("read_file"));
assert!(!guard.is_allowed("shutdown"));
```

### Gating dispatch with `?`

```rust
use agent_tool_allowlist::{ToolAllowlist, ToolDenied};

fn dispatch(guard: &mut ToolAllowlist, tool: &str) -> Result<String, ToolDenied> {
    guard.check(tool)?;              // returns Err(ToolDenied) if not permitted
    Ok(format!("executed `{tool}`"))
}

let mut guard = ToolAllowlist::deny_all();
guard.allow("search");

assert!(dispatch(&mut guard, "search").is_ok());
assert!(dispatch(&mut guard, "delete").is_err());

// Denied calls are recorded for auditing.
assert_eq!(guard.denied_log(), &["delete".to_string()]);
```

A runnable version of this lives in [`examples/dispatch_guard.rs`](./examples/dispatch_guard.rs):

```console
$ cargo run --example dispatch_guard
OK    executed `search`
OK    executed `calculator`
DENY  tool 'delete_database' denied: tool is not in allowlist

Denied calls this session: ["delete_database"]
Active policy: deny-all
```

## API overview

### `ToolAllowlist`

| Method | Description |
| --- | --- |
| `allow_all()` | Allow-all guard (block specific tools). |
| `deny_all()` | Deny-all guard (allow specific tools). Also `default()`. |
| `allow_all_except(iter)` | Allow-all guard pre-loaded with a blocklist. |
| `deny_all_except(iter)` | Deny-all guard pre-loaded with an allowlist. |
| `block(tool)` / `allow(tool)` | Add a tool to the listed set (chainable). |
| `block_many(iter)` / `allow_many(iter)` | Add several tools at once. |
| `remove(tool) -> bool` | Remove a tool from the listed set. |
| `is_allowed(tool) -> bool` | Whether the tool is permitted. |
| `is_denied(tool) -> bool` | Inverse of `is_allowed`. |
| `check(tool) -> Result<(), ToolDenied>` | Gate dispatch; logs denials. |
| `mode() -> AllowlistMode` | The active policy mode. |
| `denied_log() -> &[String]` | Audited denied calls (in order). |
| `clear_denied_log()` | Reset the audit log. |
| `list_size()` / `is_empty()` | Size of the listed set. |
| `listed()` | Iterate over the listed names. |

### `AllowlistMode`

`AllowAll` or `DenyAll`. `Copy`, comparable, and `Display` (`"allow-all"` / `"deny-all"`).

### `ToolDenied`

Error returned by `check`, with public `tool_name` and `reason` fields. Implements
`std::error::Error` and `Display`.

## Development

```console
cargo build
cargo test            # unit, integration, and doc tests
cargo fmt --check
cargo clippy --all-targets -- -D warnings
```

## License

Licensed under the [MIT License](./LICENSE).
