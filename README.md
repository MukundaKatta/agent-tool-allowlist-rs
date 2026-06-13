# agent-tool-allowlist

An allowlist/blocklist guard for LLM agent tool calls, written in Rust.

When an LLM agent can invoke tools (functions, shell commands, API calls), you
often need a policy layer that decides which tools are permitted before
dispatch. `agent-tool-allowlist` provides a small, dependency-free guard for
exactly that: choose an allow-all or deny-all default, then block or allow
individual tools by name.

## Features

- Two policy modes:
  - **AllowAll** — every tool is permitted except those you explicitly block.
  - **DenyAll** — every tool is denied except those you explicitly allow.
- Fast `is_allowed` checks backed by a `HashSet`.
- `check` returns a `ToolDenied` error (implements `std::error::Error`) for
  ergonomic use with `?`.
- A built-in denied-call log for auditing rejected tool invocations.
- Zero external dependencies.

## Installation

Add the crate to your `Cargo.toml`:

```toml
[dependencies]
agent-tool-allowlist = "0.1"
```

Or, while the crate is developed from source, point at the Git repository:

```toml
[dependencies]
agent-tool-allowlist = { git = "https://github.com/MukundaKatta/agent-tool-allowlist-rs" }
```

## Usage

### Allow-all with a blocklist

```rust
use agent_tool_allowlist::ToolAllowlist;

let mut guard = ToolAllowlist::allow_all();
guard.block("dangerous_tool");

assert!(guard.is_allowed("safe_tool"));
assert!(!guard.is_allowed("dangerous_tool"));
```

### Deny-all with an explicit allowlist

```rust
use agent_tool_allowlist::ToolAllowlist;

let mut guard = ToolAllowlist::deny_all();
guard.allow("search");

assert!(guard.is_allowed("search"));
assert!(!guard.is_allowed("delete_files"));
```

### Enforcing a policy and handling denials

```rust
use agent_tool_allowlist::ToolAllowlist;

let mut guard = ToolAllowlist::allow_all();
guard.block("rm_rf");

match guard.check("rm_rf") {
    Ok(()) => { /* dispatch the tool */ }
    Err(denied) => eprintln!("{denied}"), // "tool 'rm_rf' denied: tool is blocked"
}

// Every denied call is recorded for auditing.
assert_eq!(guard.denied_log().len(), 1);
```

## API overview

| Item | Description |
| --- | --- |
| `ToolAllowlist::allow_all()` | Create a guard that permits all tools by default. |
| `ToolAllowlist::deny_all()` | Create a guard that denies all tools by default. |
| `block(&mut self, tool)` | Block a tool (meaningful in `AllowAll` mode). |
| `allow(&mut self, tool)` | Explicitly allow a tool (meaningful in `DenyAll` mode). |
| `is_allowed(&self, tool) -> bool` | Check whether a tool is permitted. |
| `check(&mut self, tool) -> Result<(), ToolDenied>` | Check, recording a denial in the log on failure. |
| `mode(&self) -> &AllowlistMode` | Inspect the active policy mode. |
| `denied_log(&self) -> &[String]` | Read the log of denied tool names. |
| `list_size(&self) -> usize` | Number of entries in the allow/block list. |

## Tech stack

- **Language:** Rust (edition 2021)
- **Dependencies:** none (standard library only)
- **License:** MIT

## Development

```sh
cargo build
cargo test
```

The test suite in `src/lib.rs` covers both policy modes, the denial error
type, and the audit log.

## License

Licensed under the [MIT License](https://opensource.org/licenses/MIT).
