//! A minimal example of guarding an agent's tool dispatch with a deny-all
//! policy. Run with: `cargo run --example dispatch_guard`.

use agent_tool_allowlist::{ToolAllowlist, ToolDenied};

/// Pretend to execute a tool, but only after the guard approves it.
fn run_tool(guard: &mut ToolAllowlist, tool: &str) -> Result<String, ToolDenied> {
    guard.check(tool)?;
    Ok(format!("executed `{tool}`"))
}

fn main() {
    // Fail closed: only explicitly allowed tools may run.
    let mut guard = ToolAllowlist::deny_all_except(["search", "calculator"]);

    let requested = ["search", "calculator", "delete_database"];
    for tool in requested {
        match run_tool(&mut guard, tool) {
            Ok(msg) => println!("OK    {msg}"),
            Err(err) => println!("DENY  {err}"),
        }
    }

    println!("\nDenied calls this session: {:?}", guard.denied_log());
    println!("Active policy: {}", guard.mode());
}
