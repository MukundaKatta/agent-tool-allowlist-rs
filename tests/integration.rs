//! Integration tests exercising the public API the way a downstream crate would.

use agent_tool_allowlist::{AllowlistMode, ToolAllowlist, ToolDenied};

/// Simulate an agent dispatch loop that consults the guard before "running" each
/// tool, mirroring the documented `?`-based usage.
fn dispatch(guard: &mut ToolAllowlist, tool: &str) -> Result<String, ToolDenied> {
    guard.check(tool)?;
    Ok(format!("ran:{tool}"))
}

#[test]
fn deny_all_workflow_blocks_unlisted_tools() {
    let mut guard = ToolAllowlist::deny_all();
    guard.allow_many(["search", "calculator"]);

    assert_eq!(dispatch(&mut guard, "search").unwrap(), "ran:search");
    assert_eq!(
        dispatch(&mut guard, "calculator").unwrap(),
        "ran:calculator"
    );

    let err = dispatch(&mut guard, "delete_account").unwrap_err();
    assert_eq!(err.tool_name, "delete_account");
    assert!(err.to_string().contains("delete_account"));

    // Only the denied call was audited.
    assert_eq!(guard.denied_log(), &["delete_account".to_string()]);
}

#[test]
fn allow_all_workflow_blocks_listed_tools() {
    let mut guard = ToolAllowlist::allow_all_except(["rm", "shutdown"]);

    assert!(dispatch(&mut guard, "ls").is_ok());
    assert!(dispatch(&mut guard, "cat").is_ok());
    assert!(dispatch(&mut guard, "rm").is_err());
    assert!(dispatch(&mut guard, "shutdown").is_err());

    assert_eq!(guard.denied_log().len(), 2);
}

#[test]
fn audit_log_can_be_cleared_between_sessions() {
    let mut guard = ToolAllowlist::deny_all();
    let _ = dispatch(&mut guard, "x");
    let _ = dispatch(&mut guard, "y");
    assert_eq!(guard.denied_log().len(), 2);

    guard.clear_denied_log();
    assert!(guard.denied_log().is_empty());

    let _ = dispatch(&mut guard, "z");
    assert_eq!(guard.denied_log(), &["z".to_string()]);
}

#[test]
fn policy_can_be_updated_at_runtime() {
    let mut guard = ToolAllowlist::deny_all_except(["a", "b"]);
    assert_eq!(guard.mode(), AllowlistMode::DenyAll);
    assert!(guard.is_allowed("a"));

    // Revoke "a" mid-run.
    assert!(guard.remove("a"));
    assert!(guard.is_denied("a"));
    assert!(guard.is_allowed("b"));
}

#[test]
fn error_is_usable_as_boxed_std_error() {
    let mut guard = ToolAllowlist::deny_all();
    let result: Result<(), Box<dyn std::error::Error>> = guard.check("nope").map_err(Into::into);
    assert!(result.is_err());
}

#[test]
fn default_guard_fails_closed() {
    let guard = ToolAllowlist::default();
    assert_eq!(guard.mode(), AllowlistMode::DenyAll);
    assert!(guard.is_denied("anything"));
}
