/*!
agent-tool-allowlist: allowlist/blocklist guard for LLM tool calls.

```rust
use agent_tool_allowlist::ToolAllowlist;

let mut al = ToolAllowlist::allow_all();
al.block("dangerous_tool");
assert!(al.is_allowed("safe_tool"));
assert!(!al.is_allowed("dangerous_tool"));
```
*/

use std::collections::HashSet;
use std::fmt;

/// Error when a tool call is denied.
#[derive(Debug)]
pub struct ToolDenied {
    pub tool_name: String,
    pub reason: String,
}

impl fmt::Display for ToolDenied {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "tool '{}' denied: {}", self.tool_name, self.reason)
    }
}

impl std::error::Error for ToolDenied {}

/// Policy mode.
#[derive(Debug, Clone, PartialEq)]
pub enum AllowlistMode {
    /// Allow all tools except those in the blocklist.
    AllowAll,
    /// Deny all tools except those in the allowlist.
    DenyAll,
}

/// Guards tool call dispatch with allow/block lists.
pub struct ToolAllowlist {
    mode: AllowlistMode,
    listed: HashSet<String>,
    denied_log: Vec<String>,
}

impl ToolAllowlist {
    /// Create a guard that allows all tools by default.
    pub fn allow_all() -> Self {
        Self { mode: AllowlistMode::AllowAll, listed: HashSet::new(), denied_log: Vec::new() }
    }

    /// Create a guard that denies all tools by default (explicit allowlist required).
    pub fn deny_all() -> Self {
        Self { mode: AllowlistMode::DenyAll, listed: HashSet::new(), denied_log: Vec::new() }
    }

    /// Block a tool (only meaningful in AllowAll mode).
    pub fn block(&mut self, tool: &str) {
        self.listed.insert(tool.to_string());
    }

    /// Explicitly allow a tool (only meaningful in DenyAll mode).
    pub fn allow(&mut self, tool: &str) {
        self.listed.insert(tool.to_string());
    }

    /// Check whether a tool is allowed.
    pub fn is_allowed(&self, tool: &str) -> bool {
        match self.mode {
            AllowlistMode::AllowAll => !self.listed.contains(tool),
            AllowlistMode::DenyAll => self.listed.contains(tool),
        }
    }

    /// Check or return Err(ToolDenied).
    pub fn check(&mut self, tool: &str) -> Result<(), ToolDenied> {
        if self.is_allowed(tool) {
            Ok(())
        } else {
            let reason = match self.mode {
                AllowlistMode::AllowAll => "tool is blocked".to_string(),
                AllowlistMode::DenyAll => "tool is not in allowlist".to_string(),
            };
            self.denied_log.push(tool.to_string());
            Err(ToolDenied { tool_name: tool.to_string(), reason })
        }
    }

    pub fn mode(&self) -> &AllowlistMode { &self.mode }
    pub fn denied_log(&self) -> &[String] { &self.denied_log }
    pub fn list_size(&self) -> usize { self.listed.len() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allow_all_default_permits() {
        let al = ToolAllowlist::allow_all();
        assert!(al.is_allowed("any_tool"));
    }

    #[test]
    fn allow_all_blocked_tool_denied() {
        let mut al = ToolAllowlist::allow_all();
        al.block("bad_tool");
        assert!(!al.is_allowed("bad_tool"));
        assert!(al.is_allowed("good_tool"));
    }

    #[test]
    fn deny_all_default_denies() {
        let al = ToolAllowlist::deny_all();
        assert!(!al.is_allowed("anything"));
    }

    #[test]
    fn deny_all_explicit_allow() {
        let mut al = ToolAllowlist::deny_all();
        al.allow("search");
        assert!(al.is_allowed("search"));
        assert!(!al.is_allowed("other"));
    }

    #[test]
    fn check_ok() {
        let mut al = ToolAllowlist::allow_all();
        assert!(al.check("tool").is_ok());
    }

    #[test]
    fn check_err_blocked() {
        let mut al = ToolAllowlist::allow_all();
        al.block("blocked");
        assert!(al.check("blocked").is_err());
    }

    #[test]
    fn denied_log_recorded() {
        let mut al = ToolAllowlist::allow_all();
        al.block("x");
        al.check("x").ok();
        al.check("x").ok();
        assert_eq!(al.denied_log().len(), 2);
    }

    #[test]
    fn error_display() {
        let e = ToolDenied { tool_name: "fn".into(), reason: "blocked".into() };
        assert!(e.to_string().contains("fn"));
        assert!(e.to_string().contains("blocked"));
    }

    #[test]
    fn mode_getter() {
        assert_eq!(ToolAllowlist::allow_all().mode(), &AllowlistMode::AllowAll);
        assert_eq!(ToolAllowlist::deny_all().mode(), &AllowlistMode::DenyAll);
    }

    #[test]
    fn multiple_blocks() {
        let mut al = ToolAllowlist::allow_all();
        al.block("x");
        al.block("y");
        assert!(!al.is_allowed("x"));
        assert!(!al.is_allowed("y"));
        assert!(al.is_allowed("z"));
    }

    #[test]
    fn list_size() {
        let mut al = ToolAllowlist::allow_all();
        al.block("a");
        al.block("b");
        assert_eq!(al.list_size(), 2);
    }

    #[test]
    fn deny_all_no_allowlist_all_denied() {
        let mut al = ToolAllowlist::deny_all();
        assert!(al.check("anything").is_err());
    }

    #[test]
    fn check_allowed_does_not_add_to_denied_log() {
        let mut al = ToolAllowlist::allow_all();
        al.check("ok_tool").unwrap();
        assert!(al.denied_log().is_empty());
    }
}
