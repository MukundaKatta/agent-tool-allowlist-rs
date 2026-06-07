//! `agent-tool-allowlist`: an allowlist/blocklist guard for LLM agent tool calls.
//!
//! When an LLM agent can invoke tools (functions, shell commands, API calls), you
//! often need a policy layer that decides which tools are permitted *before*
//! dispatch. This crate provides a small, dependency-free guard for exactly that:
//! choose an allow-all or deny-all default, then block or allow individual tools
//! by name.
//!
//! # Quick start
//!
//! ```
//! use agent_tool_allowlist::ToolAllowlist;
//!
//! let mut guard = ToolAllowlist::allow_all();
//! guard.block("dangerous_tool");
//!
//! assert!(guard.is_allowed("safe_tool"));
//! assert!(!guard.is_allowed("dangerous_tool"));
//! ```
//!
//! # Deny-all (recommended for untrusted agents)
//!
//! ```
//! use agent_tool_allowlist::ToolAllowlist;
//!
//! // Nothing is permitted unless explicitly allowed.
//! let mut guard = ToolAllowlist::deny_all();
//! guard.allow_many(["search", "calculator"]);
//!
//! assert!(guard.is_allowed("search"));
//! assert!(!guard.is_allowed("rm_rf"));
//! ```
//!
//! # Gating dispatch with `?`
//!
//! [`ToolAllowlist::check`] returns a [`ToolDenied`] error (which implements
//! [`std::error::Error`]) so it composes naturally with the `?` operator:
//!
//! ```
//! use agent_tool_allowlist::{ToolAllowlist, ToolDenied};
//!
//! fn dispatch(guard: &mut ToolAllowlist, tool: &str) -> Result<String, ToolDenied> {
//!     guard.check(tool)?;
//!     Ok(format!("ran {tool}"))
//! }
//!
//! let mut guard = ToolAllowlist::deny_all();
//! guard.allow("search");
//! assert!(dispatch(&mut guard, "search").is_ok());
//! assert!(dispatch(&mut guard, "delete").is_err());
//! ```

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::collections::HashSet;
use std::fmt;

/// Error returned when a tool call is denied by the policy.
///
/// Implements [`std::error::Error`] and [`std::fmt::Display`], so it can be used
/// directly with the `?` operator and `Box<dyn Error>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolDenied {
    /// The name of the tool that was denied.
    pub tool_name: String,
    /// A human-readable explanation of why the tool was denied.
    pub reason: String,
}

impl fmt::Display for ToolDenied {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "tool '{}' denied: {}", self.tool_name, self.reason)
    }
}

impl std::error::Error for ToolDenied {}

/// The policy mode of a [`ToolAllowlist`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AllowlistMode {
    /// Allow every tool except those that have been explicitly blocked.
    AllowAll,
    /// Deny every tool except those that have been explicitly allowed.
    DenyAll,
}

impl fmt::Display for AllowlistMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            AllowlistMode::AllowAll => "allow-all",
            AllowlistMode::DenyAll => "deny-all",
        };
        f.write_str(s)
    }
}

/// Guards tool-call dispatch with an allow-list or block-list policy.
///
/// Use [`ToolAllowlist::allow_all`] for a permissive default (block specific
/// tools) or [`ToolAllowlist::deny_all`] for a restrictive default (allow
/// specific tools). In either mode the [`listed`](ToolAllowlist::list_size) set
/// holds the names you have explicitly named; how that set is interpreted
/// depends on the [`AllowlistMode`].
#[derive(Debug, Clone)]
pub struct ToolAllowlist {
    mode: AllowlistMode,
    listed: HashSet<String>,
    denied_log: Vec<String>,
}

impl ToolAllowlist {
    /// Create a guard that allows all tools by default.
    ///
    /// Use [`block`](Self::block) to deny specific tools.
    pub fn allow_all() -> Self {
        Self {
            mode: AllowlistMode::AllowAll,
            listed: HashSet::new(),
            denied_log: Vec::new(),
        }
    }

    /// Create a guard that denies all tools by default.
    ///
    /// Use [`allow`](Self::allow) to permit specific tools. This is the
    /// recommended default when the agent is untrusted.
    pub fn deny_all() -> Self {
        Self {
            mode: AllowlistMode::DenyAll,
            listed: HashSet::new(),
            denied_log: Vec::new(),
        }
    }

    /// Create an allow-all guard pre-populated with a block-list.
    ///
    /// ```
    /// use agent_tool_allowlist::ToolAllowlist;
    /// let guard = ToolAllowlist::allow_all_except(["rm", "shutdown"]);
    /// assert!(guard.is_allowed("ls"));
    /// assert!(!guard.is_allowed("rm"));
    /// ```
    pub fn allow_all_except<I, S>(blocked: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut guard = Self::allow_all();
        guard.block_many(blocked);
        guard
    }

    /// Create a deny-all guard pre-populated with an allow-list.
    ///
    /// ```
    /// use agent_tool_allowlist::ToolAllowlist;
    /// let guard = ToolAllowlist::deny_all_except(["search", "calc"]);
    /// assert!(guard.is_allowed("search"));
    /// assert!(!guard.is_allowed("rm"));
    /// ```
    pub fn deny_all_except<I, S>(allowed: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut guard = Self::deny_all();
        guard.allow_many(allowed);
        guard
    }

    /// Block a tool (meaningful in [`AllowAll`](AllowlistMode::AllowAll) mode).
    ///
    /// Returns `&mut Self` to allow chaining.
    pub fn block(&mut self, tool: &str) -> &mut Self {
        self.listed.insert(tool.to_string());
        self
    }

    /// Explicitly allow a tool (meaningful in
    /// [`DenyAll`](AllowlistMode::DenyAll) mode).
    ///
    /// Returns `&mut Self` to allow chaining.
    pub fn allow(&mut self, tool: &str) -> &mut Self {
        self.listed.insert(tool.to_string());
        self
    }

    /// Block several tools at once.
    pub fn block_many<I, S>(&mut self, tools: I) -> &mut Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.listed.extend(tools.into_iter().map(Into::into));
        self
    }

    /// Allow several tools at once.
    pub fn allow_many<I, S>(&mut self, tools: I) -> &mut Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.listed.extend(tools.into_iter().map(Into::into));
        self
    }

    /// Remove a tool from the listed set, returning `true` if it was present.
    ///
    /// In [`AllowAll`](AllowlistMode::AllowAll) mode this un-blocks a tool; in
    /// [`DenyAll`](AllowlistMode::DenyAll) mode it revokes a previously granted
    /// allowance.
    pub fn remove(&mut self, tool: &str) -> bool {
        self.listed.remove(tool)
    }

    /// Check whether a tool is allowed under the current policy.
    pub fn is_allowed(&self, tool: &str) -> bool {
        match self.mode {
            AllowlistMode::AllowAll => !self.listed.contains(tool),
            AllowlistMode::DenyAll => self.listed.contains(tool),
        }
    }

    /// Check whether a tool is denied under the current policy.
    ///
    /// This is the logical inverse of [`is_allowed`](Self::is_allowed) and does
    /// not record anything in the [`denied_log`](Self::denied_log).
    pub fn is_denied(&self, tool: &str) -> bool {
        !self.is_allowed(tool)
    }

    /// Verify a tool is allowed, returning `Err(ToolDenied)` otherwise.
    ///
    /// A denied call is appended to the [`denied_log`](Self::denied_log) for
    /// auditing. Allowed calls are not logged.
    pub fn check(&mut self, tool: &str) -> Result<(), ToolDenied> {
        if self.is_allowed(tool) {
            Ok(())
        } else {
            let reason = match self.mode {
                AllowlistMode::AllowAll => "tool is blocked".to_string(),
                AllowlistMode::DenyAll => "tool is not in allowlist".to_string(),
            };
            self.denied_log.push(tool.to_string());
            Err(ToolDenied {
                tool_name: tool.to_string(),
                reason,
            })
        }
    }

    /// The current policy [`AllowlistMode`].
    pub fn mode(&self) -> AllowlistMode {
        self.mode
    }

    /// The audit log of tool names that have been denied by
    /// [`check`](Self::check), in call order (may contain duplicates).
    pub fn denied_log(&self) -> &[String] {
        &self.denied_log
    }

    /// Clear the denied-call audit log.
    pub fn clear_denied_log(&mut self) -> &mut Self {
        self.denied_log.clear();
        self
    }

    /// The number of tools in the listed set (blocked tools in allow-all mode,
    /// allowed tools in deny-all mode).
    pub fn list_size(&self) -> usize {
        self.listed.len()
    }

    /// Returns `true` if the listed set is empty.
    pub fn is_empty(&self) -> bool {
        self.listed.is_empty()
    }

    /// Iterate over the names in the listed set, in arbitrary order.
    pub fn listed(&self) -> impl Iterator<Item = &str> {
        self.listed.iter().map(String::as_str)
    }
}

impl Default for ToolAllowlist {
    /// Defaults to [`deny_all`](Self::deny_all): fail closed.
    fn default() -> Self {
        Self::deny_all()
    }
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
        let e = ToolDenied {
            tool_name: "fn".into(),
            reason: "blocked".into(),
        };
        assert!(e.to_string().contains("fn"));
        assert!(e.to_string().contains("blocked"));
    }

    #[test]
    fn mode_getter() {
        assert_eq!(ToolAllowlist::allow_all().mode(), AllowlistMode::AllowAll);
        assert_eq!(ToolAllowlist::deny_all().mode(), AllowlistMode::DenyAll);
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

    // --- new behaviour ---

    #[test]
    fn default_is_deny_all() {
        let al = ToolAllowlist::default();
        assert_eq!(al.mode(), AllowlistMode::DenyAll);
        assert!(!al.is_allowed("anything"));
    }

    #[test]
    fn block_many_blocks_all() {
        let mut al = ToolAllowlist::allow_all();
        al.block_many(["a", "b", "c"]);
        assert!(!al.is_allowed("a"));
        assert!(!al.is_allowed("b"));
        assert!(!al.is_allowed("c"));
        assert!(al.is_allowed("d"));
        assert_eq!(al.list_size(), 3);
    }

    #[test]
    fn allow_many_allows_all() {
        let mut al = ToolAllowlist::deny_all();
        al.allow_many(vec!["read".to_string(), "write".to_string()]);
        assert!(al.is_allowed("read"));
        assert!(al.is_allowed("write"));
        assert!(!al.is_allowed("exec"));
    }

    #[test]
    fn allow_all_except_constructor() {
        let al = ToolAllowlist::allow_all_except(["rm", "shutdown"]);
        assert_eq!(al.mode(), AllowlistMode::AllowAll);
        assert!(al.is_allowed("ls"));
        assert!(!al.is_allowed("rm"));
        assert!(!al.is_allowed("shutdown"));
    }

    #[test]
    fn deny_all_except_constructor() {
        let al = ToolAllowlist::deny_all_except(["search", "calc"]);
        assert_eq!(al.mode(), AllowlistMode::DenyAll);
        assert!(al.is_allowed("search"));
        assert!(al.is_allowed("calc"));
        assert!(!al.is_allowed("rm"));
    }

    #[test]
    fn remove_unblocks_in_allow_all() {
        let mut al = ToolAllowlist::allow_all();
        al.block("x");
        assert!(!al.is_allowed("x"));
        assert!(al.remove("x"));
        assert!(al.is_allowed("x"));
        // removing again reports false
        assert!(!al.remove("x"));
    }

    #[test]
    fn remove_revokes_in_deny_all() {
        let mut al = ToolAllowlist::deny_all();
        al.allow("x");
        assert!(al.is_allowed("x"));
        assert!(al.remove("x"));
        assert!(!al.is_allowed("x"));
    }

    #[test]
    fn is_denied_is_inverse_of_is_allowed() {
        let mut al = ToolAllowlist::allow_all();
        al.block("x");
        assert!(al.is_denied("x"));
        assert!(!al.is_denied("y"));
        // is_denied must not mutate the audit log
        assert!(al.denied_log().is_empty());
    }

    #[test]
    fn clear_denied_log_empties_it() {
        let mut al = ToolAllowlist::deny_all();
        al.check("a").ok();
        al.check("b").ok();
        assert_eq!(al.denied_log().len(), 2);
        al.clear_denied_log();
        assert!(al.denied_log().is_empty());
    }

    #[test]
    fn is_empty_reflects_list() {
        let mut al = ToolAllowlist::allow_all();
        assert!(al.is_empty());
        al.block("x");
        assert!(!al.is_empty());
    }

    #[test]
    fn listed_iterates_names() {
        let al = ToolAllowlist::deny_all_except(["a", "b"]);
        let mut names: Vec<&str> = al.listed().collect();
        names.sort_unstable();
        assert_eq!(names, vec!["a", "b"]);
    }

    #[test]
    fn chaining_block_and_check() {
        let mut al = ToolAllowlist::allow_all();
        al.block("a").block("b");
        assert!(al.check("a").is_err());
        assert!(al.check("c").is_ok());
    }

    #[test]
    fn duplicate_block_counts_once() {
        let mut al = ToolAllowlist::allow_all();
        al.block("a");
        al.block("a");
        assert_eq!(al.list_size(), 1);
    }

    #[test]
    fn clone_is_independent() {
        let mut al = ToolAllowlist::allow_all();
        al.block("x");
        let mut cloned = al.clone();
        cloned.remove("x");
        // original unaffected
        assert!(!al.is_allowed("x"));
        assert!(cloned.is_allowed("x"));
    }

    #[test]
    fn mode_display() {
        assert_eq!(AllowlistMode::AllowAll.to_string(), "allow-all");
        assert_eq!(AllowlistMode::DenyAll.to_string(), "deny-all");
    }

    #[test]
    fn denied_error_reason_differs_by_mode() {
        let mut allow = ToolAllowlist::allow_all();
        allow.block("x");
        let err = allow.check("x").unwrap_err();
        assert!(err.reason.contains("blocked"));

        let mut deny = ToolAllowlist::deny_all();
        let err = deny.check("y").unwrap_err();
        assert!(err.reason.contains("allowlist"));
    }
}
