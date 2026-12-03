//! Fill requests: an agent asks for an item to be put into a web page, the
//! owner approves in the browser extension, the extension fills it. The
//! agent learns only how the request ended, never the value.
//!
//! Requests live in memory and for two minutes. They carry no secrets: a
//! path, who asked, which site the agent says the page is on, and an amount
//! if the agent gave one. Every request and its outcome is also written to
//! the audit log by the caller.

use serde::Serialize;
use std::sync::Mutex;

pub const TTL_SECONDS: i64 = 120;
const KEEP_FINISHED_SECONDS: i64 = 600;
const MAX_PENDING_PER_TOKEN: usize = 5;
const MAX_TOTAL: usize = 200;

#[derive(Debug, Clone, Serialize)]
pub struct Fill {
    pub id: String,
    pub path: String,
    pub kind: String,
    pub title: String,
    /// Short description safe to show: "Visa ending 1111", a username.
    pub label: String,
    /// Who asked, as `name:token-id`.
    pub by: String,
    #[serde(skip)]
    pub token_id: String,
    pub site: String,
    pub amount_cents: Option<i64>,
    pub note: String,
    pub created_at: i64,
    pub expires_at: i64,
    /// pending, filled, declined, failed or expired.
    pub state: String,
    pub detail: String,
    /// The owner's standing rule covers this request: no prompt needed.
    pub auto: bool,
}

/// How long an approval keeps covering the same agent, item and site, so a
/// sign-in that asks for the username and then the password is one decision.
pub const GRANT_SECONDS: i64 = 600;

struct Grant {
    path: String,
    site: String,
    token_id: String,
    until: i64,
}

/// A browser counts as listening if it asked for the queue this recently.
/// The extension keeps a request open and renews it at once, so in practice
/// the gap is a few seconds at most.
pub const LISTEN_SECONDS: i64 = 10;

#[derive(Default)]
pub struct Queue(Mutex<Vec<Fill>>, Mutex<Vec<Grant>>, Mutex<Option<i64>>);

impl Queue {
    fn sweep(list: &mut Vec<Fill>, now: i64) {
        for f in list.iter_mut() {
            if f.state == "pending" && f.expires_at <= now {
                f.state = "expired".into();
                f.detail = "nobody approved it in time".into();
            }
        }
        list.retain(|f| f.state == "pending" || f.expires_at + KEEP_FINISHED_SECONDS > now);
    }

    pub fn add(&self, fill: Fill, now: i64) -> Result<Fill, &'static str> {
        let mut list = self.0.lock().unwrap_or_else(|p| p.into_inner());
        Self::sweep(&mut list, now);
        if list.iter().filter(|f| f.state == "pending" && f.token_id == fill.token_id).count() >= MAX_PENDING_PER_TOKEN {
            return Err("too many fill requests are already waiting for an answer");
        }
        if list.len() >= MAX_TOTAL {
            return Err("the vault is busy with other fill requests; try again in a minute");
        }
        list.push(fill.clone());
        Ok(fill)
    }

    pub fn get(&self, id: &str, now: i64) -> Option<Fill> {
        let mut list = self.0.lock().unwrap_or_else(|p| p.into_inner());
        Self::sweep(&mut list, now);
        list.iter().find(|f| f.id == id).cloned()
    }

    pub fn pending(&self, now: i64) -> Vec<Fill> {
        let mut list = self.0.lock().unwrap_or_else(|p| p.into_inner());
        Self::sweep(&mut list, now);
        list.iter().filter(|f| f.state == "pending").cloned().collect()
    }

    /// The owner just approved this fill by hand: let the same agent finish
    /// the same job on the same site without asking again for a few minutes.
    pub fn grant(&self, f: &Fill, now: i64) {
        let mut grants = self.1.lock().unwrap_or_else(|p| p.into_inner());
        grants.retain(|g| g.until > now);
        grants.push(Grant { path: f.path.clone(), site: f.site.clone(), token_id: f.token_id.clone(), until: now + GRANT_SECONDS });
    }

    pub fn granted(&self, path: &str, site: &str, token_id: &str, now: i64) -> bool {
        let grants = self.1.lock().unwrap_or_else(|p| p.into_inner());
        grants.iter().any(|g| g.until > now && g.path == path && g.site == site && g.token_id == token_id)
    }

    /// A person's browser just asked for the queue.
    pub fn heard(&self, now: i64) {
        *self.2.lock().unwrap_or_else(|p| p.into_inner()) = Some(now);
    }

    /// Is a browser there to fill a page? Without one a request can only
    /// run out, and the agent should be told so rather than left waiting.
    pub fn listening(&self, now: i64) -> bool {
        self.2.lock().unwrap_or_else(|p| p.into_inner()).is_some_and(|t| now - t <= LISTEN_SECONDS)
    }

    /// Close a pending request. Returns it as closed, or `None` when it is
    /// unknown, already closed or out of time: an answer can be given once.
    pub fn resolve(&self, id: &str, state: &str, detail: &str, now: i64) -> Option<Fill> {
        let mut list = self.0.lock().unwrap_or_else(|p| p.into_inner());
        Self::sweep(&mut list, now);
        let f = list.iter_mut().find(|f| f.id == id && f.state == "pending")?;
        f.state = state.to_string();
        f.detail = detail.to_string();
        Some(f.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fill(id: &str, token: &str, now: i64) -> Fill {
        Fill {
            id: id.into(),
            path: "a/b".into(),
            kind: "card".into(),
            title: "t".into(),
            label: "l".into(),
            by: format!("agent:{token}"),
            token_id: token.into(),
            site: "example.com".into(),
            amount_cents: None,
            note: String::new(),
            created_at: now,
            expires_at: now + TTL_SECONDS,
            state: "pending".into(),
            detail: String::new(),
            auto: false,
        }
    }

    #[test]
    fn lifecycle() {
        let q = Queue::default();
        q.add(fill("1", "t1", 1000), 1000).unwrap();
        assert_eq!(q.pending(1001).len(), 1);
        assert_eq!(q.resolve("1", "filled", "", 1002).unwrap().state, "filled");
        // Answered once: a second answer, or an answer to nothing, does nothing.
        assert!(q.resolve("1", "declined", "", 1003).is_none());
        assert!(q.resolve("nope", "filled", "", 1003).is_none());
        assert_eq!(q.get("1", 1004).unwrap().state, "filled");
        assert!(q.pending(1004).is_empty());

        // Left alone, a request runs out and cannot be approved late.
        q.add(fill("2", "t1", 2000), 2000).unwrap();
        assert_eq!(q.get("2", 2000 + TTL_SECONDS).unwrap().state, "expired");
        assert!(q.resolve("2", "filled", "", 2000 + TTL_SECONDS + 1).is_none());
        // Finished requests are forgotten after a while.
        assert!(q.get("2", 2000 + TTL_SECONDS + KEEP_FINISHED_SECONDS + 1).is_none());
    }

    #[test]
    fn an_approval_covers_the_rest_of_the_sign_in() {
        let q = Queue::default();
        let f = fill("1", "t1", 1000);
        assert!(!q.granted("a/b", "example.com", "t1", 1000));
        q.grant(&f, 1000);
        assert!(q.granted("a/b", "example.com", "t1", 1001));
        // Only that agent, that item, that site, and only for a while.
        assert!(!q.granted("a/b", "example.com", "t2", 1001));
        assert!(!q.granted("a/c", "example.com", "t1", 1001));
        assert!(!q.granted("a/b", "other.example.com", "t1", 1001));
        assert!(!q.granted("a/b", "example.com", "t1", 1000 + GRANT_SECONDS));
    }

    #[test]
    fn knows_whether_a_browser_is_listening() {
        let q = Queue::default();
        assert!(!q.listening(1000));
        q.heard(1000);
        assert!(q.listening(1000) && q.listening(1000 + LISTEN_SECONDS));
        assert!(!q.listening(1001 + LISTEN_SECONDS));
    }

    #[test]
    fn a_withdrawn_request_cannot_be_filled_later() {
        let q = Queue::default();
        q.add(fill("1", "t1", 1000), 1000).unwrap();
        assert_eq!(q.resolve("1", "cancelled", "withdrawn", 1001).unwrap().state, "cancelled");
        assert!(q.pending(1002).is_empty());
        assert!(q.resolve("1", "filled", "", 1002).is_none());
    }

    #[test]
    fn one_token_cannot_flood_the_owner() {
        let q = Queue::default();
        for i in 0..MAX_PENDING_PER_TOKEN {
            q.add(fill(&format!("a{i}"), "noisy", 10), 10).unwrap();
        }
        assert!(q.add(fill("more", "noisy", 10), 10).is_err());
        q.add(fill("other", "quiet", 10), 10).unwrap();
        // The token id never leaves the server.
        assert!(!serde_json::to_string(&q.pending(11)).unwrap().contains("token_id"));
    }
}
