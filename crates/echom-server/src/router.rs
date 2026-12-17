//! In-memory hostname map.
//!
//! Lookups do not touch the database. When an agent disconnects, its names stay
//! reserved for a grace period so the same user can bind them again. Another
//! user cannot take them until the grace period ends. Traffic is served only
//! while the route is live.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use echom_proto::{AllowNet, Link};

#[derive(Clone)]
pub struct Route {
    pub user_id: String,
    pub session_id: String,
    pub tunnel_id: String,
    pub local_display: String,
    pub link: Link,
    /// Empty allows every visitor address.
    pub allow: Vec<AllowNet>,
}

struct Entry {
    route: Route,
    live: bool,
    drain_deadline: Option<Instant>,
}

#[derive(Clone, Default)]
pub struct Router {
    inner: std::sync::Arc<Mutex<HashMap<String, Entry>>>,
}

#[derive(Debug)]
pub struct HostInUse;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedRoute {
    pub hostname: String,
    pub user_id: String,
    pub session_id: String,
    pub local_display: String,
    pub live: bool,
}

impl Router {
    pub fn insert(&self, hostname: &str, route: Route, now: Instant) -> Result<(), HostInUse> {
        let mut map = self.inner.lock().expect("router lock");
        gc(&mut map, now);
        if let Some(existing) = map.get(hostname) {
            if existing.blocks(now) && existing.route.user_id != route.user_id {
                return Err(HostInUse);
            }
        }
        map.insert(
            hostname.to_string(),
            Entry {
                route,
                live: true,
                drain_deadline: None,
            },
        );
        Ok(())
    }

    pub fn list(&self, now: Instant) -> Vec<ListedRoute> {
        let mut map = self.inner.lock().expect("router lock");
        gc(&mut map, now);
        let mut rows: Vec<_> = map
            .iter()
            .map(|(hostname, entry)| ListedRoute {
                hostname: hostname.clone(),
                user_id: entry.route.user_id.clone(),
                session_id: entry.route.session_id.clone(),
                local_display: entry.route.local_display.clone(),
                live: entry.live,
            })
            .collect();
        rows.sort_by(|left, right| left.hostname.cmp(&right.hostname));
        rows
    }

    pub fn lookup(&self, hostname: &str, now: Instant) -> Option<Route> {
        let mut map = self.inner.lock().expect("router lock");
        gc(&mut map, now);
        if let Some(entry) = map.get(hostname) {
            if entry.live {
                return Some(entry.route.clone());
            }
            // An exact name in its grace period stays reserved. The wildcard
            // endpoint must not serve it for another user.
            if entry.blocks(now) {
                return None;
            }
        }
        let pattern = crate::access::suffix_pattern(hostname)?;
        map.get(&pattern)
            .filter(|entry| entry.live)
            .map(|entry| entry.route.clone())
    }

    pub fn release(&self, session_id: &str, tunnel_id: &str) {
        let mut map = self.inner.lock().expect("router lock");
        map.retain(|_, entry| {
            !(entry.route.session_id == session_id && entry.route.tunnel_id == tunnel_id)
        });
    }

    pub fn drain_session(&self, session_id: &str, now: Instant, grace: Duration) {
        let mut map = self.inner.lock().expect("router lock");
        for entry in map.values_mut() {
            if entry.live && entry.route.session_id == session_id {
                entry.live = false;
                entry.drain_deadline = Some(now + grace);
            }
        }
        gc(&mut map, now);
    }
}

impl Entry {
    fn blocks(&self, now: Instant) -> bool {
        self.live || self.drain_deadline.is_some_and(|deadline| now < deadline)
    }
}

fn gc(map: &mut HashMap<String, Entry>, now: Instant) {
    map.retain(|_, entry| entry.live || entry.blocks(now));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn route(user: &str, session: &str) -> Route {
        Route {
            user_id: user.to_string(),
            session_id: session.to_string(),
            tunnel_id: format!("{session}-tunnel"),
            local_display: "127.0.0.1:3000".to_string(),
            link: Link::inert(),
            allow: Vec::new(),
        }
    }

    #[test]
    fn same_user_replaces_and_other_user_waits_out_grace() {
        let router = Router::default();
        let start = Instant::now();
        router
            .insert("app.echom.test", route("alice", "s1"), start)
            .unwrap();
        assert!(router.lookup("app.echom.test", start).is_some());

        router
            .insert("app.echom.test", route("alice", "s2"), start)
            .unwrap();
        assert_eq!(
            router.lookup("app.echom.test", start).unwrap().session_id,
            "s2"
        );

        router.drain_session("s2", start, Duration::from_secs(20));
        assert!(router.lookup("app.echom.test", start).is_none());
        assert!(router
            .insert("app.echom.test", route("bob", "s3"), start)
            .is_err());

        let later = start + Duration::from_secs(21);
        router
            .insert("app.echom.test", route("bob", "s3"), later)
            .unwrap();
        assert_eq!(
            router.lookup("app.echom.test", later).unwrap().user_id,
            "bob"
        );
    }

    #[test]
    fn a_wildcard_route_covers_one_label_and_an_exact_name_wins() {
        let router = Router::default();
        let now = Instant::now();
        router
            .insert("*.example.com", route("alice", "wild"), now)
            .unwrap();
        assert_eq!(
            router.lookup("shop.example.com", now).unwrap().session_id,
            "wild"
        );
        assert_eq!(
            router.lookup("other.example.com", now).unwrap().session_id,
            "wild"
        );
        assert!(router.lookup("a.b.example.com", now).is_none());

        router
            .insert("www.example.com", route("bob", "exact"), now)
            .unwrap();
        assert_eq!(
            router.lookup("www.example.com", now).unwrap().session_id,
            "exact"
        );
        assert_eq!(
            router.lookup("shop.example.com", now).unwrap().session_id,
            "wild"
        );

        router.drain_session("exact", now, Duration::from_secs(20));
        assert!(router.lookup("www.example.com", now).is_none());
        assert_eq!(
            router.lookup("shop.example.com", now).unwrap().session_id,
            "wild"
        );
    }
}
