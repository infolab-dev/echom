//! In-memory hostname map.
//!
//! Lookups do not touch the database. Several agents of one user may bind the
//! same name; each public connection takes the next live agent. When the last
//! agent of that user disconnects, the name stays reserved for the grace period.
//! Another user cannot take it until that period ends. Traffic is served only
//! by a live agent.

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

struct Member {
    route: Route,
    live: bool,
    drain_deadline: Option<Instant>,
}

#[derive(Default)]
struct Pool {
    members: Vec<Member>,
    next: usize,
}

#[derive(Clone, Default)]
pub struct Router {
    inner: std::sync::Arc<Mutex<HashMap<String, Pool>>>,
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
        if let Some(pool) = map.get(hostname) {
            if pool
                .members
                .iter()
                .any(|member| member.blocks(now) && member.route.user_id != route.user_id)
            {
                return Err(HostInUse);
            }
        }
        let pool = map.entry(hostname.to_string()).or_default();
        if let Some(member) = pool.members.iter_mut().find(|member| {
            member.route.session_id == route.session_id && member.route.tunnel_id == route.tunnel_id
        }) {
            *member = Member {
                route,
                live: true,
                drain_deadline: None,
            };
        } else {
            pool.members.push(Member {
                route,
                live: true,
                drain_deadline: None,
            });
        }
        Ok(())
    }

    pub fn list(&self, now: Instant) -> Vec<ListedRoute> {
        let mut map = self.inner.lock().expect("router lock");
        gc(&mut map, now);
        let mut rows = Vec::new();
        for (hostname, pool) in map.iter() {
            for member in &pool.members {
                rows.push(ListedRoute {
                    hostname: hostname.clone(),
                    user_id: member.route.user_id.clone(),
                    session_id: member.route.session_id.clone(),
                    local_display: member.route.local_display.clone(),
                    live: member.live,
                });
            }
        }
        rows.sort_by(|left, right| {
            left.hostname
                .cmp(&right.hostname)
                .then(left.session_id.cmp(&right.session_id))
        });
        rows
    }

    pub fn lookup(&self, hostname: &str, now: Instant) -> Option<Route> {
        let mut map = self.inner.lock().expect("router lock");
        gc(&mut map, now);
        if let Some(pool) = map.get_mut(hostname) {
            if let Some(route) = pool.pick() {
                return Some(route);
            }
            // An exact name in its grace period stays reserved. The wildcard
            // endpoint must not serve it for another user.
            if pool.reserves(now) {
                return None;
            }
        }
        let pattern = crate::access::suffix_pattern(hostname)?;
        map.get_mut(&pattern)?.pick()
    }

    pub fn release(&self, session_id: &str, tunnel_id: &str) {
        let mut map = self.inner.lock().expect("router lock");
        for pool in map.values_mut() {
            pool.members.retain(|member| {
                !(member.route.session_id == session_id && member.route.tunnel_id == tunnel_id)
            });
        }
        map.retain(|_, pool| !pool.members.is_empty());
    }

    pub fn drain_session(&self, session_id: &str, now: Instant, grace: Duration) {
        let mut map = self.inner.lock().expect("router lock");
        for pool in map.values_mut() {
            for member in &mut pool.members {
                if member.live && member.route.session_id == session_id {
                    member.live = false;
                    member.drain_deadline = Some(now + grace);
                }
            }
        }
        gc(&mut map, now);
    }
}

impl Pool {
    fn pick(&mut self) -> Option<Route> {
        let live: Vec<usize> = self
            .members
            .iter()
            .enumerate()
            .filter(|(_, member)| member.live)
            .map(|(index, _)| index)
            .collect();
        if live.is_empty() {
            return None;
        }
        let choice = live[self.next % live.len()];
        self.next = self.next.wrapping_add(1);
        Some(self.members[choice].route.clone())
    }

    fn reserves(&self, now: Instant) -> bool {
        self.members.iter().any(|member| member.blocks(now))
    }
}

impl Member {
    fn blocks(&self, now: Instant) -> bool {
        self.live || self.drain_deadline.is_some_and(|deadline| now < deadline)
    }
}

fn gc(map: &mut HashMap<String, Pool>, now: Instant) {
    for pool in map.values_mut() {
        pool.members
            .retain(|member| member.live || member.blocks(now));
    }
    map.retain(|_, pool| !pool.members.is_empty());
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
    fn the_same_user_pools_agents_and_another_user_waits_out_grace() {
        let router = Router::default();
        let start = Instant::now();
        router
            .insert("app.echom.test", route("alice", "s1"), start)
            .unwrap();
        router
            .insert("app.echom.test", route("alice", "s2"), start)
            .unwrap();
        assert_eq!(
            router.lookup("app.echom.test", start).unwrap().session_id,
            "s1"
        );
        assert_eq!(
            router.lookup("app.echom.test", start).unwrap().session_id,
            "s2"
        );
        assert_eq!(
            router.lookup("app.echom.test", start).unwrap().session_id,
            "s1"
        );

        router.drain_session("s2", start, Duration::from_secs(20));
        assert_eq!(
            router.lookup("app.echom.test", start).unwrap().session_id,
            "s1"
        );
        router.drain_session("s1", start, Duration::from_secs(20));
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
    fn rebinding_the_same_tunnel_replaces_that_agent() {
        let router = Router::default();
        let now = Instant::now();
        router
            .insert("app.echom.test", route("alice", "s1"), now)
            .unwrap();
        let mut again = route("alice", "s1");
        again.local_display = "127.0.0.1:4000".to_string();
        router.insert("app.echom.test", again, now).unwrap();
        let listed = router.list(now);
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].local_display, "127.0.0.1:4000");
        assert_eq!(
            router.lookup("app.echom.test", now).unwrap().local_display,
            "127.0.0.1:4000"
        );
    }

    #[test]
    fn a_wildcard_route_covers_one_label_and_an_exact_name_wins() {
        let router = Router::default();
        let now = Instant::now();
        router
            .insert("*.example.com", route("alice", "wild"), now)
            .unwrap();
        router
            .insert("*.example.com", route("alice", "wild-2"), now)
            .unwrap();
        assert_eq!(
            router.lookup("shop.example.com", now).unwrap().session_id,
            "wild"
        );
        assert_eq!(
            router.lookup("other.example.com", now).unwrap().session_id,
            "wild-2"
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
            "wild-2"
        );
    }
}
