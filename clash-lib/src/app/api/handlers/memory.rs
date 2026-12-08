use std::sync::Arc;

use axum::{Json, extract::State, response::IntoResponse};

use serde::{Deserialize, Serialize};

use crate::app::api::AppState;

#[derive(Deserialize)]
pub struct GetMemoryQuery {
    pub interval: Option<u64>,
}

#[derive(Serialize)]
pub struct GetMemoryResponse {
    pub inuse: usize,
    pub oslimit: usize,
    /// Live fake-IP mapping pairs.  Unbounded before; now capped + TTL'd.
    pub fake_ip_entries: usize,
    /// Capacity in force for the fake-IP table (0 = unbounded).
    pub fake_ip_capacity: usize,
    /// `fake-ip-filter` corpus sizes, broken down by match bucket.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fake_ip_filter: Option<FakeIpFilterResponse>,
}

#[derive(Serialize)]
pub struct FakeIpFilterResponse {
    /// `+.foo.com` — self-or-descendant suffix matches.
    pub deep: usize,
    /// `*.foo.com` — exactly one extra label.
    pub single: usize,
    /// `foo.com` — exact match only.
    pub exact: usize,
    /// Patterns only the classic trie can express.
    pub exotic: usize,
    pub total: usize,
    /// How many skip decisions matched a pattern since startup.
    pub matched: u64,
}

/// Collect a full memory snapshot.
///
/// Shared by the REST `/memory` handler and the `/memory` websocket so both
/// always report the same fields; adding a field used to silently break the
/// websocket build.
pub async fn snapshot(state: &AppState, oslimit: usize) -> GetMemoryResponse {
    let mgr = state.statistics_manager();

    // Clone the Arcs out of the components lock before awaiting so we never
    // hold a std RwLock guard across an await point.
    let (cache_store, resolver) = {
        let components = state.components.read().unwrap().clone();
        (
            components.cache_store.clone(),
            components.dns_resolver.clone(),
        )
    };
    let (fake_ip_entries, fake_ip_capacity) = cache_store.fake_ip_stats().await;

    let fake_ip_filter =
        resolver
            .fake_ip_filter_stats()
            .map(|s| FakeIpFilterResponse {
                deep: s.deep,
                single: s.single,
                exact: s.exact,
                exotic: s.exotic,
                total: s.total,
                matched: s.matched,
            });

    GetMemoryResponse {
        inuse: mgr.memory_usage(),
        oslimit,
        fake_ip_entries,
        fake_ip_capacity: if fake_ip_capacity == usize::MAX {
            0
        } else {
            fake_ip_capacity
        },
        fake_ip_filter,
    }
}

pub async fn handle(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let oslimit = usize::try_from(state.statistics_manager().memory_limit())
        .unwrap_or(usize::MAX);
    Json(snapshot(&state, oslimit).await).into_response()
}
