use axum::response::IntoResponse;
use serde_json::json;

const VERSION: &str = env!("CLASH_VERSION_OVERRIDE");

pub async fn handle() -> impl IntoResponse {
    axum::Json(json!({
        "version": VERSION,
        // `meta: true` advertises the Clash-Meta surface we actually implement:
        // url-test groups accept PUT /proxies/<group> to pin a node
        // (manual_lock) and /group/<group>/delay to drop the lock and re-pick.
        // Clash-Meta-aware clients (yacd, zashboard, metacubexd) otherwise
        // render url-test groups read-only, so a pinned node is unpickable.
        "meta": true
    }))
}
