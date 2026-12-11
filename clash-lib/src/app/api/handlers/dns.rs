use std::sync::{Arc, RwLock};

use axum::{
    Json, Router,
    extract::{Query, State},
    response::IntoResponse,
    routing::get,
};
use hickory_proto::{
    op::{Message, MessageType, OpCode},
    rr::RecordType,
};
use http::StatusCode;
use serde::Deserialize;
use serde_json::{Map, Value};

use crate::{
    RuntimeComponents,
    app::{api::AppState, dns::ThreadSafeDNSResolver},
};

#[derive(Clone)]
struct DNSState {
    components: Arc<RwLock<Arc<RuntimeComponents>>>,
}

impl DNSState {
    fn resolver(&self) -> ThreadSafeDNSResolver {
        self.components.read().unwrap().dns_resolver.clone()
    }
}

pub fn routes(
    components: Arc<RwLock<Arc<RuntimeComponents>>>,
) -> Router<Arc<AppState>> {
    let state = DNSState { components };
    Router::new()
        .route("/query", get(query_dns))
        .route("/fakeip/hits", get(fakeip_hits))
        .with_state(state)
}

/// `GET /dns/fakeip/hits` — which `fake-ip-filter` patterns have actually
/// matched since this process started, and when.
///
/// The on-router upkeep script (`fakeip-decay`) uses this to age entries out.
/// A whitelisted domain resolves to a **real** IP, so its traffic never enters
/// `/flows`; the filter matcher is the only place that sees the domain while it
/// is still whitelisted.
///
/// `day` is a Unix day number (epoch/86400).  A fresh process starts with an
/// empty map, so the script must merge with its own persisted stamps instead of
/// trusting this alone.
async fn fakeip_hits(State(state): State<DNSState>) -> impl IntoResponse {
    let resolver = state.resolver();
    let mut hits = resolver.fake_ip_filter_hits();
    hits.sort_unstable_by(|a, b| a.pattern.cmp(&b.pattern));
    Json(serde_json::json!({
        "day": crate::app::dns::fakeip_day_number(),
        "count": hits.len(),
        "hits": hits
            .into_iter()
            .map(|h| serde_json::json!({ "pattern": h.pattern, "day": h.day }))
            .collect::<Vec<_>>(),
    }))
    .into_response()
}

#[derive(Deserialize)]
struct DnsQuery {
    name: String,
    #[serde(rename = "type")]
    typ: String,
}

async fn query_dns(
    State(state): State<DNSState>,
    q: Query<DnsQuery>,
) -> impl IntoResponse {
    let resolver = state.resolver();
    if let crate::app::dns::ResolverKind::System = resolver.kind() {
        return (StatusCode::BAD_REQUEST, "Clash resolver is not enabled.")
            .into_response();
    }
    let typ: RecordType = q.typ.parse().unwrap_or(RecordType::A);
    let mut m = Message::new(0, MessageType::Query, OpCode::Query);

    let name = hickory_proto::rr::Name::from_str_relaxed(q.name.as_str());

    if name.is_err() {
        return (StatusCode::BAD_REQUEST, "Invalid name").into_response();
    }

    m.add_query(hickory_proto::op::Query::query(name.unwrap(), typ));

    match resolver.exchange(&m).await {
        Ok(response) => {
            let mut resp = Map::new();
            resp.insert(
                "Status".to_owned(),
                response.metadata.response_code.low().into(),
            );
            resp.insert(
                "Question".to_owned(),
                response
                    .queries
                    .iter()
                    .map(|x| {
                        let mut data = Map::new();
                        data.insert("name".to_owned(), x.name().to_string().into());
                        data.insert(
                            "qtype".to_owned(),
                            u16::from(x.query_type()).into(),
                        );
                        data.insert(
                            "qclass".to_owned(),
                            u16::from(x.query_class()).into(),
                        );
                        data.into()
                    })
                    .collect::<Vec<Value>>()
                    .into(),
            );

            resp.insert("TC".to_owned(), response.metadata.truncation.into());
            resp.insert("RD".to_owned(), response.metadata.recursion_desired.into());
            resp.insert(
                "RA".to_owned(),
                response.metadata.recursion_available.into(),
            );
            resp.insert("AD".to_owned(), response.metadata.authentic_data.into());
            resp.insert("CD".to_owned(), response.metadata.checking_disabled.into());

            let rr2json = |rr: &hickory_proto::rr::Record| -> Value {
                let mut data = Map::new();
                data.insert("name".to_owned(), rr.name.to_string().into());
                data.insert("type".to_owned(), u16::from(rr.record_type()).into());
                data.insert("ttl".to_owned(), rr.ttl.into());
                data.insert("data".to_owned(), rr.data.to_string().into());
                data.into()
            };

            if !response.answers.is_empty() {
                resp.insert(
                    "Answer".to_owned(),
                    response.answers.iter().map(rr2json).collect(),
                );
            }

            if !response.authorities.is_empty() {
                resp.insert(
                    "Authority".to_owned(),
                    response.authorities.iter().map(rr2json).collect(),
                );
            }

            if !response.additionals.is_empty() {
                resp.insert(
                    "Additional".to_owned(),
                    response.additionals.iter().map(rr2json).collect(),
                );
            }

            Json(resp).into_response()
        }
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}
