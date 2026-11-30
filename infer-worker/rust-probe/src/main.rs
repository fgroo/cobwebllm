use axum::{routing::post, Json, Router};
use serde::{Deserialize, Serialize};

#[derive(Debug, Deserialize)]
struct RequestItem {
    session_id: String,
    #[serde(default)]
    kv_cache_key: String,
    model_id: String,
    role: String,
    text: String,
    #[serde(default)]
    untrusted_tool_input: bool,
}

#[derive(Debug, Deserialize)]
struct BatchRequest {
    items: Vec<RequestItem>,
}

#[derive(Debug, Serialize)]
struct SpanOut {
    start: usize,
    end: usize,
    text: String,
    category: String,
    confidence: f64,
}

#[derive(Debug, Serialize)]
struct SingleResult {
    spans: Vec<SpanOut>,
    blocked: bool,
    action: String,
    risk_score: f64,
    risk_category: String,
    model_name: String,
}

#[derive(Debug, Serialize)]
struct BatchResponse {
    model_name: String,
    results: Vec<SingleResult>,
}

#[derive(Debug, Deserialize)]
struct ToolInspectReq {
    session_id: String,
    tool_name: String,
    arguments: String,
}

#[derive(Debug, Serialize)]
struct ToolInspectResp {
    allow: bool,
    action: String,
    risk_score: f64,
    risk_category: String,
    policy_note: String,
}

async fn filter_spans(Json(req): Json<BatchRequest>) -> Json<BatchResponse> {
    let mut results = Vec::with_capacity(req.items.len());
    for item in req.items {
        let _ = (&item.session_id, &item.kv_cache_key, &item.model_id, &item.role, item.untrusted_tool_input);
        let spans: Vec<SpanOut> = Vec::new();
        results.push(SingleResult {
            spans,
            blocked: false,
            action: "allow".to_string(),
            risk_score: 0.0,
            risk_category: String::new(),
            model_name: "rust-probe-v0.1".to_string(),
        });
    }
    Json(BatchResponse {
        model_name: "rust-probe-v0.1".to_string(),
        results,
    })
}

async fn inspect_tool(Json(req): Json<ToolInspectReq>) -> Json<ToolInspectResp> {
    let _ = (&req.session_id, &req.tool_name, &req.arguments);
    Json(ToolInspectResp {
        allow: true,
        action: "allow".to_string(),
        risk_score: 0.05,
        risk_category: "safe_local".to_string(),
        policy_note: "Rust Probe-Head: unauffaellig".to_string(),
    })
}

#[tokio::main]
async fn main() {
    let app = Router::new()
        .route("/v1/filter_spans", post(filter_spans))
        .route("/v1/inspect_tool", post(inspect_tool));

    let addr = "127.0.0.1:9002";
    println!("[CobwebLLM Rust-Probe] lauscht auf http://{}", addr);
    let listener = tokio::net::TcpListener::bind(addr).await.unwrap();
    axum::serve(listener, app).await.unwrap();
}
