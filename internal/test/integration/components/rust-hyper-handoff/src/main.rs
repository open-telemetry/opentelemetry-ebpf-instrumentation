// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

use std::{
    net::SocketAddr,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};

use axum::{
    extract::{ConnectInfo, Path, Query, State},
    http::{HeaderMap, StatusCode},
    routing::{get, post},
    Json, Router,
};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use tokio::{net::TcpListener, sync::Notify};

type HttpError = (StatusCode, String);

#[derive(Deserialize, Serialize)]
struct InventoryResponse {
    traceparent: String,
    connection: String,
}

struct App {
    client: Client,
    inventory: String,
    payments: String,
}

#[derive(Default)]
struct Payments {
    pending: AtomicBool,
    complete: Notify,
}

#[derive(Deserialize)]
struct Payment {
    order: String,
}

async fn inventory(
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Json<InventoryResponse> {
    Json(InventoryResponse {
        traceparent: headers
            .get("traceparent")
            .and_then(|h| h.to_str().ok())
            .unwrap_or_default()
            .to_owned(),
        connection: peer.to_string(),
    })
}

async fn charge(State(state): State<Arc<Payments>>, Query(payment): Query<Payment>) -> StatusCode {
    if payment.order == "A" {
        state.pending.store(true, Ordering::SeqCst);
        state.complete.notified().await;
        state.pending.store(false, Ordering::SeqCst);
    } else if payment.order == "B" {
        // B has already finished its inventory call before it reaches payment.
        state.complete.notify_one();
    }
    StatusCode::NO_CONTENT
}

async fn payment_pending(State(state): State<Arc<Payments>>) -> Json<bool> {
    Json(state.pending.load(Ordering::SeqCst))
}

async fn checkout(
    State(app): State<Arc<App>>,
    Path(order): Path<String>,
) -> Result<Json<InventoryResponse>, HttpError> {
    // No SDK or header forwarding: the response echoes what inventory received.
    let inventory = app
        .client
        .get(&app.inventory)
        .send()
        .await
        .map_err(bad_gateway)?
        .error_for_status()
        .map_err(bad_gateway)?
        .json::<InventoryResponse>()
        .await
        .map_err(bad_gateway)?;

    // Reading the complete body returns inventory's connection to the shared pool.
    // The test's payment service holds A here while B reuses that connection.
    app.client
        .post(&app.payments)
        .query(&[("order", order)])
        .send()
        .await
        .map_err(bad_gateway)?
        .error_for_status()
        .map_err(bad_gateway)?
        .bytes()
        .await
        .map_err(bad_gateway)?;
    Ok(Json(inventory))
}

// reqwest's blocking client sends from a runtime thread of its own, which this
// request's blocking task starts.
async fn checkout_blocking(
    State(app): State<Arc<App>>,
) -> Result<Json<InventoryResponse>, HttpError> {
    let inventory = app.inventory.clone();
    tokio::task::spawn_blocking(move || {
        reqwest::blocking::Client::builder()
            .no_proxy()
            .build()?
            .get(&inventory)
            .send()?
            .error_for_status()?
            .json::<InventoryResponse>()
    })
    .await
    .map_err(|error| (StatusCode::INTERNAL_SERVER_ERROR, error.to_string()))?
    .map(Json)
    .map_err(bad_gateway)
}

fn bad_gateway(error: reqwest::Error) -> HttpError {
    (StatusCode::BAD_GATEWAY, error.to_string())
}

#[tokio::main(flavor = "multi_thread", worker_threads = 4)]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let role = std::env::args().nth(1).unwrap_or_default();
    let (address, router) = match role.as_str() {
        "frontend" => {
            let app = Arc::new(App {
                client: Client::builder()
                    .http1_only()
                    .no_proxy()
                    .pool_max_idle_per_host(1)
                    .timeout(Duration::from_secs(30))
                    .build()?,
                inventory: "http://127.0.0.1:8093/inventory".into(),
                payments: "http://127.0.0.1:8094/charge".into(),
            });
            (
                "0.0.0.0:8092",
                Router::new()
                    .route("/checkout/{order}", get(checkout))
                    .route("/checkout-blocking", get(checkout_blocking))
                    .with_state(app),
            )
        }
        "inventory" => (
            "127.0.0.1:8093",
            Router::new().route("/inventory", get(inventory)),
        ),
        "payments" => (
            "0.0.0.0:8094",
            Router::new()
                .route("/charge", post(charge))
                .route("/pending", get(payment_pending))
                .with_state(Arc::new(Payments::default())),
        ),
        _ => return Err("usage: rust-hyper-handoff frontend|inventory|payments".into()),
    };
    let listener = TcpListener::bind(address).await?;
    println!("{role} listening on {address}");
    axum::serve(
        listener,
        router.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await?;
    Ok(())
}
