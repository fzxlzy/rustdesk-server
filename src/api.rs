//! Account login and address book API for a personal organization.
//!
//! The Flutter client already speaks this protocol, so hbbs only has to serve
//! the endpoints on RENDEZVOUS_PORT - 2 (21114 by default). The device list is
//! built from the id/uuid/deviceInfo the client reports on login.

use crate::database::{ApiDevice, ApiUser, Database};
use axum::{
    extract::{ConnectInfo, Path, Query},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{any, get, post, put},
    Json, Router,
};
use hbb_common::{log, ResultType};
use jsonwebtoken::{decode, encode, DecodingKey, EncodingKey, Header, Validation};
use serde_derive::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{Mutex, OnceLock},
    time::{Duration, Instant},
};

const TOKEN_TTL_SECS: i64 = 30 * 24 * 3600;
const SECRET_FILE: &str = "api_secret.key";
const LOGIN_FAILURE_LIMIT: u32 = 5;
const LOGIN_BLOCK_SECS: u64 = 5 * 60;

struct LoginAttempt {
    failures: u32,
    window_started: Instant,
    blocked_until: Option<Instant>,
}

impl Default for LoginAttempt {
    fn default() -> Self {
        Self {
            failures: 0,
            window_started: Instant::now(),
            blocked_until: None,
        }
    }
}

static LOGIN_ATTEMPTS: OnceLock<Mutex<HashMap<(IpAddr, String), LoginAttempt>>> = OnceLock::new();

fn login_attempts() -> &'static Mutex<HashMap<(IpAddr, String), LoginAttempt>> {
    LOGIN_ATTEMPTS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn login_keys(ip: IpAddr, username: &str) -> [(IpAddr, String); 2] {
    [
        (ip, String::new()),
        (IpAddr::V4(Ipv4Addr::UNSPECIFIED), username.to_owned()),
    ]
}

fn login_allowed(ip: IpAddr, username: &str) -> bool {
    let Ok(attempts) = login_attempts().lock() else {
        return false;
    };
    login_keys(ip, username).iter().all(|key| {
        attempts
            .get(key)
            .and_then(|attempt| attempt.blocked_until)
            .map_or(true, |until| until <= Instant::now())
    })
}

fn record_login_failure(ip: IpAddr, username: &str) {
    let Ok(mut attempts) = login_attempts().lock() else {
        return;
    };
    let now = Instant::now();
    attempts.retain(|_, attempt| {
        attempt.blocked_until.map_or(false, |until| until > now)
            || now.duration_since(attempt.window_started) < Duration::from_secs(3600)
    });
    for key in login_keys(ip, username) {
        let attempt = attempts.entry(key).or_insert_with(|| LoginAttempt {
            window_started: now,
            ..LoginAttempt::default()
        });
        if attempt.blocked_until.map_or(false, |until| until > now) {
            continue;
        }
        attempt.failures = attempt.failures.saturating_add(1);
        if attempt.failures >= LOGIN_FAILURE_LIMIT {
            attempt.blocked_until = Some(now + Duration::from_secs(LOGIN_BLOCK_SECS));
        }
    }
}

fn record_login_success(ip: IpAddr, username: &str) {
    let Ok(mut attempts) = login_attempts().lock() else {
        return;
    };
    for key in login_keys(ip, username) {
        attempts.remove(&key);
    }
}

struct ApiState {
    db: Database,
    secret: String,
    /// hbbs public key, delivered to clients after a successful login so the
    /// only thing that has to be configured on a client is the server address.
    server_key: String,
}

static STATE: OnceLock<ApiState> = OnceLock::new();

#[derive(Debug, Serialize, Deserialize)]
struct Claims {
    sub: i64,
    exp: usize,
}

#[derive(Debug, Default, Deserialize)]
struct LoginRequest {
    #[serde(default)]
    username: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    id: String,
    #[serde(default)]
    uuid: String,
    #[serde(default, rename = "deviceInfo")]
    device_info: Value,
}

#[derive(Debug, Default, Deserialize)]
struct CurrentUserRequest {
    #[serde(default)]
    id: String,
    #[serde(default)]
    uuid: String,
}

#[derive(Debug, Default, Deserialize)]
struct PeerUpdate {
    #[serde(default)]
    id: String,
    #[serde(default)]
    hash: String,
    #[serde(default)]
    alias: String,
}

fn resp(status: StatusCode, value: Value) -> Response {
    (status, Json(value)).into_response()
}

fn ok(value: Value) -> Response {
    resp(StatusCode::OK, value)
}

fn fail(status: StatusCode, msg: &str) -> Response {
    resp(status, json!({ "error": msg }))
}

fn state() -> Result<&'static ApiState, Response> {
    STATE
        .get()
        .ok_or_else(|| fail(StatusCode::INTERNAL_SERVER_ERROR, "API is not initialized"))
}

fn user_payload(user: &ApiUser) -> Value {
    json!({
        "name": user.username,
        "display_name": user.display_name,
        "avatar": "",
        "email": "",
        "note": "",
        "status": 1,
        "is_admin": user.is_admin,
        "info": {
            "email_verification": false,
            "email_alarm_notification": false
        }
    })
}

fn make_token(secret: &str, user_id: i64) -> Result<String, Response> {
    let claims = Claims {
        sub: user_id,
        exp: (chrono::Utc::now().timestamp() + TOKEN_TTL_SECS) as usize,
    };
    encode(
        &Header::default(),
        &claims,
        &EncodingKey::from_secret(secret.as_bytes()),
    )
    .map_err(|e| fail(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))
}

/// Returns the account id and the raw token. A token is only valid while it is
/// present in `api_token`, so logout can revoke it immediately.
fn auth(headers: &HeaderMap) -> Result<(i64, String), Response> {
    let st = state()?;
    let Some(value) = headers.get("authorization") else {
        return Err(fail(StatusCode::UNAUTHORIZED, "Unauthorized"));
    };
    let Ok(value) = value.to_str() else {
        return Err(fail(StatusCode::UNAUTHORIZED, "Unauthorized"));
    };
    let Some(token) = value.strip_prefix("Bearer ") else {
        return Err(fail(StatusCode::UNAUTHORIZED, "Unauthorized"));
    };
    let data = decode::<Claims>(
        token,
        &DecodingKey::from_secret(st.secret.as_bytes()),
        &Validation::default(),
    )
    .map_err(|_| fail(StatusCode::UNAUTHORIZED, "Unauthorized"))?;
    Ok((data.claims.sub, token.to_owned()))
}

async fn auth_user(headers: &HeaderMap) -> Result<ApiUser, Response> {
    let (user_id, token) = auth(headers)?;
    let st = state()?;
    let valid = st
        .db
        .api_token_valid(&token, user_id)
        .await
        .map_err(|e| fail(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    if !valid {
        return Err(fail(StatusCode::UNAUTHORIZED, "Unauthorized"));
    }
    st.db
        .get_api_user_by_id(user_id)
        .await
        .map_err(|e| fail(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?
        .ok_or_else(|| fail(StatusCode::UNAUTHORIZED, "Unauthorized"))
}

fn peer_json(device: &ApiDevice, username: &str) -> Value {
    let info: Value = serde_json::from_str(&device.info).unwrap_or_else(|_| json!({}));
    let os = info.get("os").and_then(Value::as_str).unwrap_or("");
    let hostname = info.get("name").and_then(Value::as_str).unwrap_or("");
    let platform = if os.eq_ignore_ascii_case("windows") {
        "Windows"
    } else if os.eq_ignore_ascii_case("linux") || os.eq_ignore_ascii_case("android") {
        if os.eq_ignore_ascii_case("android") {
            "Android"
        } else {
            "Linux"
        }
    } else if os.eq_ignore_ascii_case("macos") || os.eq_ignore_ascii_case("mac os") {
        "Mac OS"
    } else {
        ""
    };
    json!({
        "id": device.id,
        "hash": device.hash,
        "password": "",
        "username": info.get("username").and_then(Value::as_str).unwrap_or(""),
        "hostname": hostname,
        "platform": platform,
        "alias": device.alias,
        "tags": [],
        "forceAlwaysRelay": "false",
        "rdpPort": "",
        "rdpUsername": "",
        "loginName": username,
        "device_group_name": "",
        "note": device.note,
        "status": device.status,
    })
}

async fn login(
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Json(req): Json<LoginRequest>,
) -> Response {
    let st = match state() {
        Ok(st) => st,
        Err(r) => return r,
    };
    if !login_allowed(addr.ip(), &req.username) {
        return fail(StatusCode::TOO_MANY_REQUESTS, "Too many login attempts");
    }
    let user = match st.db.get_api_user_by_name(&req.username).await {
        Ok(Some(user)) => user,
        Ok(None) => {
            record_login_failure(addr.ip(), &req.username);
            return fail(StatusCode::UNAUTHORIZED, "Invalid username or password");
        }
        Err(e) => return fail(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    };
    let password = req.password.clone();
    let password_hash = user.password_hash.clone();
    let verified = hbb_common::tokio::task::spawn_blocking(move || {
        bcrypt::verify(&password, &password_hash)
    })
    .await;
    match verified {
        Ok(Ok(true)) => {}
        _ => {
            record_login_failure(addr.ip(), &req.username);
            return fail(StatusCode::UNAUTHORIZED, "Invalid username or password");
        }
    }
    record_login_success(addr.ip(), &req.username);
    let info = if req.device_info.is_null() {
        "{}".to_owned()
    } else {
        req.device_info.to_string()
    };
    if let Err(e) = st
        .db
        .register_api_device(user.id, &req.id, &req.uuid, &info)
        .await
    {
        log::warn!("Failed to register device {}: {}", req.id, e);
    }
    let token = match make_token(&st.secret, user.id) {
        Ok(token) => token,
        Err(r) => return r,
    };
    if let Err(e) = st.db.store_api_token(&token, user.id).await {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string());
    }
    ok(json!({
        "access_token": token,
        "type": "access_token",
        "tfa_type": "",
        "secret": "",
        "user": user_payload(&user),
        // The client applies this to its `key` option, so no key needs to be
        // distributed with the installer. Key rotation is a server-side only
        // change: every client picks up the new value at its next login.
        "key": st.server_key,
    }))
}

async fn login_options() -> Response {
    ok(json!([]))
}

async fn health() -> Response {
    ok(json!({ "status": "ok" }))
}

async fn current_user(headers: HeaderMap, Json(req): Json<CurrentUserRequest>) -> Response {
    let user = match auth_user(&headers).await {
        Ok(user) => user,
        Err(r) => return r,
    };
    let st = match state() {
        Ok(st) => st,
        Err(r) => return r,
    };
    if let Err(e) = st
        .db
        .register_api_device(user.id, &req.id, &req.uuid, "{}")
        .await
    {
        log::warn!("Failed to refresh device {}: {}", req.id, e);
    }
    // Also refresh the key on session restore (token persisted locally), so a
    // rotated server key reaches clients that do not log in again.
    let mut payload = user_payload(&user);
    if let Some(obj) = payload.as_object_mut() {
        obj.insert("key".to_owned(), json!(st.server_key));
    }
    ok(payload)
}

async fn logout(headers: HeaderMap) -> Response {
    let (_, token) = match auth(&headers) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let st = match state() {
        Ok(st) => st,
        Err(r) => return r,
    };
    if let Err(e) = st.db.delete_api_token(&token).await {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string());
    }
    (StatusCode::OK, "").into_response()
}

async fn ab_personal(headers: HeaderMap) -> Response {
    let user = match auth_user(&headers).await {
        Ok(user) => user,
        Err(r) => return r,
    };
    ok(json!({ "guid": user.ab_guid }))
}

async fn ab_shared_profiles() -> Response {
    ok(json!({ "total": 0, "data": [] }))
}

async fn ab_settings() -> Response {
    ok(json!({ "max_peer_one_ab": 0 }))
}

async fn ab_tags(headers: HeaderMap, Path(guid): Path<String>) -> Response {
    let user = match auth_user(&headers).await {
        Ok(user) => user,
        Err(r) => return r,
    };
    if guid != user.ab_guid {
        return fail(StatusCode::FORBIDDEN, "Address book not accessible");
    }
    ok(json!([]))
}

async fn ab_peers(
    headers: HeaderMap,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let user = match auth_user(&headers).await {
        Ok(user) => user,
        Err(r) => return r,
    };
    if params.get("ab").map(String::as_str) != Some(user.ab_guid.as_str()) {
        return fail(StatusCode::FORBIDDEN, "Address book not accessible");
    }
    let st = match state() {
        Ok(st) => st,
        Err(r) => return r,
    };
    let devices = match st.db.list_api_devices(user.id).await {
        Ok(devices) => devices,
        Err(e) => return fail(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    };
    let total = devices.len();
    let current: usize = params
        .get("current")
        .and_then(|v| v.parse().ok())
        .unwrap_or(1)
        .max(1);
    let page_size: usize = params
        .get("pageSize")
        .and_then(|v| v.parse().ok())
        .unwrap_or(100)
        .max(1);
    let start = (current - 1).saturating_mul(page_size);
    let data: Vec<Value> = devices
        .iter()
        .skip(start)
        .take(page_size)
        .map(|d| peer_json(d, &user.username))
        .collect();
    ok(json!({ "total": total, "data": data }))
}

/// The client syncs a remembered connection hash here after the first login,
/// which is what makes later connections one-click and password-free.
async fn ab_peer_update(
    headers: HeaderMap,
    Path(guid): Path<String>,
    Json(req): Json<PeerUpdate>,
) -> Response {
    let user = match auth_user(&headers).await {
        Ok(user) => user,
        Err(r) => return r,
    };
    if guid != user.ab_guid {
        return fail(StatusCode::FORBIDDEN, "Address book not accessible");
    }
    let st = match state() {
        Ok(st) => st,
        Err(r) => return r,
    };
    if !req.hash.is_empty() {
        if let Err(e) = st.db.update_api_device_hash(user.id, &req.id, &req.hash).await {
            return fail(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string());
        }
    }
    if !req.alias.is_empty() {
        if let Err(e) = st.db.update_api_device_alias(user.id, &req.id, &req.alias).await {
            return fail(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string());
        }
    }
    (StatusCode::OK, "").into_response()
}

/// The Rust side posts heartbeats without an Authorization header. The device
/// id only refreshes an informational online indicator; it grants no access.
async fn heartbeat(Json(req): Json<Value>) -> Response {
    if let Some(st) = STATE.get() {
        if let Some(id) = req.get("id").and_then(Value::as_str) {
            if let Err(e) = st.db.touch_api_device(id).await {
                log::warn!("Failed to refresh device heartbeat {}: {}", id, e);
            }
        }
    }
    ok(json!({}))
}

async fn accepted() -> Response {
    (StatusCode::OK, "").into_response()
}

fn router() -> Router {
    Router::new()
        .route("/api/health", get(health))
        .route("/api/login", post(login))
        .route("/api/login-options", get(login_options))
        .route("/api/currentUser", post(current_user))
        .route("/api/logout", post(logout))
        .route("/api/ab/personal", any(ab_personal))
        .route("/api/ab/shared/profiles", any(ab_shared_profiles))
        .route("/api/ab/settings", any(ab_settings))
        .route("/api/ab/peers", any(ab_peers))
        .route("/api/ab/tags/:guid", any(ab_tags))
        .route("/api/ab/peer/update/:guid", put(ab_peer_update))
        .route("/api/heartbeat", any(heartbeat))
        .route("/api/sysinfo", any(accepted))
        .route("/api/sysinfo_ver", any(accepted))
        .route("/api/audit/:typ", any(accepted))
        .route("/api/audit", any(accepted))
        .route("/api/switch-grant", any(accepted))
}

fn load_secret() -> ResultType<String> {
    let from_env = crate::common::get_arg("API_SECRET");
    if !from_env.is_empty() {
        return Ok(from_env);
    }
    if let Ok(secret) = std::fs::read_to_string(SECRET_FILE) {
        if !secret.trim().is_empty() {
            return Ok(secret.trim().to_owned());
        }
    }
    let secret = format!("{}{}", uuid::Uuid::new_v4(), uuid::Uuid::new_v4());
    std::fs::write(SECRET_FILE, &secret)?;
    Ok(secret)
}

async fn ensure_bootstrap_user(db: &Database) {
    let Ok(count) = db.count_api_users().await else {
        return;
    };
    if count > 0 {
        return;
    }
    let password = crate::common::get_arg("API_ADMIN_PASSWORD");
    if password.is_empty() {
        log::warn!(
            "No account exists. Create one with 'rustdesk-utils adduser <name> <password>' or set API_ADMIN_PASSWORD."
        );
        return;
    }
    let username = crate::common::get_arg_or("API_ADMIN_USER", "admin".to_owned());
    match bcrypt::hash(&password, bcrypt::DEFAULT_COST) {
        Ok(hash) => {
            if let Err(e) = db.create_api_user(&username, &hash, &username, true).await {
                log::error!("Failed to create bootstrap account: {}", e);
            } else {
                log::info!("Created bootstrap account '{}'", username);
            }
        }
        Err(e) => log::error!("Failed to hash bootstrap password: {}", e),
    }
}

/// Starts the API server on a dedicated thread. `port` defaults to 21114,
/// which is what the client derives from the rendezvous server address.
/// `server_key` is the hbbs public key handed out on login / session refresh.
pub fn start(bind: Option<IpAddr>, port: u16, server_key: String) {
    std::thread::spawn(move || {
        let rt = match hbb_common::tokio::runtime::Runtime::new() {
            Ok(rt) => rt,
            Err(e) => {
                log::error!("Failed to start API runtime: {}", e);
                return;
            }
        };
        rt.block_on(async move {
            let db_url = crate::common::get_arg_or("DB_URL", "db_v2.sqlite3".to_owned());
            let db = match Database::new(&db_url).await {
                Ok(db) => db,
                Err(e) => {
                    log::error!("Failed to open API database {}: {}", db_url, e);
                    return;
                }
            };
            ensure_bootstrap_user(&db).await;
            let secret = match load_secret() {
                Ok(secret) => secret,
                Err(e) => {
                    log::error!("Failed to load API secret: {}", e);
                    return;
                }
            };
            if STATE
                .set(ApiState {
                    db,
                    secret,
                    server_key,
                })
                .is_err()
            {
                log::error!("API state already initialized");
                return;
            }
            let addr = std::net::SocketAddr::new(
                bind.unwrap_or_else(|| std::net::Ipv4Addr::UNSPECIFIED.into()),
                port,
            );
            let cert = crate::common::get_arg("API_TLS_CERT");
            let key = crate::common::get_arg("API_TLS_KEY");
            if cert.is_empty() != key.is_empty() {
                log::error!("API_TLS_CERT and API_TLS_KEY must be configured together");
                return;
            }
            let app = router().into_make_service_with_connect_info::<SocketAddr>();
            if !cert.is_empty() {
                let config = match axum_server::tls_rustls::RustlsConfig::from_pem_file(&cert, &key).await {
                    Ok(config) => config,
                    Err(e) => {
                        log::error!("Failed to load API TLS certificate: {}", e);
                        return;
                    }
                };
                log::info!("Account API listening on https://{}", addr);
                if let Err(e) = axum_server::bind_rustls(addr, config).serve(app).await {
                    log::error!("API server stopped: {}", e);
                }
            } else {
                log::warn!("Account API listening on http://{} (TLS is disabled)", addr);
                if let Err(e) = axum::Server::bind(&addr).serve(app).await {
                    log::error!("API server stopped: {}", e);
                }
            }
        });
    });
}

/// Account creation for `rustdesk-utils adduser`.
pub fn create_user_cli(username: &str, password: &str, is_admin: bool) -> ResultType<()> {
    let rt = hbb_common::tokio::runtime::Runtime::new()?;
    rt.block_on(async {
        let db_url = crate::common::get_arg_or("DB_URL", "db_v2.sqlite3".to_owned());
        let db = Database::new(&db_url).await?;
        let hash = bcrypt::hash(password, bcrypt::DEFAULT_COST)?;
        db.create_api_user(username, &hash, username, is_admin).await?;
        Ok(())
    })
}

/// One-shot initialization for `rustdesk-utils init`.
///
/// Creates the API secret file (if absent) and the first account, so a fresh
/// deployment needs exactly one command instead of three separate steps.
/// Returns the number of accounts that already existed before this call.
pub fn init_cli(username: &str, password: &str) -> ResultType<i64> {
    // load_secret() writes api_secret.key on first use; the running server
    // reads the same file, so tokens stay valid across restarts.
    load_secret()?;
    let rt = hbb_common::tokio::runtime::Runtime::new()?;
    rt.block_on(async {
        let db_url = crate::common::get_arg_or("DB_URL", "db_v2.sqlite3".to_owned());
        let db = Database::new(&db_url).await?;
        let existing = db.count_api_users().await?;
        if existing == 0 {
            let hash = bcrypt::hash(password, bcrypt::DEFAULT_COST)?;
            db.create_api_user(username, &hash, username, true).await?;
        }
        Ok(existing)
    })
}

/// Generate a one-time password for `rustdesk-utils init` without arguments.
pub fn random_password() -> String {
    let raw = format!("{}{}", uuid::Uuid::new_v4(), uuid::Uuid::new_v4());
    raw.replace('-', "")[..16].to_owned()
}
