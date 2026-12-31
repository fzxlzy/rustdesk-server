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
const REGISTER_MIN_PASSWORD_LEN: usize = 8;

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

/// Registration attempts are throttled per source IP, independently of login
/// attempts, so a burst of account creation cannot be used to spam the DB.
fn register_attempts() -> &'static Mutex<HashMap<IpAddr, LoginAttempt>> {
    static ATTEMPTS: OnceLock<Mutex<HashMap<IpAddr, LoginAttempt>>> = OnceLock::new();
    ATTEMPTS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn register_allowed(ip: IpAddr) -> bool {
    let Ok(attempts) = register_attempts().lock() else {
        return false;
    };
    attempts
        .get(&ip)
        .and_then(|a| a.blocked_until)
        .map_or(true, |until| until <= Instant::now())
}

fn record_register_failure(ip: IpAddr) {
    let Ok(mut attempts) = register_attempts().lock() else {
        return;
    };
    let now = Instant::now();
    attempts.retain(|_, a| {
        a.blocked_until.map_or(false, |until| until > now)
            || now.duration_since(a.window_started) < Duration::from_secs(3600)
    });
    let attempt = attempts.entry(ip).or_insert_with(|| LoginAttempt {
        window_started: now,
        ..LoginAttempt::default()
    });
    if attempt.blocked_until.map_or(false, |until| until > now) {
        return;
    }
    attempt.failures = attempt.failures.saturating_add(1);
    if attempt.failures >= LOGIN_FAILURE_LIMIT {
        attempt.blocked_until = Some(now + Duration::from_secs(LOGIN_BLOCK_SECS));
    }
}

fn record_register_success(ip: IpAddr) {
    let Ok(mut attempts) = register_attempts().lock() else {
        return;
    };
    attempts.remove(&ip);
}

pub(crate) struct ApiState {
    pub(crate) db: Database,
    pub(crate) secret: String,
    /// hbbs public key, delivered to clients after a successful login so the
    /// only thing that has to be configured on a client is the API address.
    pub(crate) server_key: String,
    /// Rendezvous (ID) server host delivered on login, applied to the client's
    /// `custom-rendezvous-server` option.
    pub(crate) rendezvous_server: String,
    /// Relay server host delivered on login, applied to the client's
    /// `relay-server` option.
    pub(crate) relay_server: String,
}

static STATE: OnceLock<ApiState> = OnceLock::new();

/// Resolve the network settings handed out on login.
///
/// A private client only has the API address baked in; everything else (hbbs
/// host, relay host, public key) comes from here. Set `API_RENDEZVOUS_SERVER`
/// and/or `API_RELAY_SERVER` when hbbs/hbbr are not reachable at their default
/// ports on the same host. Otherwise they fall back to hbbs' `-r` /
/// `--relay-servers` argument (which Docker exposes as `RELAY`), so a normal
/// deployment needs no extra configuration.
fn server_settings() -> (String, String) {
    let relay_arg = crate::common::get_arg("relay-servers");
    let first_relay = relay_arg
        .split(',')
        .find(|s| !s.trim().is_empty())
        .unwrap_or("")
        .trim()
        .to_owned();

    let rendezvous = crate::common::get_arg("API_RENDEZVOUS_SERVER");
    let relay = crate::common::get_arg("API_RELAY_SERVER");
    let rendezvous = if rendezvous.is_empty() {
        host_only(&first_relay)
    } else {
        rendezvous
    };
    let relay = if relay.is_empty() {
        if first_relay.is_empty() {
            rendezvous.clone()
        } else {
            first_relay
        }
    } else {
        relay
    };
    (rendezvous, relay)
}

/// Strip a trailing `:port`, keeping bracketed IPv6 hosts intact.
fn host_only(server: &str) -> String {
    let s = server.trim();
    if let Some(rest) = s.strip_prefix('[') {
        return rest
            .split(']')
            .next()
            .map(|h| format!("[{h}]"))
            .unwrap_or_default();
    }
    match s.rsplit_once(':') {
        Some((host, port))
            if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) =>
        {
            host.to_owned()
        }
        _ => s.to_owned(),
    }
}

/// Fields merged into login / register / currentUser responses so the client
/// can point itself at the right hbbs/hbbr without any build-time addresses.
fn server_options(st: &ApiState) -> Value {
    // Omit empty hosts rather than sending "". The Dart side ignores empty
    // values and derives both hosts from its baked-in API address, so a
    // deployment that only sets the API domain still gets online. Sending an
    // empty string would look like a deliberate (and wrong) configuration.
    let mut opts = json!({ "key": st.server_key });
    if let Some(obj) = opts.as_object_mut() {
        if !st.rendezvous_server.is_empty() {
            obj.insert(
                "rendezvous_server".to_owned(),
                json!(st.rendezvous_server),
            );
        }
        if !st.relay_server.is_empty() {
            obj.insert("relay_server".to_owned(), json!(st.relay_server));
        }
    }
    opts
}

/// Like `ok`, but always attaches the login-delivered server settings.
fn ok_with_server(st: &ApiState, mut payload: Value) -> Response {
    let opts = server_options(st);
    if let (Some(dst), Some(src)) = (payload.as_object_mut(), opts.as_object()) {
        for (k, v) in src {
            dst.insert(k.clone(), v.clone());
        }
    }
    ok(payload)
}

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
struct RegisterRequest {
    #[serde(default)]
    username: String,
    #[serde(default)]
    password: String,
    /// Invitation code; must equal API_REGISTER_TOKEN.
    #[serde(default)]
    token: String,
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

pub(crate) fn resp(status: StatusCode, value: Value) -> Response {
    (status, Json(value)).into_response()
}

pub(crate) fn ok(value: Value) -> Response {
    resp(StatusCode::OK, value)
}

pub(crate) fn fail(status: StatusCode, msg: &str) -> Response {
    resp(status, json!({ "error": msg }))
}

pub(crate) fn state() -> Result<&'static ApiState, Response> {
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

pub(crate) async fn auth_user(headers: &HeaderMap) -> Result<ApiUser, Response> {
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
    // The client applies these to its `key`, `custom-rendezvous-server` and
    // `relay-server` options, so the installer only needs the API address.
    // Rotating the key or moving hbbs/hbbr becomes a server-side only change:
    // every client picks up the new values at its next login.
    ok_with_server(
        st,
        json!({
            "access_token": token,
            "type": "access_token",
            "tfa_type": "",
            "secret": "",
            "user": user_payload(&user),
        }),
    )
}

/// Self-service sign-up. Disabled unless `API_REGISTER_TOKEN` is set; that
/// value then acts as an invitation code that members must supply.
fn register_token() -> String {
    crate::common::get_arg("API_REGISTER_TOKEN")
}

pub(crate) fn validate_new_account(username: &str, password: &str) -> Result<(), &'static str> {
    if !(3..=32).contains(&username.len())
        || !username
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        return Err("Username must be 3-32 characters: letters, digits, _, - or .");
    }
    if password.len() < REGISTER_MIN_PASSWORD_LEN {
        return Err("Password must be at least 8 characters");
    }
    Ok(())
}

async fn register(
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Json(req): Json<RegisterRequest>,
) -> Response {
    let expected = register_token();
    if expected.is_empty() {
        return fail(StatusCode::NOT_FOUND, "Self-service registration is disabled");
    }
    if req.token != expected {
        record_register_failure(addr.ip());
        return fail(StatusCode::FORBIDDEN, "Invalid invitation code");
    }
    if !register_allowed(addr.ip()) {
        return fail(StatusCode::TOO_MANY_REQUESTS, "Too many attempts");
    }
    if let Err(e) = validate_new_account(&req.username, &req.password) {
        record_register_failure(addr.ip());
        return fail(StatusCode::BAD_REQUEST, e);
    }
    let st = match state() {
        Ok(st) => st,
        Err(r) => return r,
    };
    match st.db.get_api_user_by_name(&req.username).await {
        Ok(Some(_)) => {
            record_register_failure(addr.ip());
            return fail(StatusCode::CONFLICT, "Username already exists");
        }
        Ok(None) => {}
        Err(e) => return fail(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    }
    let password = req.password.clone();
    let hash = match hbb_common::tokio::task::spawn_blocking(move || {
        bcrypt::hash(&password, bcrypt::DEFAULT_COST)
    })
    .await
    {
        Ok(Ok(hash)) => hash,
        _ => return fail(StatusCode::INTERNAL_SERVER_ERROR, "Failed to hash password"),
    };
    let user_id = match st
        .db
        .create_api_user(&req.username, &hash, &req.username, false)
        .await
    {
        Ok(id) => id,
        Err(e) => return fail(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    };
    let token = match make_token(&st.secret, user_id) {
        Ok(token) => token,
        Err(r) => return r,
    };
    if let Err(e) = st.db.store_api_token(&token, user_id).await {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string());
    }
    record_register_success(addr.ip());
    log::info!("Self-registered account '{}'", req.username);
    ok_with_server(
        st,
        json!({
            "access_token": token,
            "type": "access_token",
            "user": { "name": req.username, "is_admin": false },
        }),
    )
}

async fn register_page() -> Response {
    let body = if register_token().is_empty() {
        REGISTER_DISABLED_HTML
    } else {
        REGISTER_PAGE_HTML
    };
    let mut resp = body.into_response();
    resp.headers_mut().insert(
        axum::http::header::CONTENT_TYPE,
        "text/html; charset=utf-8".parse().unwrap(),
    );
    resp
}

const REGISTER_DISABLED_HTML: &str = r#"<!doctype html><html lang="zh"><meta charset="utf-8">
<title>创建账号</title><body style="font-family:system-ui,sans-serif;max-width:420px;margin:10vh auto;padding:24px">
<h2>创建账号</h2><p>当前服务器未开放自助注册。请联系管理员为你创建账号。</p></body></html>"#;

const REGISTER_PAGE_HTML: &str = r#"<!doctype html><html lang="zh"><meta charset="utf-8">
<title>创建账号</title>
<body style="font-family:system-ui,sans-serif;max-width:420px;margin:8vh auto;padding:24px">
<h2>创建账号</h2>
<p style="color:#555">创建后即可在 RustDesk 客户端用账号密码登录。</p>
<form id="f" style="display:grid;gap:12px">
  <label>用户名<input id="u" required autocomplete="username" style="display:block;width:100%;padding:8px;box-sizing:border-box"></label>
  <label>密码（至少 8 位）<input id="p" type="password" required minlength="8" autocomplete="new-password" style="display:block;width:100%;padding:8px;box-sizing:border-box"></label>
  <label>确认密码<input id="p2" type="password" required style="display:block;width:100%;padding:8px;box-sizing:border-box"></label>
  <label>邀请码<input id="t" required style="display:block;width:100%;padding:8px;box-sizing:border-box"></label>
  <button type="submit" style="padding:10px;font-size:15px">创建账号</button>
</form>
<p id="msg" style="margin-top:16px"></p>
<script>
document.getElementById('f').addEventListener('submit', async (e) => {
  e.preventDefault();
  const msg = document.getElementById('msg');
  const p = document.getElementById('p').value;
  if (p !== document.getElementById('p2').value) { msg.textContent = '两次密码不一致'; return; }
  msg.textContent = '正在创建...';
  try {
    const r = await fetch('/api/register', {
      method: 'POST', headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({
        username: document.getElementById('u').value.trim(),
        password: p, token: document.getElementById('t').value.trim()
      })
    });
    const d = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(d.error || ('HTTP ' + r.status));
    msg.textContent = '创建成功，请回到 RustDesk 客户端登录。';
    document.getElementById('f').style.display = 'none';
  } catch (err) { msg.textContent = '失败：' + err.message; }
});
</script></body></html>"#;

async fn login_options() -> Response {
    ok(json!([]))
}

async fn health() -> Response {
    // Expose the login-delivered hosts (plus the public key) so an operator can
    // confirm what clients will receive with a single unauthenticated curl.
    // This is diagnostic only: empty hosts are omitted and the client derives
    // them from its API address.
    let mut payload = json!({ "status": "ok" });
    if let Ok(st) = state() {
        if let (Some(dst), Some(src)) =
            (payload.as_object_mut(), server_options(st).as_object())
        {
            for (k, v) in src {
                dst.insert(k.clone(), v.clone());
            }
        }
    }
    ok(payload)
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
    // Also refresh the server settings on session restore (token persisted
    // locally), so a rotated key or a moved hbbs/hbbr reaches clients that
    // never log in again.
    ok_with_server(st, user_payload(&user))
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

/// Devices the account may see, paired with the owner's username.
/// An admin account is the "full permissions" role: its address book holds
/// every device in the organization, so it can reach any PC without having
/// to be assigned those devices one by one.
async fn visible_devices(
    st: &'static ApiState,
    user: &ApiUser,
) -> Result<Vec<(ApiDevice, String)>, Response> {
    if user.is_admin {
        st.db
            .list_all_api_devices()
            .await
            .map_err(|e| fail(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))
    } else {
        let devices = st
            .db
            .list_api_devices(user.id)
            .await
            .map_err(|e| fail(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
        Ok(devices
            .into_iter()
            .map(|d| (d, user.username.clone()))
            .collect())
    }
}

fn page_start(params: &HashMap<String, String>) -> usize {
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
    (current - 1).saturating_mul(page_size)
}

fn page_size(params: &HashMap<String, String>) -> usize {
    params
        .get("pageSize")
        .and_then(|v| v.parse().ok())
        .unwrap_or(100)
        .max(1)
}

async fn ab_peers(headers: HeaderMap, Query(params): Query<HashMap<String, String>>) -> Response {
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
    let devices = match visible_devices(st, &user).await {
        Ok(devices) => devices,
        Err(r) => return r,
    };
    let total = devices.len();
    let data: Vec<Value> = devices
        .iter()
        .skip(page_start(&params))
        .take(page_size(&params))
        .map(|(d, owner)| peer_json(d, owner))
        .collect();
    ok(json!({ "total": total, "data": data }))
}

// ---- "Group" tab endpoints -------------------------------------------------
//
// The desktop client's group tab always queries these three paths. Upstream
// hbbs has no such API, so a 404 with an empty body was jsonDecode'd by Dart
// and surfaced as "HTTP 404, FormatException: Unexpected end of input".
// Answer with the same pagination shape as the address book instead.

/// No device-group feature in this deployment: an empty, successful list.
async fn group_device_groups() -> Response {
    ok(json!({ "total": 0, "data": [] }))
}

/// Accounts visible in the group tab. Admins see the whole organization;
/// regular accounts only see themselves.
async fn group_users(
    headers: HeaderMap,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let user = match auth_user(&headers).await {
        Ok(user) => user,
        Err(r) => return r,
    };
    let st = match state() {
        Ok(st) => st,
        Err(r) => return r,
    };
    let users: Vec<ApiUser> = if user.is_admin {
        match st.db.list_api_users().await {
            Ok(users) => users,
            Err(e) => return fail(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
        }
    } else {
        vec![user]
    };
    let data: Vec<Value> = users
        .iter()
        .skip(page_start(&params))
        .take(page_size(&params))
        .map(|u| {
            json!({
                "name": u.username,
                "display_name": u.display_name,
                "avatar": "",
                "email": "",
                "note": "",
                "status": 1,
                "is_admin": u.is_admin,
            })
        })
        .collect();
    ok(json!({ "total": users.len(), "data": data }))
}

/// Devices visible in the group tab, using the same visibility rules as the
/// address book. `PeerPayload.toPeer` expects the raw device info as `info`.
async fn group_peers(
    headers: HeaderMap,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let user = match auth_user(&headers).await {
        Ok(user) => user,
        Err(r) => return r,
    };
    let st = match state() {
        Ok(st) => st,
        Err(r) => return r,
    };
    let devices = match visible_devices(st, &user).await {
        Ok(devices) => devices,
        Err(r) => return r,
    };
    let total = devices.len();
    let data: Vec<Value> = devices
        .iter()
        .skip(page_start(&params))
        .take(page_size(&params))
        .map(|(d, owner)| {
            let mut info: Value = serde_json::from_str(&d.info).unwrap_or_else(|_| json!({}));
            if let Some(obj) = info.as_object_mut() {
                // Login deviceInfo usually carries "name", while
                // PeerPayload.toPeer looks for "device_name".
                if !obj.contains_key("device_name") {
                    if let Some(name) = obj.get("name").cloned() {
                        obj.insert("device_name".to_owned(), name);
                    }
                }
            }
            json!({
                "id": d.id,
                "info": info,
                "status": 1,
                "user": owner,
                "user_name": owner,
                "device_group_name": "",
                "note": d.note,
            })
        })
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
        .route("/register", get(register_page))
        .route("/api/register", post(register))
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
        // Group tab: empty device groups, accessible users and peers.
        .route("/api/device-group/accessible", get(group_device_groups))
        .route("/api/users", get(group_users))
        .route("/api/peers", get(group_peers))
        .route("/api/heartbeat", any(heartbeat))
        .route("/api/sysinfo", any(accepted))
        .route("/api/sysinfo_ver", any(accepted))
        .route("/api/audit/:typ", any(accepted))
        .route("/api/audit", any(accepted))
        .route("/api/switch-grant", any(accepted))
        // Administration console. Every /api/admin/* handler re-checks
        // `is_admin`; the page itself is public and authenticates via
        // /api/login with an admin account.
        .route("/admin", get(crate::admin::admin_page))
        .route("/api/admin/overview", get(crate::admin::overview))
        .route("/api/admin/users", get(crate::admin::list_users))
        .route("/api/admin/devices", get(crate::admin::list_devices))
        .route("/api/admin/user/create", post(crate::admin::create_user))
        .route("/api/admin/user/:id/update", post(crate::admin::update_user))
        .route("/api/admin/user/:id/delete", post(crate::admin::delete_user))
        .route("/api/admin/user/:id/revoke", post(crate::admin::revoke_user))
        .route(
            "/api/admin/device/:id/update",
            post(crate::admin::update_device),
        )
        .route(
            "/api/admin/device/:id/delete",
            post(crate::admin::delete_device),
        )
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

/// Starts the API server on a dedicated thread. `port` defaults to 21114.
/// `server_key` is the hbbs public key handed out on login / session refresh,
/// together with the rendezvous and relay hosts resolved by `server_settings`.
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
            let (rendezvous_server, relay_server) = server_settings();
            log::info!(
                "API will deliver rendezvous={:?}, relay={:?} on login",
                rendezvous_server,
                relay_server
            );
            if rendezvous_server.is_empty() || relay_server.is_empty() {
                log::warn!(
                    "No relay host configured: set RELAY (hbbs -r), API_RENDEZVOUS_SERVER \
                     or API_RELAY_SERVER to deliver explicit hosts. Until then clients \
                     derive hbbs/relay from their API address."
                );
            }
            if STATE
                .set(ApiState {
                    db,
                    secret,
                    server_key,
                    rendezvous_server,
                    relay_server,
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

/// Account listing for `rustdesk-utils listusers`.
pub fn list_users_cli() -> ResultType<Vec<String>> {
    let rt = hbb_common::tokio::runtime::Runtime::new()?;
    rt.block_on(async {
        let db_url = crate::common::get_arg_or("DB_URL", "db_v2.sqlite3".to_owned());
        let db = Database::new(&db_url).await?;
        Ok(db
            .list_api_users()
            .await?
            .into_iter()
            .map(|u| {
                if u.is_admin {
                    format!("{} (admin)", u.username)
                } else {
                    u.username
                }
            })
            .collect())
    })
}

/// Password change for `rustdesk-utils passwd`.
pub fn passwd_cli(username: &str, password: &str) -> ResultType<bool> {
    let hash = bcrypt::hash(password, bcrypt::DEFAULT_COST)?;
    let rt = hbb_common::tokio::runtime::Runtime::new()?;
    rt.block_on(async {
        let db_url = crate::common::get_arg_or("DB_URL", "db_v2.sqlite3".to_owned());
        let db = Database::new(&db_url).await?;
        db.update_api_user_password(username, &hash).await
    })
}

/// Generate a one-time password for `rustdesk-utils init` without arguments.
pub fn random_password() -> String {
    let raw = format!("{}{}", uuid::Uuid::new_v4(), uuid::Uuid::new_v4());
    raw.replace('-', "")[..16].to_owned()
}
