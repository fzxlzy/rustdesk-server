//! Web administration console for a personal organization.
//!
//! `GET /admin` serves a self-contained page (no external assets, no CDN) that
//! authenticates with an existing admin account through `/api/login`. All
//! `/api/admin/*` handlers re-check `is_admin` on every request, so being able
//! to load the HTML grants nothing by itself.
//!
//! The two roles are intentionally simple:
//! * a normal account sees and controls only the devices assigned to it;
//! * an admin account is the "full permissions" role - its address book holds
//!   every device in the organization, and it can assign devices to anyone.

use crate::api::{auth_user, fail, ok, state, validate_new_account};
use crate::database::{ApiUser, Database};
use axum::{
    extract::Path,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use hbb_common::log;
use serde_derive::Deserialize;
use serde_json::{json, Value};

const ADMIN_PAGE_HTML: &str = r##"<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>RustDesk 管理后台</title>
<style>
*{box-sizing:border-box}body{margin:0;background:#f4f6f9;color:#1f2329;
 font-family:system-ui,-apple-system,"Segoe UI","Microsoft YaHei",sans-serif;font-size:14px}
button,input,select{font:inherit}button{cursor:pointer;border:1px solid #d0d5dd;background:#fff;
 border-radius:6px;padding:6px 12px;color:#1f2329}button:hover{background:#f0f3f8}
button.primary{background:#2563eb;border-color:#2563eb;color:#fff}button.primary:hover{background:#1d4ed8}
button.danger{color:#c0392b}button.small{padding:3px 8px;font-size:12px}
input,select{border:1px solid #d0d5dd;border-radius:6px;padding:7px 9px;background:#fff;color:#1f2329}
input:focus,select:focus{outline:2px solid #bfd4ff;outline-offset:0}
.login{min-height:100vh;display:flex;align-items:center;justify-content:center;padding:20px}
.card{background:#fff;border:1px solid #e3e8ef;border-radius:12px;padding:28px;width:100%;max-width:420px;
 box-shadow:0 8px 30px rgba(20,30,60,.08)}.card h1{margin:0 0 6px;font-size:22px}
.muted{color:#667085;margin:0 0 20px;line-height:1.6}
.card form{display:grid;gap:14px}.card label{display:grid;gap:6px;color:#344054}
.card input{width:100%}.card button{padding:10px;font-size:15px}
header{background:#fff;border-bottom:1px solid #e3e8ef;padding:12px 24px;display:flex;
 align-items:center;justify-content:space-between;gap:12px}header b{font-size:17px}
header .right{display:flex;gap:8px;align-items:center}#who{color:#667085;margin-left:10px;font-weight:400}
main{max-width:1280px;margin:0 auto;padding:20px 24px 60px}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin-bottom:18px}
.stat{background:#fff;border:1px solid #e3e8ef;border-radius:10px;padding:14px 16px}
.stat .n{font-size:24px;font-weight:600}.stat .t{color:#667085;margin-top:2px}
.tabs{display:flex;gap:6px;margin-bottom:14px}.tabs button{border-radius:8px}
.tabs button.active{background:#2563eb;border-color:#2563eb;color:#fff}
.panel{background:#fff;border:1px solid #e3e8ef;border-radius:10px;padding:16px;margin-bottom:16px}
.panel h2{font-size:15px;margin:0 0 12px}.panel-head{display:flex;align-items:center;justify-content:space-between;gap:12px;margin-bottom:12px}
.panel-head h2{margin:0}.inline{display:flex;flex-wrap:wrap;gap:8px;align-items:center}
.chk{display:flex;align-items:center;gap:5px;color:#344054;white-space:nowrap}
table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:9px 10px;border-bottom:1px solid #eef1f6;vertical-align:middle}
th{color:#667085;font-weight:500;font-size:12px;background:#fafbfd}tr:last-child td{border-bottom:0}
td.actions{white-space:nowrap}td.actions button{margin-right:4px}
.tag{display:inline-block;padding:2px 8px;border-radius:20px;font-size:12px;background:#eef2f7;color:#475467}
.tag.admin{background:#fff1dc;color:#b45309}.tag.on{background:#e4f7ea;color:#16794a}.tag.off{background:#f1f3f6;color:#7b8494}
.msg{min-height:20px;color:#16794a;padding:0 24px 20px;max-width:1280px;margin:0 auto}
.msg.bad{color:#c0392b}.mono{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:12px}
.filter{min-width:200px}.hint{color:#667085;font-size:12px;margin:8px 0 0}
</style></head><body>
<div id="login" class="login"><div class="card">
<h1>RustDesk 管理后台</h1>
<p class="muted">用管理员账号登录后，可查看当前所有账号及其设备，并自由分配设备、授予或撤销全部权限。</p>
<form id="loginForm"><label>用户名<input id="loginUser" required autocomplete="username"></label>
<label>密码<input id="loginPass" type="password" required autocomplete="current-password"></label>
<button class="primary" type="submit">登录</button></form>
<p id="loginMsg" class="msg bad" style="padding:12px 0 0"></p>
</div></div>
<div id="app" style="display:none">
<header><div><b>RustDesk 管理后台</b><span id="who"></span></div>
<div class="right"><button id="refreshBtn">刷新</button><button id="logoutBtn">退出</button></div></header>
<main>
<div id="stats" class="stats"></div>
<div class="tabs"><button data-tab="users" class="active">账号管理</button><button data-tab="devices">设备管理</button></div>
<section id="tab-users">
<div class="panel"><h2>创建账号</h2>
<form id="createForm" class="inline">
<input id="newUser" placeholder="用户名" required><input id="newPass" type="password" placeholder="密码（至少 8 位）" required minlength="8">
<input id="newDisplay" placeholder="显示名（可选）">
<label class="chk"><input id="newAdmin" type="checkbox"> 管理员（拥有全部设备权限）</label>
<button class="primary" type="submit">创建账号</button></form>
<p class="hint">普通账号只能看到分配给自己的设备；管理员账号的地址簿自动包含组织内所有设备。</p></div>
<div class="panel"><div class="panel-head"><h2>账号列表</h2><input id="userFilter" class="filter" placeholder="搜索用户名 / 显示名"></div>
<table><thead><tr><th>ID</th><th>用户名</th><th>显示名</th><th>角色</th><th>设备数</th><th>操作</th></tr></thead>
<tbody id="userRows"></tbody></table></div></section>
<section id="tab-devices" style="display:none"><div class="panel">
<div class="panel-head"><h2>全部设备</h2><input id="deviceFilter" class="filter" placeholder="搜索 ID / 名称 / 归属账号"></div>
<table><thead><tr><th>RustDesk ID</th><th>名称 / 别名</th><th>系统</th><th>归属账号</th><th>状态</th><th>最后在线</th><th>备注</th><th>操作</th></tr></thead>
<tbody id="deviceRows"></tbody></table>
<p class="hint">在线状态来自 hbbs 的注册状态（首次注册前用心跳兜底）。修改归属后，设备会出现在目标账号的地址簿中；管理员始终可见全部设备。</p>
</div></section></main>
<p id="msg" class="msg"></p></div>
<script>
const $ = (id) => document.getElementById(id);
let token = sessionStorage.getItem('rd_admin_token') || '';
let users = [], devices = [], accounts = [];

function setMsg(t, bad) { const m = $('msg'); m.textContent = t || ''; m.className = bad ? 'msg bad' : 'msg'; }
function el(tag, text, cls) { const n = document.createElement(tag); if (text !== undefined) n.textContent = text; if (cls) n.className = cls; return n; }
function fail(e) { setMsg(e && e.message ? e.message : String(e), true); }

async function api(path, body) {
  const r = await fetch('/api/admin' + path, {
    method: body === undefined ? 'GET' : 'POST',
    headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + token },
    body: body === undefined ? undefined : JSON.stringify(body || {})
  });
  if (r.status === 401) { logout(); throw new Error('登录已失效，请重新登录'); }
  const text = await r.text();
  let d = {}; try { d = text ? JSON.parse(text) : {}; } catch (e) {}
  if (!r.ok) throw new Error(d.error || ('HTTP ' + r.status));
  return d;
}

function showApp() { $('login').style.display = 'none'; $('app').style.display = ''; }
function logout() { token = ''; sessionStorage.removeItem('rd_admin_token'); $('app').style.display = 'none'; $('login').style.display = ''; }

$('loginForm').addEventListener('submit', async (e) => {
  e.preventDefault(); $('loginMsg').textContent = '';
  try {
    const r = await fetch('/api/login', { method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: $('loginUser').value.trim(), password: $('loginPass').value }) });
    const d = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(d.error || ('HTTP ' + r.status));
    if (!d.user || !d.user.is_admin) throw new Error('该账号不是管理员，无法进入后台');
    token = d.access_token; sessionStorage.setItem('rd_admin_token', token);
    $('who').textContent = '（' + d.user.name + '，管理员）';
    $('loginPass').value = '';
    showApp(); await refresh();
  } catch (err) { $('loginMsg').textContent = '登录失败：' + err.message; }
});

$('refreshBtn').onclick = () => refresh().catch(fail);
$('logoutBtn').onclick = async () => {
  try { await fetch('/api/logout', { method: 'POST', headers: { 'Authorization': 'Bearer ' + token } }); } catch (e) {}
  logout();
};
document.querySelectorAll('.tabs button').forEach((b) => {
  b.onclick = () => {
    document.querySelectorAll('.tabs button').forEach((x) => x.classList.remove('active'));
    b.classList.add('active');
    $('tab-users').style.display = b.dataset.tab === 'users' ? '' : 'none';
    $('tab-devices').style.display = b.dataset.tab === 'devices' ? '' : 'none';
  };
});
$('userFilter').oninput = renderUsers;
$('deviceFilter').oninput = renderDevices;

$('createForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  try {
    await api('/user/create', { username: $('newUser').value.trim(), password: $('newPass').value,
      display_name: $('newDisplay').value.trim(), is_admin: $('newAdmin').checked });
    $('createForm').reset(); setMsg('账号已创建'); await refresh();
  } catch (err) { fail(err); }
});

function actionBtn(label, fn, cls) {
  const b = el('button', label, 'small ' + (cls || '')); b.type = 'button';
  b.onclick = async () => { try { setMsg('处理中...'); await fn(); await refresh(); } catch (e) { fail(e); } };
  return b;
}
function stat(n, t) { const d = el('div', '', 'stat'); d.appendChild(el('div', String(n), 'n')); d.appendChild(el('div', t, 't')); return d; }

function renderStats(o) {
  const s = $('stats'); s.textContent = '';
  s.appendChild(stat(o.users, '账号')); s.appendChild(stat(o.admins, '管理员'));
  s.appendChild(stat(o.devices, '设备')); s.appendChild(stat(o.online, '在线设备'));
}

function renderUsers() {
  const body = $('userRows'); body.textContent = '';
  const q = $('userFilter').value.trim().toLowerCase();
  users.filter((u) => !q || u.username.toLowerCase().includes(q) || (u.display_name || '').toLowerCase().includes(q))
    .forEach((u) => {
      const tr = el('tr');
      tr.appendChild(el('td', String(u.id), 'mono'));
      tr.appendChild(el('td', u.username));
      tr.appendChild(el('td', u.display_name || ''));
      const role = el('td'); role.appendChild(el('span', u.is_admin ? '管理员' : '普通账号', u.is_admin ? 'tag admin' : 'tag')); tr.appendChild(role);
      tr.appendChild(el('td', String(u.device_count)));
      const td = el('td', '', 'actions');
      td.appendChild(actionBtn(u.is_admin ? '撤销管理员' : '设为管理员',
        () => api('/user/' + u.id + '/update', { is_admin: !u.is_admin })));
      td.appendChild(actionBtn('改密码', () => {
        const p = prompt('为 ' + u.username + ' 设置新密码（至少 8 位）');
        if (!p) return; if (p.length < 8) throw new Error('密码至少 8 位');
        return api('/user/' + u.id + '/update', { password: p });
      }));
      td.appendChild(actionBtn('改显示名', () => {
        const v = prompt('显示名', u.display_name || ''); if (v === null) return;
        return api('/user/' + u.id + '/update', { display_name: v.trim() || u.username });
      }));
      td.appendChild(actionBtn('强制下线', () => {
        if (!confirm('确定让 ' + u.username + ' 的所有登录态立即失效？')) return;
        return api('/user/' + u.id + '/revoke', {});
      }));
      td.appendChild(actionBtn('删除', () => {
        if (!confirm('删除账号 ' + u.username + '？其名下 ' + u.device_count + ' 台设备记录会一并移除，设备下次登录会重新登记。')) return;
        return api('/user/' + u.id + '/delete', {});
      }, 'danger'));
      tr.appendChild(td); body.appendChild(tr);
    });
}

function renderDevices() {
  const body = $('deviceRows'); body.textContent = '';
  const q = $('deviceFilter').value.trim().toLowerCase();
  devices.filter((d) => !q || [d.id, d.alias, d.hostname, d.owner].join(' ').toLowerCase().includes(q))
    .forEach((d) => {
      const tr = el('tr');
      tr.appendChild(el('td', d.id, 'mono'));
      const name = el('td'); const alias = el('input'); alias.value = d.alias || ''; alias.placeholder = d.hostname || '未命名'; alias.style.width = '140px';
      alias.onchange = async () => { try { await api('/device/' + encodeURIComponent(d.id) + '/update', { alias: alias.value }); await refresh(); } catch (e) { fail(e); } };
      name.appendChild(alias); if (d.hostname && d.hostname !== d.alias) name.appendChild(el('div', d.hostname, 'hint')); tr.appendChild(name);
      tr.appendChild(el('td', d.platform || d.os || ''));
      const own = el('td'); const sel = el('select');
      accounts.forEach((a) => { const o = el('option', a.username); o.value = String(a.id); if (a.id === d.owner_id) o.selected = true; sel.appendChild(o); });
      if (!accounts.some((a) => a.id === d.owner_id)) { const o = el('option', '（账号已删除）'); o.value = String(d.owner_id); o.selected = true; sel.appendChild(o); }
      sel.onchange = async () => { try { await api('/device/' + encodeURIComponent(d.id) + '/update', { user_id: Number(sel.value) }); await refresh(); } catch (e) { fail(e); } };
      own.appendChild(sel); tr.appendChild(own);
      const st = el('td'); st.appendChild(el('span', d.online ? '在线' : '离线', d.online ? 'tag on' : 'tag off'));
      if (d.hash) st.appendChild(el('div', '已记住密码', 'hint')); tr.appendChild(st);
      tr.appendChild(el('td', d.last_online || '', 'hint'));
      const note = el('td'); const ni = el('input'); ni.value = d.note || ''; ni.placeholder = '备注'; ni.style.width = '120px';
      ni.onchange = async () => { try { await api('/device/' + encodeURIComponent(d.id) + '/update', { note: ni.value }); await refresh(); } catch (e) { fail(e); } };
      note.appendChild(ni); tr.appendChild(note);
      const td = el('td', '', 'actions');
      td.appendChild(actionBtn('删除', () => {
        if (!confirm('移除设备 ' + d.id + ' 的记录？设备下次登录会重新登记。')) return;
        return api('/device/' + encodeURIComponent(d.id) + '/delete', {});
      }, 'danger'));
      tr.appendChild(td); body.appendChild(tr);
    });
}

async function refresh() {
  const [o, u, d] = await Promise.all([api('/overview'), api('/users'), api('/devices')]);
  users = u.data; devices = d.data; accounts = d.users;
  renderStats(o); renderUsers(); renderDevices(); setMsg('数据已更新');
}

if (token) {
  api('/overview').then(() => { showApp(); refresh().catch(fail); }).catch(() => logout());
}
</script></body></html>"##;

/// Serve the admin page. Public on purpose: it contains no data and no
/// credentials; all reads go through authenticated `/api/admin/*` calls.
pub async fn admin_page() -> Response {
    let mut resp = ADMIN_PAGE_HTML.into_response();
    resp.headers_mut().insert(
        axum::http::header::CONTENT_TYPE,
        "text/html; charset=utf-8".parse().unwrap(),
    );
    resp
}

fn admin_db() -> Result<&'static Database, Response> {
    Ok(&state()?.db)
}

/// Every management endpoint calls this, so a stale or non-admin token can
/// never read or change anything.
async fn admin_user(headers: &HeaderMap) -> Result<ApiUser, Response> {
    let user = auth_user(headers).await?;
    if !user.is_admin {
        return Err(fail(
            StatusCode::FORBIDDEN,
            "Administrator privileges required",
        ));
    }
    Ok(user)
}

fn parse_id(id: &str) -> Result<i64, Response> {
    id.parse::<i64>()
        .map_err(|_| fail(StatusCode::BAD_REQUEST, "Invalid account id"))
}

fn db_error(e: impl std::fmt::Display) -> Response {
    fail(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string())
}

pub async fn overview(headers: HeaderMap) -> Response {
    if let Err(r) = admin_user(&headers).await {
        return r;
    }
    let db = match admin_db() {
        Ok(db) => db,
        Err(r) => return r,
    };
    let users = match db.list_api_users().await {
        Ok(v) => v,
        Err(e) => return db_error(e),
    };
    let devices = match db.list_all_api_devices().await {
        Ok(v) => v,
        Err(e) => return db_error(e),
    };
    ok(json!({
        "users": users.len(),
        "admins": users.iter().filter(|u| u.is_admin).count(),
        "devices": devices.len(),
        "online": devices.iter().filter(|(d, _)| d.status.unwrap_or(0) != 0).count(),
    }))
}

pub async fn list_users(headers: HeaderMap) -> Response {
    if let Err(r) = admin_user(&headers).await {
        return r;
    }
    let db = match admin_db() {
        Ok(db) => db,
        Err(r) => return r,
    };
    let users = match db.list_api_users().await {
        Ok(v) => v,
        Err(e) => return db_error(e),
    };
    let devices = match db.list_all_api_devices().await {
        Ok(v) => v,
        Err(e) => return db_error(e),
    };
    let data: Vec<Value> = users
        .iter()
        .map(|u| {
            json!({
                "id": u.id,
                "username": u.username,
                "display_name": u.display_name,
                "is_admin": u.is_admin,
                "device_count": devices.iter().filter(|(d, _)| d.user_id == u.id).count(),
            })
        })
        .collect();
    ok(json!({ "total": data.len(), "data": data }))
}

pub async fn list_devices(headers: HeaderMap) -> Response {
    if let Err(r) = admin_user(&headers).await {
        return r;
    }
    let db = match admin_db() {
        Ok(db) => db,
        Err(r) => return r,
    };
    let users = match db.list_api_users().await {
        Ok(v) => v,
        Err(e) => return db_error(e),
    };
    let devices = match db.list_all_api_devices().await {
        Ok(v) => v,
        Err(e) => return db_error(e),
    };
    let data: Vec<Value> = devices
        .iter()
        .map(|(d, owner)| {
            let info: Value = serde_json::from_str(&d.info).unwrap_or_else(|_| json!({}));
            let os = info.get("os").and_then(Value::as_str).unwrap_or("");
            let hostname = info.get("name").and_then(Value::as_str).unwrap_or("");
            let platform = if os.eq_ignore_ascii_case("windows") {
                "Windows"
            } else if os.eq_ignore_ascii_case("android") {
                "Android"
            } else if os.eq_ignore_ascii_case("linux") {
                "Linux"
            } else if os.eq_ignore_ascii_case("macos") || os.eq_ignore_ascii_case("mac os") {
                "Mac OS"
            } else {
                ""
            };
            json!({
                "id": d.id,
                "uuid": d.uuid,
                "alias": d.alias,
                "note": d.note,
                "hostname": hostname,
                "os": os,
                "platform": platform,
                "owner_id": d.user_id,
                "owner": owner,
                "online": d.status.unwrap_or(0) != 0,
                "last_online": d.last_online,
                "hash": !d.hash.is_empty(),
            })
        })
        .collect();
    let accounts: Vec<Value> = users
        .iter()
        .map(|u| json!({ "id": u.id, "username": u.username }))
        .collect();
    ok(json!({ "total": data.len(), "data": data, "users": accounts }))
}

#[derive(Debug, Default, Deserialize)]
pub struct CreateUserRequest {
    #[serde(default)]
    username: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    display_name: String,
    #[serde(default)]
    is_admin: bool,
}

pub async fn create_user(headers: HeaderMap, Json(req): Json<CreateUserRequest>) -> Response {
    if let Err(r) = admin_user(&headers).await {
        return r;
    }
    let username = req.username.trim();
    if let Err(e) = validate_new_account(username, &req.password) {
        return fail(StatusCode::BAD_REQUEST, e);
    }
    let db = match admin_db() {
        Ok(db) => db,
        Err(r) => return r,
    };
    match db.get_api_user_by_name(username).await {
        Ok(Some(_)) => return fail(StatusCode::CONFLICT, "Username already exists"),
        Ok(None) => {}
        Err(e) => return db_error(e),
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
    let display_name = if req.display_name.trim().is_empty() {
        username
    } else {
        req.display_name.trim()
    };
    match db
        .create_api_user(username, &hash, display_name, req.is_admin)
        .await
    {
        Ok(id) => {
            log::info!(
                "Admin created account '{}' (admin={})",
                username,
                req.is_admin
            );
            ok(json!({ "id": id, "username": username }))
        }
        Err(e) => db_error(e),
    }
}

#[derive(Debug, Default, Deserialize)]
pub struct UpdateUserRequest {
    #[serde(default)]
    password: String,
    #[serde(default)]
    display_name: String,
    #[serde(default)]
    is_admin: Option<bool>,
}

pub async fn update_user(
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<UpdateUserRequest>,
) -> Response {
    let admin = match admin_user(&headers).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let id = match parse_id(&id) {
        Ok(id) => id,
        Err(r) => return r,
    };
    let db = match admin_db() {
        Ok(db) => db,
        Err(r) => return r,
    };
    let target = match db.get_api_user_by_id(id).await {
        Ok(Some(u)) => u,
        Ok(None) => return fail(StatusCode::NOT_FOUND, "Account not found"),
        Err(e) => return db_error(e),
    };
    // Never lock the organization out of its own admin console.
    if let Some(false) = req.is_admin {
        if target.id == admin.id {
            return fail(StatusCode::BAD_REQUEST, "Cannot revoke your own admin role");
        }
        if target.is_admin {
            let admins = match db.count_api_admins().await {
                Ok(n) => n,
                Err(e) => return db_error(e),
            };
            if admins <= 1 {
                return fail(StatusCode::CONFLICT, "At least one admin is required");
            }
        }
    }
    if !req.password.is_empty() {
        if req.password.len() < 8 {
            return fail(
                StatusCode::BAD_REQUEST,
                "Password must be at least 8 characters",
            );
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
        match db.update_api_user_password_by_id(id, &hash).await {
            Ok(true) => {}
            Ok(false) => return fail(StatusCode::NOT_FOUND, "Account not found"),
            Err(e) => return db_error(e),
        }
    }
    if !req.display_name.is_empty() {
        if let Err(e) = db
            .update_api_user_display_name(id, req.display_name.trim())
            .await
        {
            return db_error(e);
        }
    }
    if let Some(flag) = req.is_admin {
        match db.set_api_user_admin(id, flag).await {
            Ok(true) => log::info!("Admin set '{}' admin={}", target.username, flag),
            Ok(false) => return fail(StatusCode::NOT_FOUND, "Account not found"),
            Err(e) => return db_error(e),
        }
    }
    ok(json!({}))
}

pub async fn delete_user(headers: HeaderMap, Path(id): Path<String>) -> Response {
    let admin = match admin_user(&headers).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let id = match parse_id(&id) {
        Ok(id) => id,
        Err(r) => return r,
    };
    if id == admin.id {
        return fail(StatusCode::BAD_REQUEST, "Cannot delete your own account");
    }
    let db = match admin_db() {
        Ok(db) => db,
        Err(r) => return r,
    };
    let target = match db.get_api_user_by_id(id).await {
        Ok(Some(u)) => u,
        Ok(None) => return fail(StatusCode::NOT_FOUND, "Account not found"),
        Err(e) => return db_error(e),
    };
    if target.is_admin {
        let admins = match db.count_api_admins().await {
            Ok(n) => n,
            Err(e) => return db_error(e),
        };
        if admins <= 1 {
            return fail(StatusCode::CONFLICT, "At least one admin is required");
        }
    }
    match db.delete_api_user(id).await {
        Ok(true) => {
            log::info!("Admin deleted account '{}'", target.username);
            ok(json!({}))
        }
        Ok(false) => fail(StatusCode::NOT_FOUND, "Account not found"),
        Err(e) => db_error(e),
    }
}

/// Invalidate every token of an account (immediate forced logout everywhere).
pub async fn revoke_user(headers: HeaderMap, Path(id): Path<String>) -> Response {
    if let Err(r) = admin_user(&headers).await {
        return r;
    }
    let id = match parse_id(&id) {
        Ok(id) => id,
        Err(r) => return r,
    };
    let db = match admin_db() {
        Ok(db) => db,
        Err(r) => return r,
    };
    match db.delete_api_tokens_by_user(id).await {
        Ok(()) => ok(json!({})),
        Err(e) => db_error(e),
    }
}

#[derive(Debug, Default, Deserialize)]
pub struct UpdateDeviceRequest {
    #[serde(default)]
    user_id: Option<i64>,
    #[serde(default)]
    alias: Option<String>,
    #[serde(default)]
    note: Option<String>,
}

pub async fn update_device(
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<UpdateDeviceRequest>,
) -> Response {
    if let Err(r) = admin_user(&headers).await {
        return r;
    }
    let db = match admin_db() {
        Ok(db) => db,
        Err(r) => return r,
    };
    if let Some(user_id) = req.user_id {
        match db.get_api_user_by_id(user_id).await {
            Ok(Some(_)) => {}
            Ok(None) => return fail(StatusCode::BAD_REQUEST, "Target account not found"),
            Err(e) => return db_error(e),
        }
    }
    match db
        .admin_update_api_device(&id, req.user_id, req.alias.as_deref(), req.note.as_deref())
        .await
    {
        Ok(true) => {
            if let Some(user_id) = req.user_id {
                log::info!("Admin assigned device {} to account {}", id, user_id);
            }
            ok(json!({}))
        }
        Ok(false) => fail(StatusCode::NOT_FOUND, "Device not found"),
        Err(e) => db_error(e),
    }
}

pub async fn delete_device(headers: HeaderMap, Path(id): Path<String>) -> Response {
    if let Err(r) = admin_user(&headers).await {
        return r;
    }
    let db = match admin_db() {
        Ok(db) => db,
        Err(r) => return r,
    };
    match db.delete_api_device(&id).await {
        Ok(true) => ok(json!({})),
        Ok(false) => fail(StatusCode::NOT_FOUND, "Device not found"),
        Err(e) => db_error(e),
    }
}
