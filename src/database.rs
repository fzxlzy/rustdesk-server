use async_trait::async_trait;
use hbb_common::{log, ResultType};
use sqlx::{
    sqlite::SqliteConnectOptions, ConnectOptions, Connection, Error as SqlxError, Row,
    SqliteConnection,
};
use std::{ops::DerefMut, str::FromStr};
//use sqlx::postgres::PgPoolOptions;
//use sqlx::mysql::MySqlPoolOptions;

type Pool = deadpool::managed::Pool<DbPool>;

pub struct DbPool {
    url: String,
}

#[async_trait]
impl deadpool::managed::Manager for DbPool {
    type Type = SqliteConnection;
    type Error = SqlxError;
    async fn create(&self) -> Result<SqliteConnection, SqlxError> {
        let mut opt = SqliteConnectOptions::from_str(&self.url).unwrap();
        opt.log_statements(log::LevelFilter::Debug);
        SqliteConnection::connect_with(&opt).await
    }
    async fn recycle(
        &self,
        obj: &mut SqliteConnection,
    ) -> deadpool::managed::RecycleResult<SqlxError> {
        Ok(obj.ping().await?)
    }
}

#[derive(Clone)]
pub struct Database {
    pool: Pool,
}

#[derive(Default)]
pub struct Peer {
    pub guid: Vec<u8>,
    pub id: String,
    pub uuid: Vec<u8>,
    pub pk: Vec<u8>,
    pub user: Option<Vec<u8>>,
    pub info: String,
    pub status: Option<i64>,
}

#[derive(Default, Clone, Debug)]
pub struct ApiUser {
    pub id: i64,
    pub username: String,
    pub password_hash: String,
    pub display_name: String,
    pub is_admin: bool,
    pub ab_guid: String,
}

#[derive(Default, Clone, Debug)]
pub struct ApiDevice {
    pub id: String,
    pub user_id: i64,
    pub uuid: String,
    pub info: String,
    pub alias: String,
    pub note: String,
    pub hash: String,
    pub status: Option<i64>,
    pub last_online: String,
}

impl Database {
    pub async fn new(url: &str) -> ResultType<Database> {
        if !std::path::Path::new(url).exists() {
            std::fs::File::create(url).ok();
        }
        let n: usize = crate::common::get_arg_or("MAX_DATABASE_CONNECTIONS", "1".to_owned())
            .parse()
            .unwrap_or(1);
        log::debug!("MAX_DATABASE_CONNECTIONS={}", n);
        let pool = Pool::new(
            DbPool {
                url: url.to_owned(),
            },
            n,
        );
        let _ = pool.get().await?; // test
        let db = Database { pool };
        db.create_tables().await?;
        Ok(db)
    }

    async fn create_tables(&self) -> ResultType<()> {
        sqlx::query!(
            "
            create table if not exists peer (
                guid blob primary key not null,
                id varchar(100) not null,
                uuid blob not null,
                pk blob not null,
                created_at datetime not null default(current_timestamp),
                user blob,
                status tinyint,
                note varchar(300),
                info text not null
            ) without rowid;
            create unique index if not exists index_peer_id on peer (id);
            create index if not exists index_peer_user on peer (user);
            create index if not exists index_peer_created_at on peer (created_at);
            create index if not exists index_peer_status on peer (status);
        "
        )
        .execute(self.pool.get().await?.deref_mut())
        .await?;
        self.create_api_tables().await?;
        Ok(())
    }

    async fn create_api_tables(&self) -> ResultType<()> {
        let mut conn = self.pool.get().await?;
        sqlx::query(
            "
            create table if not exists api_user (
                id integer primary key autoincrement,
                username varchar(100) not null unique,
                password_hash varchar(100) not null,
                display_name varchar(100) not null default '',
                is_admin integer not null default 0,
                ab_guid varchar(64) not null,
                created_at datetime not null default(current_timestamp)
            );
            create table if not exists api_device (
                id varchar(100) primary key not null,
                user_id integer not null,
                uuid varchar(200) not null default '',
                info text not null default '{}',
                alias varchar(200) not null default '',
                note varchar(500) not null default '',
                hash varchar(200) not null default '',
                status integer,
                last_online datetime not null default(current_timestamp)
            );
            create index if not exists index_api_device_user on api_device (user_id);
            create table if not exists api_token (
                token varchar(300) primary key not null,
                user_id integer not null,
                created_at datetime not null default(current_timestamp)
            );
        ",
        )
        .execute(conn.deref_mut())
        .await?;
        Ok(())
    }

    pub async fn get_peer(&self, id: &str) -> ResultType<Option<Peer>> {
        Ok(sqlx::query_as!(
            Peer,
            "select guid, id, uuid, pk, user, status, info from peer where id = ?",
            id
        )
        .fetch_optional(self.pool.get().await?.deref_mut())
        .await?)
    }

    pub async fn insert_peer(
        &self,
        id: &str,
        uuid: &[u8],
        pk: &[u8],
        info: &str,
    ) -> ResultType<Vec<u8>> {
        let guid = uuid::Uuid::new_v4().as_bytes().to_vec();
        sqlx::query!(
            "insert into peer(guid, id, uuid, pk, info) values(?, ?, ?, ?, ?)",
            guid,
            id,
            uuid,
            pk,
            info
        )
        .execute(self.pool.get().await?.deref_mut())
        .await?;
        Ok(guid)
    }

    pub async fn update_pk(
        &self,
        guid: &Vec<u8>,
        id: &str,
        pk: &[u8],
        info: &str,
    ) -> ResultType<()> {
        sqlx::query!(
            "update peer set id=?, pk=?, info=? where guid=?",
            id,
            pk,
            info,
            guid
        )
        .execute(self.pool.get().await?.deref_mut())
        .await?;
        Ok(())
    }

    pub async fn count_api_users(&self) -> ResultType<i64> {
        let mut conn = self.pool.get().await?;
        let row = sqlx::query("select count(*) as n from api_user")
            .fetch_one(conn.deref_mut())
            .await?;
        Ok(row.get("n"))
    }

    pub async fn get_api_user_by_name(&self, username: &str) -> ResultType<Option<ApiUser>> {
        let mut conn = self.pool.get().await?;
        let row = sqlx::query(
            "select id, username, password_hash, display_name, is_admin, ab_guid from api_user where username = ?",
        )
        .bind(username)
        .fetch_optional(conn.deref_mut())
        .await?;
        Ok(row.map(|r| ApiUser {
            id: r.get("id"),
            username: r.get("username"),
            password_hash: r.get("password_hash"),
            display_name: r.get("display_name"),
            is_admin: r.get::<i64, _>("is_admin") != 0,
            ab_guid: r.get("ab_guid"),
        }))
    }

    pub async fn get_api_user_by_id(&self, id: i64) -> ResultType<Option<ApiUser>> {
        let mut conn = self.pool.get().await?;
        let row = sqlx::query(
            "select id, username, password_hash, display_name, is_admin, ab_guid from api_user where id = ?",
        )
        .bind(id)
        .fetch_optional(conn.deref_mut())
        .await?;
        Ok(row.map(|r| ApiUser {
            id: r.get("id"),
            username: r.get("username"),
            password_hash: r.get("password_hash"),
            display_name: r.get("display_name"),
            is_admin: r.get::<i64, _>("is_admin") != 0,
            ab_guid: r.get("ab_guid"),
        }))
    }

    pub async fn create_api_user(
        &self,
        username: &str,
        password_hash: &str,
        display_name: &str,
        is_admin: bool,
    ) -> ResultType<i64> {
        let mut conn = self.pool.get().await?;
        let ab_guid = uuid::Uuid::new_v4().to_string();
        sqlx::query(
            "insert into api_user (username, password_hash, display_name, is_admin, ab_guid) values (?, ?, ?, ?, ?)",
        )
        .bind(username)
        .bind(password_hash)
        .bind(display_name)
        .bind(if is_admin { 1 } else { 0 })
        .bind(ab_guid)
        .execute(conn.deref_mut())
        .await?;
        let row = sqlx::query("select last_insert_rowid() as id")
            .fetch_one(conn.deref_mut())
            .await?;
        Ok(row.get("id"))
    }

    /// Accounts for `rustdesk-utils listusers`.
    pub async fn list_api_users(&self) -> ResultType<Vec<ApiUser>> {
        let mut conn = self.pool.get().await?;
        let rows = sqlx::query(
            "select id, username, password_hash, display_name, is_admin, ab_guid from api_user order by id",
        )
        .fetch_all(conn.deref_mut())
        .await?;
        Ok(rows
            .into_iter()
            .map(|r| ApiUser {
                id: r.get("id"),
                username: r.get("username"),
                password_hash: r.get("password_hash"),
                display_name: r.get("display_name"),
                is_admin: r.get::<i64, _>("is_admin") != 0,
                ab_guid: r.get("ab_guid"),
            })
            .collect())
    }

    /// Change a password for `rustdesk-utils passwd`. Returns false when no
    /// such account exists. Existing tokens stay valid.
    pub async fn update_api_user_password(
        &self,
        username: &str,
        password_hash: &str,
    ) -> ResultType<bool> {
        let mut conn = self.pool.get().await?;
        let res = sqlx::query("update api_user set password_hash = ? where username = ?")
            .bind(password_hash)
            .bind(username)
            .execute(conn.deref_mut())
            .await?;
        Ok(res.rows_affected() > 0)
    }

    /// A client reports its own id/uuid on login and on `/api/currentUser`; the
    /// device is (re)assigned to that account so the address book stays current.
    pub async fn register_api_device(
        &self,
        user_id: i64,
        id: &str,
        uuid: &str,
        info: &str,
    ) -> ResultType<()> {
        if id.is_empty() {
            return Ok(());
        }
        let mut conn = self.pool.get().await?;
        sqlx::query(
            "insert into api_device (id, user_id, uuid, info, last_online) values (?, ?, ?, ?, current_timestamp)
             on conflict(id) do update set user_id=excluded.user_id,
             uuid = case when excluded.uuid = '' then api_device.uuid else excluded.uuid end,
             info = case when excluded.info = '{}' then api_device.info else excluded.info end,
             last_online=current_timestamp",
        )
        .bind(id)
        .bind(user_id)
        .bind(uuid)
        .bind(info)
        .execute(conn.deref_mut())
        .await?;
        Ok(())
    }

    pub async fn list_api_devices(&self, user_id: i64) -> ResultType<Vec<ApiDevice>> {
        let mut conn = self.pool.get().await?;
        // hbbs owns the authoritative online/offline status in `peer`.
        // Before a device has ever completed rendezvous registration, fall
        // back to the account API heartbeat (id is informational, not a
        // credential). A silent device becomes offline after two minutes.
        let rows = sqlx::query(
            "select d.id, d.user_id, d.uuid, d.info, d.alias, d.note, d.hash,
                    coalesce(p.status,
                        case when julianday('now') - julianday(d.last_online) <= 2.0 / 1440.0
                             then 1 else 0 end) as status,
                    d.last_online
             from api_device d
             left join peer p on p.id = d.id
             where d.user_id = ?
             order by d.last_online desc",
        )
        .bind(user_id)
        .fetch_all(conn.deref_mut())
        .await?;
        Ok(rows
            .into_iter()
            .map(|r| ApiDevice {
                id: r.get("id"),
                user_id: r.get("user_id"),
                uuid: r.get("uuid"),
                info: r.get("info"),
                alias: r.get("alias"),
                note: r.get("note"),
                hash: r.get("hash"),
                status: r.get("status"),
                last_online: r.get("last_online"),
            })
            .collect())
    }

    /// Refresh the informational heartbeat timestamp used until hbbs has an
    /// authoritative `peer` row. This endpoint deliberately grants no access
    /// and must never be used for authorization decisions.
    pub async fn touch_api_device(&self, id: &str) -> ResultType<()> {
        if id.is_empty() {
            return Ok(());
        }
        let mut conn = self.pool.get().await?;
        sqlx::query("update api_device set last_online = current_timestamp where id = ?")
            .bind(id)
            .execute(conn.deref_mut())
            .await?;
        Ok(())
    }

    pub async fn update_api_device_hash(&self, user_id: i64, id: &str, hash: &str) -> ResultType<()> {
        let mut conn = self.pool.get().await?;
        sqlx::query("update api_device set hash = ? where user_id = ? and id = ?")
            .bind(hash)
            .bind(user_id)
            .bind(id)
            .execute(conn.deref_mut())
            .await?;
        Ok(())
    }

    pub async fn update_api_device_alias(&self, user_id: i64, id: &str, alias: &str) -> ResultType<()> {
        let mut conn = self.pool.get().await?;
        sqlx::query("update api_device set alias = ? where user_id = ? and id = ?")
            .bind(alias)
            .bind(user_id)
            .bind(id)
            .execute(conn.deref_mut())
            .await?;
        Ok(())
    }

    pub async fn store_api_token(&self, token: &str, user_id: i64) -> ResultType<()> {
        let mut conn = self.pool.get().await?;
        sqlx::query("insert or replace into api_token (token, user_id) values (?, ?)")
            .bind(token)
            .bind(user_id)
            .execute(conn.deref_mut())
            .await?;
        Ok(())
    }

    pub async fn api_token_valid(&self, token: &str, user_id: i64) -> ResultType<bool> {
        let mut conn = self.pool.get().await?;
        let row = sqlx::query("select user_id from api_token where token = ?")
            .bind(token)
            .fetch_optional(conn.deref_mut())
            .await?;
        Ok(row.map(|r| r.get::<i64, _>("user_id") == user_id).unwrap_or(false))
    }

    pub async fn delete_api_token(&self, token: &str) -> ResultType<()> {
        let mut conn = self.pool.get().await?;
        sqlx::query("delete from api_token where token = ?")
            .bind(token)
            .execute(conn.deref_mut())
            .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use hbb_common::tokio;
    #[test]
    fn test_insert() {
        insert();
    }

    #[tokio::main(flavor = "multi_thread")]
    async fn insert() {
        let db = super::Database::new("test.sqlite3").await.unwrap();
        let mut jobs = vec![];
        for i in 0..10000 {
            let cloned = db.clone();
            let id = i.to_string();
            let a = tokio::spawn(async move {
                let empty_vec = Vec::new();
                cloned
                    .insert_peer(&id, &empty_vec, &empty_vec, "")
                    .await
                    .unwrap();
            });
            jobs.push(a);
        }
        for i in 0..10000 {
            let cloned = db.clone();
            let id = i.to_string();
            let a = tokio::spawn(async move {
                cloned.get_peer(&id).await.unwrap();
            });
            jobs.push(a);
        }
        hbb_common::futures::future::join_all(jobs).await;
    }
}
