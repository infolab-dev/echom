//! Users, tokens, and domain grants.
//!
//! SQLite and PostgreSQL share one schema. Placeholder style is the only SQL
//! difference. Authentication reads this store when an agent connects, not
//! once per public request.

use std::str::FromStr;
use std::time::Duration;

use anyhow::{bail, Context};
use sha2::{Digest, Sha256};
use sqlx::postgres::PgPoolOptions;
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use sqlx::{PgPool, Row, SqlitePool};
use uuid::Uuid;

use crate::access::{parse_grant_pattern, validate_user_name};

const MIGRATIONS: &[(&str, &str)] = &[
    ("1", include_str!("../migrations/001_init.sql")),
    ("2", include_str!("../migrations/002_panel.sql")),
];

#[derive(Debug, Clone)]
pub struct User {
    pub id: String,
    pub name: String,
    pub ephemeral: bool,
    pub created_at: String,
    pub email: Option<String>,
    /// `admin` manages the instance. `user` is everyone else.
    pub role: String,
    pub email_verified: bool,
}

#[derive(Debug, Clone)]
pub struct TokenInfo {
    pub id: String,
    pub name: String,
    pub created_at: String,
    pub revoked_at: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Grant {
    pub id: String,
    pub user_name: String,
    pub pattern: String,
    pub created_at: String,
}

#[derive(Debug, Clone)]
pub struct Principal {
    pub user_id: String,
    pub user_name: String,
    pub ephemeral: bool,
}

#[derive(Clone)]
pub struct Store {
    db: Db,
}

#[derive(Clone)]
enum Db {
    Sqlite(SqlitePool),
    Postgres(PgPool),
}

impl Store {
    pub async fn open(database_url: &str) -> anyhow::Result<Self> {
        let db = if database_url.starts_with("postgres://")
            || database_url.starts_with("postgresql://")
        {
            let pool = PgPoolOptions::new()
                .max_connections(5)
                .connect(database_url)
                .await
                .context("failed to connect to PostgreSQL")?;
            Db::Postgres(pool)
        } else if database_url.starts_with("sqlite:") {
            let options = SqliteConnectOptions::from_str(database_url)
                .context("invalid sqlite database_url")?
                .create_if_missing(true)
                .foreign_keys(true)
                .busy_timeout(Duration::from_secs(5));
            let pool = SqlitePoolOptions::new()
                .max_connections(8)
                .connect_with(options)
                .await
                .context("failed to open SQLite database")?;
            sqlx::query("PRAGMA journal_mode = WAL")
                .execute(&pool)
                .await
                .context("failed to enable SQLite WAL")?;
            Db::Sqlite(pool)
        } else {
            bail!("database_url must start with sqlite: or postgres:// or postgresql://");
        };
        Ok(Self { db })
    }

    pub async fn migrate(&self) -> anyhow::Result<()> {
        for (version, sql) in MIGRATIONS {
            if self.migration_applied(version).await? {
                continue;
            }
            self.apply_migration(version, sql).await?;
        }
        Ok(())
    }

    async fn apply_migration(&self, version: &str, sql: &str) -> anyhow::Result<()> {
        let statements: Vec<&str> = sql
            .split(';')
            .map(str::trim)
            .filter(|statement| !statement.is_empty())
            .collect();
        let now = now_stamp();
        match &self.db {
            Db::Sqlite(pool) => {
                let mut tx = pool.begin().await?;
                for statement in &statements {
                    sqlx::query(statement)
                        .execute(&mut *tx)
                        .await
                        .with_context(|| format!("migration failed: {statement}"))?;
                }
                sqlx::query("INSERT INTO schema_migrations (version, applied_at) VALUES (?1, ?2)")
                    .bind(version)
                    .bind(&now)
                    .execute(&mut *tx)
                    .await?;
                tx.commit().await?;
            }
            Db::Postgres(pool) => {
                let mut tx = pool.begin().await?;
                for statement in &statements {
                    sqlx::query(statement)
                        .execute(&mut *tx)
                        .await
                        .with_context(|| format!("migration failed: {statement}"))?;
                }
                sqlx::query("INSERT INTO schema_migrations (version, applied_at) VALUES ($1, $2)")
                    .bind(version)
                    .bind(&now)
                    .execute(&mut *tx)
                    .await?;
                tx.commit().await?;
            }
        }
        Ok(())
    }

    pub async fn create_user(&self, name: &str, ephemeral: bool) -> anyhow::Result<User> {
        validate_user_name(name).map_err(anyhow::Error::msg)?;
        let user = User {
            id: Uuid::new_v4().to_string(),
            name: name.to_string(),
            ephemeral,
            created_at: now_stamp(),
            email: None,
            role: "user".to_string(),
            email_verified: false,
        };
        let flag = flag(ephemeral);
        let sql =
            self.sql("INSERT INTO users (id, name, ephemeral, created_at) VALUES ($1, $2, $3, $4)");
        let result = self
            .execute(
                &sql,
                &[
                    user.id.as_str(),
                    user.name.as_str(),
                    flag.as_str(),
                    user.created_at.as_str(),
                ],
            )
            .await;
        map_unique(result, "user already exists")?;
        Ok(user)
    }

    pub async fn list_users(&self) -> anyhow::Result<Vec<User>> {
        let sql = self.sql(
            "SELECT id, name, ephemeral, created_at, COALESCE(email, ''), role, email_verified FROM users ORDER BY name",
        );
        let rows = self.fetch_all(&sql, &[], 7).await?;
        Ok(rows.into_iter().map(|row| user_from_row(&row)).collect())
    }

    pub async fn set_ephemeral(&self, name: &str, ephemeral: bool) -> anyhow::Result<()> {
        let flag = flag(ephemeral);
        let sql = self.sql("UPDATE users SET ephemeral = $1 WHERE name = $2");
        let updated = self.execute(&sql, &[flag.as_str(), name]).await?;
        if updated == 0 {
            bail!("user not found");
        }
        Ok(())
    }

    /// Returns the plaintext token once. Only its SHA-256 is stored.
    pub async fn create_token(&self, user_name: &str, token_name: &str) -> anyhow::Result<String> {
        if token_name.is_empty() || token_name.len() > 63 {
            bail!("token name must be 1-63 characters");
        }
        let user_id = self.user_id(user_name).await?;
        let token = issue_token();
        let hash = token_hash(&token);
        let id = Uuid::new_v4().to_string();
        let created = now_stamp();
        let sql = self.sql(
            "INSERT INTO tokens (id, user_id, name, token_hash, created_at, revoked_at) VALUES ($1, $2, $3, $4, $5, NULL)",
        );
        self.execute(
            &sql,
            &[
                id.as_str(),
                user_id.as_str(),
                token_name,
                hash.as_str(),
                created.as_str(),
            ],
        )
        .await?;
        Ok(token)
    }

    pub async fn list_tokens(&self, user_name: &str) -> anyhow::Result<Vec<TokenInfo>> {
        let user_id = self.user_id(user_name).await?;
        let sql = self.sql(
            "SELECT id, name, created_at, COALESCE(revoked_at, '') FROM tokens WHERE user_id = $1 ORDER BY created_at",
        );
        let rows = self.fetch_all(&sql, &[user_id.as_str()], 4).await?;
        Ok(rows
            .into_iter()
            .map(|row| TokenInfo {
                id: row[0].clone(),
                name: row[1].clone(),
                created_at: row[2].clone(),
                revoked_at: if row[3].is_empty() {
                    None
                } else {
                    Some(row[3].clone())
                },
            })
            .collect())
    }

    pub async fn revoke_token(&self, token_id: &str) -> anyhow::Result<()> {
        let revoked = now_stamp();
        let sql =
            self.sql("UPDATE tokens SET revoked_at = $1 WHERE id = $2 AND revoked_at IS NULL");
        let updated = self.execute(&sql, &[revoked.as_str(), token_id]).await?;
        if updated == 0 {
            bail!("token not found");
        }
        Ok(())
    }

    pub async fn authenticate(&self, token: &str) -> anyhow::Result<Option<Principal>> {
        if token.len() > 512 {
            return Ok(None);
        }
        let hash = token_hash(token);
        let sql = self.sql(
            "SELECT u.id, u.name, u.ephemeral FROM tokens t JOIN users u ON u.id = t.user_id WHERE t.token_hash = $1 AND t.revoked_at IS NULL",
        );
        let rows = self.fetch_all(&sql, &[hash.as_str()], 3).await?;
        Ok(rows.into_iter().next().map(|row| Principal {
            user_id: row[0].clone(),
            user_name: row[1].clone(),
            ephemeral: row[2] == "1",
        }))
    }

    pub async fn add_grant(&self, user_name: &str, pattern: &str) -> anyhow::Result<Grant> {
        let pattern = parse_grant_pattern(pattern).map_err(anyhow::Error::msg)?;
        let user_id = self.user_id(user_name).await?;
        let grant = Grant {
            id: Uuid::new_v4().to_string(),
            user_name: user_name.to_string(),
            pattern,
            created_at: now_stamp(),
        };
        let sql = self
            .sql("INSERT INTO grants (id, user_id, pattern, created_at) VALUES ($1, $2, $3, $4)");
        let result = self
            .execute(
                &sql,
                &[
                    grant.id.as_str(),
                    user_id.as_str(),
                    grant.pattern.as_str(),
                    grant.created_at.as_str(),
                ],
            )
            .await;
        map_unique(result, "domain is already granted")?;
        Ok(grant)
    }

    pub async fn list_grants(&self) -> anyhow::Result<Vec<Grant>> {
        let sql = self.sql(
            "SELECT g.id, u.name, g.pattern, g.created_at FROM grants g JOIN users u ON u.id = g.user_id ORDER BY g.pattern",
        );
        let rows = self.fetch_all(&sql, &[], 4).await?;
        Ok(rows
            .into_iter()
            .map(|row| Grant {
                id: row[0].clone(),
                user_name: row[1].clone(),
                pattern: row[2].clone(),
                created_at: row[3].clone(),
            })
            .collect())
    }

    pub async fn remove_grant(&self, pattern: &str) -> anyhow::Result<()> {
        let pattern = parse_grant_pattern(pattern).map_err(anyhow::Error::msg)?;
        let sql = self.sql("DELETE FROM grants WHERE pattern = $1");
        let updated = self.execute(&sql, &[pattern.as_str()]).await?;
        if updated == 0 {
            bail!("grant not found");
        }
        Ok(())
    }

    pub async fn remove_grant_if_present(&self, pattern: &str) -> anyhow::Result<()> {
        let pattern = parse_grant_pattern(pattern).map_err(anyhow::Error::msg)?;
        let sql = self.sql("DELETE FROM grants WHERE pattern = $1");
        self.execute(&sql, &[pattern.as_str()]).await?;
        Ok(())
    }

    /// Owner of an exact hostname or a `*.zone` pattern.
    pub async fn grant_owner(&self, pattern: &str) -> anyhow::Result<Option<String>> {
        let sql = self.sql("SELECT user_id FROM grants WHERE pattern = $1");
        let rows = self.fetch_all(&sql, &[pattern], 1).await?;
        Ok(rows.into_iter().next().map(|row| row[0].clone()))
    }

    pub(crate) async fn user_id(&self, name: &str) -> anyhow::Result<String> {
        let sql = self.sql("SELECT id FROM users WHERE name = $1");
        let rows = self.fetch_all(&sql, &[name], 1).await?;
        rows.into_iter()
            .next()
            .map(|row| row[0].clone())
            .context("user not found")
    }

    async fn migration_applied(&self, version: &str) -> anyhow::Result<bool> {
        let probe = match &self.db {
            Db::Sqlite(pool) => {
                sqlx::query_scalar::<_, String>(
                    "SELECT version FROM schema_migrations WHERE version = ?1",
                )
                .bind(version)
                .fetch_optional(pool)
                .await
            }
            Db::Postgres(pool) => {
                sqlx::query_scalar::<_, String>(
                    "SELECT version FROM schema_migrations WHERE version = $1",
                )
                .bind(version)
                .fetch_optional(pool)
                .await
            }
        };
        match probe {
            Ok(Some(_)) => Ok(true),
            Ok(None) => Ok(false),
            Err(err) if missing_table(&err) => Ok(false),
            Err(err) => Err(err.into()),
        }
    }

    pub(crate) fn sql(&self, template: &str) -> String {
        match self.db {
            Db::Postgres(_) => template.to_string(),
            Db::Sqlite(_) => {
                let mut sql = template.to_string();
                for index in (1..=12).rev() {
                    sql = sql.replace(&format!("${index}"), &format!("?{index}"));
                }
                sql
            }
        }
    }

    pub(crate) async fn execute(&self, sql: &str, binds: &[&str]) -> anyhow::Result<u64> {
        match &self.db {
            Db::Sqlite(pool) => {
                let mut query = sqlx::query(sql);
                for bind in binds {
                    query = query.bind(*bind);
                }
                Ok(query.execute(pool).await?.rows_affected())
            }
            Db::Postgres(pool) => {
                let mut query = sqlx::query(sql);
                for bind in binds {
                    query = query.bind(*bind);
                }
                Ok(query.execute(pool).await?.rows_affected())
            }
        }
    }

    pub(crate) async fn fetch_all(
        &self,
        sql: &str,
        binds: &[&str],
        columns: usize,
    ) -> anyhow::Result<Vec<Vec<String>>> {
        match &self.db {
            Db::Sqlite(pool) => {
                let mut query = sqlx::query(sql);
                for bind in binds {
                    query = query.bind(*bind);
                }
                let rows = query.fetch_all(pool).await?;
                rows.iter().map(|row| read_columns(row, columns)).collect()
            }
            Db::Postgres(pool) => {
                let mut query = sqlx::query(sql);
                for bind in binds {
                    query = query.bind(*bind);
                }
                let rows = query.fetch_all(pool).await?;
                rows.iter().map(|row| read_columns(row, columns)).collect()
            }
        }
    }
}

fn read_columns<R>(row: &R, columns: usize) -> anyhow::Result<Vec<String>>
where
    R: Row,
    usize: sqlx::ColumnIndex<R>,
    for<'a> String: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
{
    let mut out = Vec::with_capacity(columns);
    for index in 0..columns {
        out.push(row.try_get(index)?);
    }
    Ok(out)
}

pub(crate) fn flag(ephemeral: bool) -> String {
    if ephemeral {
        "1".to_string()
    } else {
        "0".to_string()
    }
}

fn issue_token() -> String {
    random_secret("ehm_")
}

pub(crate) fn random_secret(prefix: &str) -> String {
    use rand::RngCore;
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    format!("{prefix}{}", hex(&bytes))
}

pub fn token_hash(token: &str) -> String {
    hex(Sha256::digest(token.as_bytes()).as_slice())
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

pub(crate) fn now_stamp() -> String {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis().to_string())
        .unwrap_or_else(|_| "0".to_string())
}

fn user_from_row(row: &[String]) -> User {
    User {
        id: row[0].clone(),
        name: row[1].clone(),
        ephemeral: row[2] == "1",
        created_at: row[3].clone(),
        email: if row[4].is_empty() {
            None
        } else {
            Some(row[4].clone())
        },
        role: row[5].clone(),
        email_verified: row[6] == "1",
    }
}

pub(crate) fn map_unique(result: anyhow::Result<u64>, message: &str) -> anyhow::Result<u64> {
    match result {
        Ok(rows) => Ok(rows),
        Err(err) if unique_violation(&err) => bail!("{message}"),
        Err(err) => Err(err),
    }
}

fn unique_violation(err: &anyhow::Error) -> bool {
    err.downcast_ref::<sqlx::Error>()
        .and_then(|err| match err {
            sqlx::Error::Database(db) => Some(db.is_unique_violation()),
            _ => None,
        })
        .unwrap_or(false)
}

fn missing_table(err: &sqlx::Error) -> bool {
    match err {
        sqlx::Error::Database(db) => {
            db.code().as_deref() == Some("42P01") || db.message().contains("no such table")
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn exercise(store: &Store) {
        store.migrate().await.unwrap();
        store.migrate().await.unwrap();
        store.create_user("alice", true).await.unwrap();
        let again = store.create_user("alice", true).await;
        assert!(again.unwrap_err().to_string().contains("already exists"));

        let token = store.create_token("alice", "laptop").await.unwrap();
        let principal = store.authenticate(&token).await.unwrap().unwrap();
        assert_eq!(principal.user_name, "alice");
        assert!(principal.ephemeral);

        let tokens = store.list_tokens("alice").await.unwrap();
        store.revoke_token(&tokens[0].id).await.unwrap();
        assert!(store.authenticate(&token).await.unwrap().is_none());

        assert!(!store.has_admin().await.unwrap());
        store
            .create_account("ada", Some("ada@example.com"), "password1", "admin", true)
            .await
            .unwrap();
        assert!(store.has_admin().await.unwrap());
        let ada = store
            .authenticate_password("ada", "password1")
            .await
            .unwrap();
        assert_eq!(ada.role, "admin");
        assert!(store.authenticate_password("ada", "nope").await.is_err());

        store.add_grant("alice", "*.Example.com").await.unwrap();
        let owner = store.grant_owner("*.example.com").await.unwrap().unwrap();
        assert_eq!(owner, principal.user_id);
        let duplicate = store.add_grant("alice", "*.example.com").await;
        assert!(duplicate
            .unwrap_err()
            .to_string()
            .contains("already granted"));
    }

    #[tokio::test]
    async fn sqlite_store_roundtrip() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let url = format!("sqlite://{}", file.path().display());
        let store = Store::open(&url).await.unwrap();
        exercise(&store).await;
    }

    #[tokio::test]
    async fn postgres_store_roundtrip() {
        let url = match std::env::var("ECHOM_TEST_POSTGRES") {
            Ok(url) if !url.is_empty() => url,
            _ => return,
        };
        let store = Store::open(&url).await.unwrap();
        let stamp = now_stamp();
        let name = format!("alice{stamp}");
        store.migrate().await.unwrap();
        store.create_user(&name, true).await.unwrap();
        let token = store.create_token(&name, "laptop").await.unwrap();
        assert!(store.authenticate(&token).await.unwrap().is_some());
    }
}
