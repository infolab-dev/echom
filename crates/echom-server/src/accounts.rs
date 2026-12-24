//! Panel accounts, projects, and domains.
//!
//! Agent tokens stay in `tokens`. A panel session is a separate secret and
//! cannot bind a tunnel. Password checks happen here, never on the public edge.

use std::sync::OnceLock;

use anyhow::{bail, Context};
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;

use crate::access::{parse_grant_pattern, suffix_pattern, validate_user_name};
use crate::store::{flag, map_unique, now_stamp, random_secret, token_hash, Store, User};

const SESSION_TTL_MS: u64 = 14 * 24 * 60 * 60 * 1000;
const EMAIL_TTL_MS: u64 = 24 * 60 * 60 * 1000;

#[derive(Debug, Clone)]
pub struct Project {
    pub id: String,
    pub name: String,
    pub role: String,
}

#[derive(Debug, Clone)]
pub struct Domain {
    pub id: String,
    pub pattern: String,
    pub project_id: String,
    pub project_name: String,
}

#[derive(Debug, Clone)]
pub struct SmtpSettings {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: String,
    pub from: String,
    /// `plain` or `starttls`.
    pub tls: String,
}

impl Store {
    pub async fn has_admin(&self) -> anyhow::Result<bool> {
        let sql = self.sql("SELECT role FROM users WHERE role = 'admin' LIMIT 1");
        Ok(!self.fetch_all(&sql, &[], 1).await?.is_empty())
    }

    pub async fn signup_enabled(&self) -> anyhow::Result<bool> {
        Ok(self.setting("signup_enabled").await?.as_deref() != Some("0"))
    }

    pub async fn set_signup_enabled(&self, enabled: bool) -> anyhow::Result<()> {
        self.put_setting("signup_enabled", flag(enabled).as_str())
            .await
    }

    /// Create a panel user. `email` is stored unverified until the link is opened.
    pub async fn create_account(
        &self,
        name: &str,
        email: Option<&str>,
        password: &str,
        role: &str,
        ephemeral: bool,
    ) -> anyhow::Result<User> {
        validate_user_name(name).map_err(anyhow::Error::msg)?;
        if role != "admin" && role != "user" {
            bail!("unknown role");
        }
        check_password(password)?;
        let email = normalize_email(email)?;
        let hash = hash_password(password)?;
        let user = User {
            id: uuid::Uuid::new_v4().to_string(),
            name: name.to_string(),
            ephemeral,
            created_at: now_stamp(),
            email: email.clone(),
            role: role.to_string(),
            email_verified: false,
        };
        let verified = "0";
        let ephemeral_flag = flag(ephemeral);
        let result = if let Some(email) = &email {
            let sql = self.sql(
                "INSERT INTO users (id, name, ephemeral, created_at, email, password_hash, role, email_verified) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
            );
            self.execute(
                &sql,
                &[
                    user.id.as_str(),
                    user.name.as_str(),
                    ephemeral_flag.as_str(),
                    user.created_at.as_str(),
                    email.as_str(),
                    hash.as_str(),
                    user.role.as_str(),
                    verified,
                ],
            )
            .await
        } else {
            let sql = self.sql(
                "INSERT INTO users (id, name, ephemeral, created_at, password_hash, role, email_verified) VALUES ($1, $2, $3, $4, $5, $6, $7)",
            );
            self.execute(
                &sql,
                &[
                    user.id.as_str(),
                    user.name.as_str(),
                    ephemeral_flag.as_str(),
                    user.created_at.as_str(),
                    hash.as_str(),
                    user.role.as_str(),
                    verified,
                ],
            )
            .await
        };
        map_unique(result, "user already exists")?;
        Ok(user)
    }

    pub async fn authenticate_password(&self, login: &str, password: &str) -> anyhow::Result<User> {
        let login = login.trim();
        if login.is_empty() || password.len() > 128 {
            bail!("invalid username or password");
        }
        let by_email = login.contains('@');
        let login = if by_email {
            login.to_ascii_lowercase()
        } else {
            login.to_string()
        };
        let sql = if by_email {
            self.sql(
                "SELECT id, name, ephemeral, created_at, COALESCE(email, ''), role, email_verified, COALESCE(password_hash, '') FROM users WHERE email = $1",
            )
        } else {
            self.sql(
                "SELECT id, name, ephemeral, created_at, COALESCE(email, ''), role, email_verified, COALESCE(password_hash, '') FROM users WHERE name = $1",
            )
        };
        let rows = self.fetch_all(&sql, &[login.as_str()], 8).await?;
        let Some(row) = rows.into_iter().next() else {
            let _ = verify_password(password, dummy_hash());
            bail!("invalid username or password");
        };
        if row[7].is_empty() || !verify_password(password, &row[7]) {
            bail!("invalid username or password");
        }
        if by_email && row[6] != "1" {
            bail!("confirm this email before using it to sign in");
        }
        Ok(user_row(&row[..7]))
    }

    pub async fn password_matches(&self, name: &str, password: &str) -> anyhow::Result<bool> {
        let sql = self.sql("SELECT COALESCE(password_hash, '') FROM users WHERE name = $1");
        let rows = self.fetch_all(&sql, &[name], 1).await?;
        let Some(row) = rows.into_iter().next() else {
            bail!("user not found");
        };
        Ok(!row[0].is_empty() && verify_password(password, &row[0]))
    }

    pub async fn set_password(&self, name: &str, password: &str) -> anyhow::Result<()> {
        check_password(password)?;
        let hash = hash_password(password)?;
        let sql = self.sql("UPDATE users SET password_hash = $1 WHERE name = $2");
        let updated = self.execute(&sql, &[hash.as_str(), name]).await?;
        if updated == 0 {
            bail!("user not found");
        }
        Ok(())
    }

    pub async fn set_role(&self, name: &str, role: &str) -> anyhow::Result<()> {
        if role != "admin" && role != "user" {
            bail!("unknown role");
        }
        if role != "admin" {
            let current = self.user_by_name(name).await?;
            if current.role == "admin" && self.admin_count().await? <= 1 {
                bail!("the last administrator cannot be demoted");
            }
        }
        let sql = self.sql("UPDATE users SET role = $1 WHERE name = $2");
        let updated = self.execute(&sql, &[role, name]).await?;
        if updated == 0 {
            bail!("user not found");
        }
        Ok(())
    }

    pub async fn delete_user(&self, name: &str) -> anyhow::Result<()> {
        let user = self.user_by_name(name).await?;
        if user.role == "admin" && self.admin_count().await? <= 1 {
            bail!("the last administrator cannot be deleted");
        }
        for sql in [
            "DELETE FROM email_tokens WHERE user_id = $1",
            "DELETE FROM sessions WHERE user_id = $1",
            "DELETE FROM tokens WHERE user_id = $1",
            "DELETE FROM grants WHERE user_id = $1",
            "DELETE FROM project_members WHERE user_id = $1",
            "DELETE FROM users WHERE id = $1",
        ] {
            self.execute(&self.sql(sql), &[user.id.as_str()]).await?;
        }
        Ok(())
    }

    /// Plaintext session secret, returned once. Only its SHA-256 is stored.
    pub async fn create_session(&self, user_id: &str) -> anyhow::Result<String> {
        let token = random_secret("ehs_");
        let sql = self.sql(
            "INSERT INTO sessions (id, user_id, token_hash, created_at, expires_at) VALUES ($1, $2, $3, $4, $5)",
        );
        let created = now_stamp();
        let expires = millis_after(SESSION_TTL_MS);
        self.execute(
            &sql,
            &[
                &uuid::Uuid::new_v4().to_string(),
                user_id,
                &token_hash(&token),
                created.as_str(),
                expires.as_str(),
            ],
        )
        .await?;
        Ok(token)
    }

    pub async fn session_user(&self, token: &str) -> anyhow::Result<Option<User>> {
        if !token.starts_with("ehs_") || token.len() > 512 {
            return Ok(None);
        }
        let sql = self.sql(
            "SELECT u.id, u.name, u.ephemeral, u.created_at, COALESCE(u.email, ''), u.role, u.email_verified FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = $1 AND s.expires_at > $2",
        );
        let rows = self
            .fetch_all(&sql, &[&token_hash(token), &now_stamp()], 7)
            .await?;
        Ok(rows.into_iter().next().map(|row| user_row(&row)))
    }

    pub async fn delete_session(&self, token: &str) -> anyhow::Result<()> {
        let sql = self.sql("DELETE FROM sessions WHERE token_hash = $1");
        self.execute(&sql, &[&token_hash(token)]).await?;
        Ok(())
    }

    pub async fn user_by_name(&self, name: &str) -> anyhow::Result<User> {
        let sql = self.sql(
            "SELECT id, name, ephemeral, created_at, COALESCE(email, ''), role, email_verified FROM users WHERE name = $1",
        );
        let rows = self.fetch_all(&sql, &[name], 7).await?;
        rows.into_iter()
            .next()
            .map(|row| user_row(&row))
            .context("user not found")
    }

    /// One-time email confirmation secret. The plaintext is sent, the hash is stored.
    pub async fn create_email_token(&self, user_id: &str) -> anyhow::Result<String> {
        let token = random_secret("ehv_");
        let sql = self.sql(
            "INSERT INTO email_tokens (id, user_id, token_hash, purpose, created_at, expires_at) VALUES ($1, $2, $3, 'verify', $4, $5)",
        );
        self.execute(
            &sql,
            &[
                &uuid::Uuid::new_v4().to_string(),
                user_id,
                &token_hash(&token),
                &now_stamp(),
                &millis_after(EMAIL_TTL_MS),
            ],
        )
        .await?;
        Ok(token)
    }

    pub async fn confirm_email(&self, token: &str) -> anyhow::Result<()> {
        if !token.starts_with("ehv_") {
            bail!("confirmation link is not valid");
        }
        let sql = self.sql(
            "SELECT user_id FROM email_tokens WHERE token_hash = $1 AND purpose = 'verify' AND expires_at > $2",
        );
        let rows = self
            .fetch_all(&sql, &[&token_hash(token), &now_stamp()], 1)
            .await?;
        let Some(row) = rows.into_iter().next() else {
            bail!("confirmation link is not valid");
        };
        let mark = self.sql("UPDATE users SET email_verified = '1' WHERE id = $1");
        self.execute(&mark, &[row[0].as_str()]).await?;
        let drop_sql = self.sql("DELETE FROM email_tokens WHERE token_hash = $1");
        self.execute(&drop_sql, &[&token_hash(token)]).await?;
        Ok(())
    }

    pub async fn create_project(&self, name: &str, owner_id: &str) -> anyhow::Result<Project> {
        validate_user_name(name).map_err(anyhow::Error::msg)?;
        let project = Project {
            id: uuid::Uuid::new_v4().to_string(),
            name: name.to_string(),
            role: "admin".to_string(),
        };
        let created = now_stamp();
        let sql = self.sql("INSERT INTO projects (id, name, created_at) VALUES ($1, $2, $3)");
        map_unique(
            self.execute(
                &sql,
                &[project.id.as_str(), project.name.as_str(), created.as_str()],
            )
            .await,
            "project already exists",
        )?;
        self.add_member(&project.id, owner_id, "admin").await?;
        Ok(project)
    }

    pub async fn list_projects(
        &self,
        user_id: &str,
        instance_admin: bool,
    ) -> anyhow::Result<Vec<Project>> {
        if instance_admin {
            let sql = self.sql("SELECT id, name FROM projects ORDER BY name");
            let rows = self.fetch_all(&sql, &[], 2).await?;
            return Ok(rows
                .into_iter()
                .map(|row| Project {
                    id: row[0].clone(),
                    name: row[1].clone(),
                    role: "admin".to_string(),
                })
                .collect());
        }
        let sql = self.sql(
            "SELECT p.id, p.name, m.role FROM projects p JOIN project_members m ON m.project_id = p.id WHERE m.user_id = $1 ORDER BY p.name",
        );
        let rows = self.fetch_all(&sql, &[user_id], 3).await?;
        Ok(rows
            .into_iter()
            .map(|row| Project {
                id: row[0].clone(),
                name: row[1].clone(),
                role: row[2].clone(),
            })
            .collect())
    }

    pub async fn project_role(
        &self,
        project_id: &str,
        user_id: &str,
    ) -> anyhow::Result<Option<String>> {
        let sql =
            self.sql("SELECT role FROM project_members WHERE project_id = $1 AND user_id = $2");
        let rows = self.fetch_all(&sql, &[project_id, user_id], 1).await?;
        Ok(rows.into_iter().next().map(|row| row[0].clone()))
    }

    pub async fn add_member(
        &self,
        project_id: &str,
        user_id: &str,
        role: &str,
    ) -> anyhow::Result<()> {
        if role != "admin" && role != "member" {
            bail!("unknown project role");
        }
        let sql = self.sql(
            "INSERT INTO project_members (project_id, user_id, role, created_at) VALUES ($1, $2, $3, $4)",
        );
        map_unique(
            self.execute(&sql, &[project_id, user_id, role, &now_stamp()])
                .await,
            "user is already in the project",
        )?;
        Ok(())
    }

    pub async fn set_member_role(
        &self,
        project_id: &str,
        user_id: &str,
        role: &str,
    ) -> anyhow::Result<()> {
        if role != "admin" && role != "member" {
            bail!("unknown project role");
        }
        let sql =
            self.sql("UPDATE project_members SET role = $1 WHERE project_id = $2 AND user_id = $3");
        let updated = self.execute(&sql, &[role, project_id, user_id]).await?;
        if updated == 0 {
            bail!("project member not found");
        }
        Ok(())
    }

    pub async fn remove_member(&self, project_id: &str, user_id: &str) -> anyhow::Result<()> {
        let sql = self.sql("DELETE FROM project_members WHERE project_id = $1 AND user_id = $2");
        let updated = self.execute(&sql, &[project_id, user_id]).await?;
        if updated == 0 {
            bail!("project member not found");
        }
        Ok(())
    }

    pub async fn delete_project(&self, project_id: &str) -> anyhow::Result<()> {
        let domains = self.project_domain_patterns(project_id).await?;
        for pattern in domains {
            self.remove_domain(&pattern).await?;
            self.drop_grants_owned_by_domain(&pattern).await?;
        }
        self.execute(
            &self.sql("DELETE FROM project_members WHERE project_id = $1"),
            &[project_id],
        )
        .await?;
        let deleted = self
            .execute(
                &self.sql("DELETE FROM projects WHERE id = $1"),
                &[project_id],
            )
            .await?;
        if deleted == 0 {
            bail!("project not found");
        }
        Ok(())
    }

    pub async fn project_domain_patterns(&self, project_id: &str) -> anyhow::Result<Vec<String>> {
        let sql = self.sql("SELECT pattern FROM domains WHERE project_id = $1 ORDER BY pattern");
        let rows = self.fetch_all(&sql, &[project_id], 1).await?;
        Ok(rows.into_iter().map(|row| row[0].clone()).collect())
    }

    pub async fn connected_patterns(&self) -> anyhow::Result<Vec<String>> {
        let sql = self.sql("SELECT pattern FROM domains");
        let rows = self.fetch_all(&sql, &[], 1).await?;
        Ok(rows.into_iter().map(|row| row[0].clone()).collect())
    }

    /// Remove grants that this domain was the reason to keep.
    ///
    /// An exact domain drops the grant for that same name. A wildcard drops
    /// covered grants unless another connected domain still names them.
    pub async fn drop_grants_owned_by_domain(&self, domain: &str) -> anyhow::Result<()> {
        let remaining = self.connected_patterns().await?;
        let grants = self.list_grants().await?;
        for grant in grants {
            if grant_belongs_on_domain(domain, &grant.pattern, &remaining) {
                self.remove_grant_if_present(&grant.pattern).await?;
            }
        }
        Ok(())
    }

    pub async fn drop_member_grants(
        &self,
        project_id: &str,
        user_name: &str,
    ) -> anyhow::Result<()> {
        let domains = self.project_domain_patterns(project_id).await?;
        let remaining = self.connected_patterns().await?;
        let grants = self.list_grants().await?;
        for grant in grants {
            if grant.user_name != user_name {
                continue;
            }
            if domains
                .iter()
                .any(|domain| grant_belongs_on_domain(domain, &grant.pattern, &remaining))
            {
                self.remove_grant_if_present(&grant.pattern).await?;
            }
        }
        Ok(())
    }

    pub async fn list_member_names(
        &self,
        project_id: &str,
    ) -> anyhow::Result<Vec<(String, String)>> {
        let sql = self.sql(
            "SELECT u.name, m.role FROM project_members m JOIN users u ON u.id = m.user_id WHERE m.project_id = $1 ORDER BY u.name",
        );
        let rows = self.fetch_all(&sql, &[project_id], 2).await?;
        Ok(rows
            .into_iter()
            .map(|row| (row[0].clone(), row[1].clone()))
            .collect())
    }

    pub async fn add_domain(
        &self,
        project_id: &str,
        pattern: &str,
        base_domain: &str,
    ) -> anyhow::Result<String> {
        let pattern = parse_grant_pattern(pattern).map_err(anyhow::Error::msg)?;
        if pattern == base_domain || pattern == format!("*.{base_domain}") {
            bail!("the base domain is the admin panel");
        }
        let id = uuid::Uuid::new_v4().to_string();
        let sql = self.sql(
            "INSERT INTO domains (id, pattern, project_id, created_at) VALUES ($1, $2, $3, $4)",
        );
        map_unique(
            self.execute(
                &sql,
                &[id.as_str(), pattern.as_str(), project_id, &now_stamp()],
            )
            .await,
            "domain is already connected",
        )?;
        Ok(pattern)
    }

    pub async fn list_domains(
        &self,
        user_id: &str,
        instance_admin: bool,
    ) -> anyhow::Result<Vec<Domain>> {
        let sql = if instance_admin {
            self.sql(
                "SELECT d.id, d.pattern, d.project_id, p.name FROM domains d JOIN projects p ON p.id = d.project_id ORDER BY d.pattern",
            )
        } else {
            self.sql(
                "SELECT d.id, d.pattern, d.project_id, p.name FROM domains d JOIN projects p ON p.id = d.project_id JOIN project_members m ON m.project_id = d.project_id WHERE m.user_id = $1 ORDER BY d.pattern",
            )
        };
        let binds: &[&str] = if instance_admin { &[] } else { &[user_id] };
        let rows = self.fetch_all(&sql, binds, 4).await?;
        Ok(rows
            .into_iter()
            .map(|row| Domain {
                id: row[0].clone(),
                pattern: row[1].clone(),
                project_id: row[2].clone(),
                project_name: row[3].clone(),
            })
            .collect())
    }

    pub async fn domain_project(&self, pattern: &str) -> anyhow::Result<Option<(String, String)>> {
        let pattern = parse_grant_pattern(pattern).map_err(anyhow::Error::msg)?;
        let sql = self.sql(
            "SELECT d.project_id, p.name FROM domains d JOIN projects p ON p.id = d.project_id WHERE d.pattern = $1",
        );
        let rows = self.fetch_all(&sql, &[pattern.as_str()], 2).await?;
        Ok(rows
            .into_iter()
            .next()
            .map(|row| (row[0].clone(), row[1].clone())))
    }

    pub async fn remove_domain(&self, pattern: &str) -> anyhow::Result<()> {
        let pattern = parse_grant_pattern(pattern).map_err(anyhow::Error::msg)?;
        let sql = self.sql("DELETE FROM domains WHERE pattern = $1");
        let updated = self.execute(&sql, &[pattern.as_str()]).await?;
        if updated == 0 {
            bail!("domain not found");
        }
        Ok(())
    }

    /// True when `domain` is exactly `pattern`, or a one-label wildcard that covers it.
    pub fn domain_covers(domain: &str, pattern: &str) -> bool {
        if domain == pattern {
            return true;
        }
        let Some(zone) = domain.strip_prefix("*.") else {
            return false;
        };
        if pattern.starts_with("*.") {
            return false;
        }
        suffix_pattern(pattern).as_deref() == Some(domain) && pattern.ends_with(zone)
    }
}

/// True when `grant` should be listed, and revoked, with `domain`.
///
/// An exact connected name owns its own grant. A wildcard owns a covered
/// grant only when that exact name is not itself connected.
pub fn grant_belongs_on_domain(domain: &str, grant: &str, connected: &[String]) -> bool {
    if !Store::domain_covers(domain, grant) {
        return false;
    }
    if domain == grant {
        return true;
    }
    !connected.iter().any(|pattern| pattern == grant)
}

impl Store {
    pub async fn smtp(&self) -> anyhow::Result<Option<SmtpSettings>> {
        let host = self.setting("smtp_host").await?.unwrap_or_default();
        if host.is_empty() {
            return Ok(None);
        }
        let port = self
            .setting("smtp_port")
            .await?
            .unwrap_or_else(|| "587".to_string())
            .parse()
            .unwrap_or(587);
        Ok(Some(SmtpSettings {
            host,
            port,
            username: self.setting("smtp_username").await?.unwrap_or_default(),
            password: self.setting("smtp_password").await?.unwrap_or_default(),
            from: self.setting("smtp_from").await?.unwrap_or_default(),
            tls: self
                .setting("smtp_tls")
                .await?
                .unwrap_or_else(|| "starttls".to_string()),
        }))
    }

    pub async fn save_smtp(
        &self,
        host: &str,
        port: u16,
        username: &str,
        password: Option<&str>,
        from: &str,
        tls: &str,
    ) -> anyhow::Result<()> {
        if tls != "plain" && tls != "starttls" {
            bail!("smtp tls must be plain or starttls");
        }
        if !host.is_empty() && (from.is_empty() || !from.contains('@')) {
            bail!("smtp from must be an email address");
        }
        self.put_setting("smtp_host", host.trim()).await?;
        self.put_setting("smtp_port", &port.to_string()).await?;
        self.put_setting("smtp_username", username).await?;
        if let Some(password) = password {
            self.put_setting("smtp_password", password).await?;
        }
        self.put_setting("smtp_from", from.trim()).await?;
        self.put_setting("smtp_tls", tls).await?;
        Ok(())
    }

    pub async fn smtp_configured(&self) -> anyhow::Result<bool> {
        Ok(self.smtp().await?.is_some())
    }

    async fn admin_count(&self) -> anyhow::Result<usize> {
        let sql = self.sql("SELECT role FROM users WHERE role = 'admin'");
        Ok(self.fetch_all(&sql, &[], 1).await?.len())
    }

    pub async fn setting(&self, key: &str) -> anyhow::Result<Option<String>> {
        let sql = self.sql("SELECT value FROM settings WHERE key = $1");
        let rows = self.fetch_all(&sql, &[key], 1).await?;
        Ok(rows.into_iter().next().map(|row| row[0].clone()))
    }

    async fn put_setting(&self, key: &str, value: &str) -> anyhow::Result<()> {
        let update = self.sql("UPDATE settings SET value = $1 WHERE key = $2");
        let updated = self.execute(&update, &[value, key]).await?;
        if updated == 0 {
            let insert = self.sql("INSERT INTO settings (key, value) VALUES ($1, $2)");
            self.execute(&insert, &[key, value]).await?;
        }
        Ok(())
    }
}

fn user_row(row: &[String]) -> User {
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

fn check_password(password: &str) -> anyhow::Result<()> {
    if password.len() < 8 || password.len() > 128 {
        bail!("password must be 8-128 characters");
    }
    Ok(())
}

pub fn normalize_email(email: Option<&str>) -> anyhow::Result<Option<String>> {
    let Some(email) = email.map(str::trim).filter(|email| !email.is_empty()) else {
        return Ok(None);
    };
    let email = email.to_ascii_lowercase();
    let Some((local, domain)) = email.split_once('@') else {
        bail!("email address is invalid");
    };
    if local.is_empty()
        || domain.len() < 3
        || !domain.contains('.')
        || email.len() > 254
        || email
            .bytes()
            .any(|byte| byte.is_ascii_whitespace() || byte == b'\r' || byte == b'\n')
    {
        bail!("email address is invalid");
    }
    Ok(Some(email))
}

fn hash_password(password: &str) -> anyhow::Result<String> {
    let salt = SaltString::generate(&mut argon2::password_hash::rand_core::OsRng);
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|hash| hash.to_string())
        .map_err(|_| anyhow::anyhow!("password hash failed"))
}

fn verify_password(password: &str, encoded: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(encoded) else {
        return false;
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

fn dummy_hash() -> &'static str {
    static DUMMY: OnceLock<String> = OnceLock::new();
    DUMMY.get_or_init(|| hash_password("echom-timing").unwrap_or_default())
}

fn millis_after(ms: u64) -> String {
    let now: u128 = now_stamp().parse().unwrap_or(0);
    (now + u128::from(ms)).to_string()
}
