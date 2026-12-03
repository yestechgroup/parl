//! The adapter interface.
//!
//! The trait covers the *common* capabilities only: load a world, apply a mutation, answer a
//! check, optionally list, and enforce reads through RLS. Implementation-specific features are
//! exercised through each adapter's own API in its crate, and declared through capabilities so
//! no implementation is penalised for a different abstraction.

use anyhow::Result;
use async_trait::async_trait;
use lab_core::result::AdapterInfo;
use lab_core::{CheckRequest, Mutation, World};
use sqlx::{PgConnection, PgPool};

/// A statement an ordinary signed-in user (role `authenticated`, subject set to an unprivileged
/// user) must not be able to run successfully. Used by the security gate.
#[derive(Debug, Clone)]
pub struct Probe {
    pub title: String,
    pub sql: String,
    /// Gate probes are privilege escalations and must fail. Non-gate probes are information
    /// disclosures recorded as observations.
    pub gate: bool,
}

#[async_trait]
pub trait Adapter: Send + Sync {
    /// Short stable identifier, also used as the database suffix (`lab_<id>`).
    fn id(&self) -> &'static str;

    fn info(&self) -> AdapterInfo;

    /// Install the implementation into a fresh, empty database.
    async fn install(&self, pool: &PgPool) -> Result<()>;

    /// Remove all authorization data but keep the installation.
    async fn reset(&self, pool: &PgPool) -> Result<()>;

    /// Load a whole world. Called after `install` or `reset`.
    async fn load(&self, pool: &PgPool, world: &World) -> Result<()>;

    /// Apply one mutation. `world` is the state *after* the mutation, for adapters that need
    /// context (role definitions, remaining grants).
    async fn apply(&self, pool: &PgPool, world: &World, mutation: &Mutation) -> Result<()>;

    /// Answer one check through the implementation's native check interface, in one statement.
    async fn check(&self, conn: &mut PgConnection, req: &CheckRequest) -> Result<bool>;

    /// List resources `user` may perform `action` on, or `None` if unsupported.
    async fn list(&self, _conn: &mut PgConnection, _user: &str, _action: &str) -> Result<Option<Vec<String>>> {
        Ok(None)
    }

    /// Add the implementation's RLS policy for `read` to `lab_app.documents`
    /// (created beforehand by [`crate::db::create_app_documents`]).
    async fn install_rls(&self, pool: &PgPool, world: &World) -> Result<()>;

    /// Statements that make `user` the current subject for the rest of the transaction, or
    /// clear the subject when `user` is `None`.
    fn subject_sql(&self, user: Option<&str>) -> String;

    /// Privilege-escalation attempts for the security gate.
    fn escalation_probes(&self, world: &World) -> Vec<Probe>;

    /// Schemas owned by the implementation, for the SECURITY DEFINER audit.
    fn schemas(&self) -> Vec<&'static str>;
}
