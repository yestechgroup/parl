//! Database lifecycle and shared helpers.

use std::time::Duration;

use anyhow::{Context, Result};
use lab_core::ids::uuid_for;
use lab_core::World;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{ConnectOptions, PgPool};

pub const SUPABASE_SHIM: &str = include_str!("../../../migrations/common/supabase_shim.sql");

/// Connection to the lab's PostgreSQL server.
#[derive(Clone)]
pub struct Lab {
    admin_url: String,
    admin: PgPool,
}

impl Lab {
    pub async fn connect(admin_url: &str) -> Result<Self> {
        let admin = PgPoolOptions::new()
            .max_connections(2)
            .acquire_timeout(Duration::from_secs(30))
            .connect(admin_url)
            .await
            .with_context(|| format!("connecting to {}", redact(admin_url)))?;
        let lab = Lab { admin_url: admin_url.to_string(), admin };
        lab.bootstrap_roles().await?;
        Ok(lab)
    }

    pub fn admin(&self) -> &PgPool {
        &self.admin
    }

    /// Supabase-style application roles exist cluster-wide so that every adapter can use the
    /// same reader role (`authenticated`) in RLS experiments.
    async fn bootstrap_roles(&self) -> Result<()> {
        sqlx::raw_sql(
            r#"
            do $$
            begin
              if not exists (select 1 from pg_roles where rolname = 'anon') then create role anon nologin noinherit; end if;
              if not exists (select 1 from pg_roles where rolname = 'authenticated') then create role authenticated nologin noinherit; end if;
              if not exists (select 1 from pg_roles where rolname = 'service_role') then create role service_role nologin noinherit bypassrls; end if;
            end $$;
            "#,
        )
        .execute(&self.admin)
        .await?;
        Ok(())
    }

    fn options_for(&self, database: &str) -> Result<PgConnectOptions> {
        let opts: PgConnectOptions = self.admin_url.parse()?;
        Ok(opts.database(database).log_statements(log::LevelFilter::Off))
    }

    /// Drop and recreate `database`, then return a pool on it.
    pub async fn fresh_database(&self, database: &str, max_connections: u32) -> Result<PgPool> {
        sqlx::query(&format!("drop database if exists {database} with (force)")).execute(&self.admin).await?;
        sqlx::query(&format!("create database {database}")).execute(&self.admin).await?;
        self.pool(database, max_connections).await
    }

    pub async fn pool(&self, database: &str, max_connections: u32) -> Result<PgPool> {
        let pool = PgPoolOptions::new()
            .max_connections(max_connections)
            .acquire_timeout(Duration::from_secs(60))
            .connect_with(self.options_for(database)?)
            .await?;
        Ok(pool)
    }

    pub async fn drop_database(&self, database: &str) -> Result<()> {
        sqlx::query(&format!("drop database if exists {database} with (force)")).execute(&self.admin).await?;
        Ok(())
    }
}

fn redact(url: &str) -> String {
    match url.find('@') {
        Some(at) => match url[..at].rfind(':') {
            Some(colon) if colon > url.find("://").map(|i| i + 2).unwrap_or(0) => {
                format!("{}:***{}", &url[..colon], &url[at..])
            }
            _ => url.to_string(),
        },
        None => url.to_string(),
    }
}

/// Quote a string as a SQL literal.
pub fn sql_literal(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

/// Run a multi-statement script.
pub async fn exec_script(pool: &PgPool, sql: &str) -> Result<()> {
    sqlx::raw_sql(sql).execute(pool).await?;
    Ok(())
}

/// Install the Supabase compatibility layer (see migrations/common/supabase_shim.sql).
pub async fn install_supabase_shim(pool: &PgPool) -> Result<()> {
    exec_script(pool, SUPABASE_SHIM).await.context("installing the Supabase compatibility layer")
}

/// The application table every RLS experiment reads: one row per world resource. Adapters add
/// their own `select` policy. `uid` and `tenant_uid` are the deterministic UUIDs used by
/// UUID-keyed implementations.
pub async fn create_app_documents(pool: &PgPool, world: &World) -> Result<()> {
    exec_script(
        pool,
        r#"
        create schema if not exists lab_app;
        grant usage on schema lab_app to authenticated, anon;
        drop table if exists lab_app.documents;
        create table lab_app.documents (
            id text primary key,
            uid uuid not null unique,
            tenant text not null,
            tenant_uid uuid not null,
            title text not null
        );
        create index on lab_app.documents (tenant);
        create index on lab_app.documents (tenant_uid);
        alter table lab_app.documents enable row level security;
        grant select on lab_app.documents to authenticated, anon;
        "#,
    )
    .await?;
    for chunk in world.resources.chunks(5_000) {
        let ids: Vec<&str> = chunk.iter().map(|r| r.id.as_str()).collect();
        let uids: Vec<uuid::Uuid> = chunk.iter().map(|r| uuid_for("resource", &r.id)).collect();
        let tenants: Vec<&str> = chunk.iter().map(|r| r.tenant.as_str()).collect();
        let tuids: Vec<uuid::Uuid> = chunk.iter().map(|r| uuid_for("tenant", &r.tenant)).collect();
        sqlx::query(
            "insert into lab_app.documents (id, uid, tenant, tenant_uid, title)
             select id, uid, tenant, tuid, 'Document ' || id
             from unnest($1::text[], $2::uuid[], $3::text[], $4::uuid[]) as t(id, uid, tenant, tuid)",
        )
        .bind(&ids)
        .bind(&uids)
        .bind(&tenants)
        .bind(&tuids)
        .execute(pool)
        .await?;
    }
    sqlx::query("analyze lab_app.documents").execute(pool).await?;
    Ok(())
}
