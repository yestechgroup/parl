//! OpenFGA model generation for a lab world.
//!
//! ```text
//! type user
//! type team
//!   relations
//!     define member: [user, team#member]
//! type tenant
//!   relations
//!     define r_<role>: [user, team#member]                    (one per role)
//! type resource
//!   relations
//!     define parent: [resource]
//!     define tenant: [tenant]
//!     define r_<role>: [user, team#member]                    direct grant
//!     define g_<role>: r_<role> or g_<role> from parent or r_<role> from tenant
//!     define d_<action>: [user, team#member]                  direct deny
//!     define x_<action>: d_<action> or x_<action> from parent
//!     define can_<action>: (g_<r1> or g_<r2> ...) but not x_<action>
//! ```
//!
//! Object ids are encoded (see [`enc`]): OpenFGA ids cannot contain whitespace, `#` or `:`, so
//! an application has to map its own ids. The lab prefixes `x` and percent-encodes every byte
//! outside `[A-Za-z0-9._-]`.

use anyhow::{Result, bail};
use lab_core::*;
use serde_json::{Value, json};
use sqlx::PgPool;

pub fn enc(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 1);
    out.push('x');
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

pub fn dec(s: &str) -> String {
    let s = s.strip_prefix('x').unwrap_or(s);
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() + 1 {
            if let Ok(b) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(b);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The same encoding in SQL, for RLS policies that compare table ids with stored object ids.
pub const ENC_SQL: &str = r#"
create or replace function lab_pp.enc(s text) returns text
language sql immutable strict parallel safe
as $$
  select 'x' || coalesce(string_agg(
           case when (b between 48 and 57) or (b between 65 and 90) or (b between 97 and 122) or b in (45, 46, 95)
                then chr(b)
                else '%' || upper(lpad(to_hex(b), 2, '0')) end,
           '' order by i), '')
  from (select i, get_byte(convert_to(s, 'UTF8'), i) as b
        from generate_series(0, octet_length(convert_to(s, 'UTF8')) - 1) as i) x
$$;
grant execute on function lab_pp.enc(text) to authenticated;
"#;

fn subject(s: &Subject) -> String {
    match s {
        Subject::User(id) => format!("user:{}", enc(id)),
        Subject::Team(id) => format!("team:{}#member", enc(id)),
    }
}

fn this() -> Value {
    json!({"this": {}})
}
fn cu(rel: &str) -> Value {
    json!({"computedUserset": {"relation": rel}})
}
fn ttu(tupleset: &str, rel: &str) -> Value {
    json!({"tupleToUserset": {"tupleset": {"relation": tupleset}, "computedUserset": {"relation": rel}}})
}
fn union(children: Vec<Value>) -> Value {
    if children.len() == 1 { children.into_iter().next().unwrap() } else { json!({"union": {"child": children}}) }
}

pub fn model(w: &World) -> Value {
    let principals = json!([{"type": "user"}, {"type": "team", "relation": "member"}]);
    let mut tenant_rel = serde_json::Map::new();
    let mut tenant_meta = serde_json::Map::new();
    let mut res_rel = serde_json::Map::new();
    let mut res_meta = serde_json::Map::new();
    res_rel.insert("parent".into(), this());
    res_meta.insert("parent".into(), json!({"directly_related_user_types": [{"type": "resource"}]}));
    res_rel.insert("tenant".into(), this());
    res_meta.insert("tenant".into(), json!({"directly_related_user_types": [{"type": "tenant"}]}));
    res_rel.insert("nobody".into(), this());
    res_meta.insert("nobody".into(), json!({"directly_related_user_types": [{"type": "user"}]}));
    for r in &w.roles {
        let direct = format!("r_{}", r.name);
        let eff = format!("g_{}", r.name);
        tenant_rel.insert(direct.clone(), this());
        tenant_meta.insert(direct.clone(), json!({"directly_related_user_types": principals}));
        res_rel.insert(direct.clone(), this());
        res_meta.insert(direct.clone(), json!({"directly_related_user_types": principals}));
        res_rel.insert(eff.clone(), union(vec![cu(&direct), ttu("parent", &eff), ttu("tenant", &direct)]));
    }
    for a in w.actions() {
        let d = format!("d_{a}");
        let x = format!("x_{a}");
        res_rel.insert(d.clone(), this());
        res_meta.insert(d.clone(), json!({"directly_related_user_types": principals}));
        res_rel.insert(x.clone(), union(vec![cu(&d), ttu("parent", &x)]));
        let granting: Vec<Value> = w.roles_granting(&a).iter().map(|r| cu(&format!("g_{r}"))).collect();
        let base = if granting.is_empty() { cu("nobody") } else { union(granting) };
        res_rel.insert(format!("can_{a}"), json!({"difference": {"base": base, "subtract": cu(&x)}}));
    }
    json!({
        "schema_version": "1.1",
        "type_definitions": [
            {"type": "user"},
            {"type": "team",
             "relations": {"member": this()},
             "metadata": {"relations": {"member": {"directly_related_user_types": principals}}}},
            {"type": "tenant", "relations": tenant_rel, "metadata": {"relations": tenant_meta}},
            {"type": "resource", "relations": res_rel, "metadata": {"relations": res_meta}},
        ]
    })
}

fn tuple(user: String, relation: &str, object: String) -> Value {
    json!({"user": user, "relation": relation, "object": object})
}

fn grant_tuple(g: &Grant) -> Value {
    let object = match &g.target {
        Target::Tenant(t) => format!("tenant:{}", enc(t)),
        Target::Resource(r) => format!("resource:{}", enc(r)),
    };
    tuple(subject(&g.subject), &format!("r_{}", g.role), object)
}

fn deny_tuple(d: &Deny) -> Value {
    tuple(subject(&d.subject), &format!("d_{}", d.action), format!("resource:{}", enc(&d.resource)))
}

fn member_tuple(m: &Membership) -> Value {
    tuple(format!("user:{}", enc(&m.user)), "member", format!("team:{}", enc(&m.team)))
}

fn placement_tuple(r: &Resource) -> Value {
    match &r.parent {
        Some(p) => tuple(format!("resource:{}", enc(p)), "parent", format!("resource:{}", enc(&r.id))),
        None => tuple(format!("tenant:{}", enc(&r.tenant)), "tenant", format!("resource:{}", enc(&r.id))),
    }
}

pub fn tuples(w: &World) -> Vec<Value> {
    let mut v = Vec::new();
    for t in &w.teams {
        if let Some(p) = &t.parent {
            v.push(tuple(format!("team:{}#member", enc(&t.id)), "member", format!("team:{}", enc(p))));
        }
    }
    v.extend(w.memberships.iter().map(member_tuple));
    v.extend(w.resources.iter().map(placement_tuple));
    v.extend(w.grants.iter().map(grant_tuple));
    v.extend(w.denies.iter().map(deny_tuple));
    v
}

async fn write(pool: &PgPool, writes: Vec<Value>, deletes: Vec<Value>) -> Result<()> {
    let w = if writes.is_empty() { None } else { Some(json!({"tuple_keys": writes, "on_duplicate": "ignore"})) };
    let d = if deletes.is_empty() { None } else { Some(json!({"tuple_keys": deletes, "on_missing": "ignore"})) };
    if w.is_none() && d.is_none() {
        return Ok(());
    }
    sqlx::query("select permissions.fga_write(writes => $1, deletes => $2)").bind(w).bind(d).execute(pool).await?;
    Ok(())
}

pub async fn apply(pool: &PgPool, w: &World, m: &Mutation) -> Result<()> {
    match m {
        Mutation::Grant(g) => write(pool, vec![grant_tuple(g)], vec![]).await,
        Mutation::Revoke(g) => write(pool, vec![], vec![grant_tuple(g)]).await,
        Mutation::AddDeny(d) => write(pool, vec![deny_tuple(d)], vec![]).await,
        Mutation::RemoveDeny(d) => write(pool, vec![], vec![deny_tuple(d)]).await,
        Mutation::AddMember(mb) => write(pool, vec![member_tuple(mb)], vec![]).await,
        Mutation::RemoveMember(mb) => write(pool, vec![], vec![member_tuple(mb)]).await,
        Mutation::MoveResource { resource, .. } => {
            let Some(r) = w.resource(resource) else { bail!("unknown resource {resource}") };
            let object = format!("resource:{}", enc(resource));
            let mut deletes = Vec::new();
            for rel in ["parent", "tenant"] {
                let tuples: Value = sqlx::query_scalar("select tuples from permissions.fga_read(object => $1, relation => $2, page_size => 100)")
                    .bind(&object)
                    .bind(rel)
                    .fetch_one(pool)
                    .await?;
                for t in tuples.as_array().into_iter().flatten() {
                    let key = t.get("key").unwrap_or(t);
                    deletes.push(tuple(
                        key["user"].as_str().unwrap_or_default().to_string(),
                        rel,
                        key["object"].as_str().unwrap_or_default().to_string(),
                    ));
                }
            }
            write(pool, vec![placement_tuple(r)], deletes).await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encoding_round_trips() {
        for s in ["alice", "o'brien", "doc \"q\"", "doc:other#viewer", "", "100%", "ünïcode"] {
            let e = enc(s);
            assert!(e.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-%".contains(&b)), "{e}");
            assert_eq!(dec(&e), s);
        }
    }
}
