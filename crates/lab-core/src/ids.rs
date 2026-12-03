//! Deterministic UUIDs for implementations that key principals and resources by UUID
//! (Basejump's `auth.users`, pgho_permissions' `principal_uuid` and `resource_uuid`).

use uuid::Uuid;

const LAB_NAMESPACE: Uuid = Uuid::from_u128(0x6c61_6270_6572_6d73_0000_0000_0000_0001);

/// The same lab id always maps to the same UUID, in every adapter and every run.
pub fn uuid_for(kind: &str, id: &str) -> Uuid {
    Uuid::new_v5(&LAB_NAMESPACE, format!("{kind}:{id}").as_bytes())
}
