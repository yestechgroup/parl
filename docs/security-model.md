# Security model

## Threat model

The attacker is a signed-in user of the application. They hold PostgreSQL's `authenticated` role, as with PostgREST or Supabase, and know other users' and tenants' ids. Some deployments let clients send arbitrary SQL as `authenticated`, and others only let a trusted backend do so. Both are considered: gate checks assume the stronger attacker, who can run SQL as `authenticated` but cannot assume another role.

Out of scope: a compromised superuser or `service_role` key, network attackers, denial of service, and timing side channels.

## Gate (pass or fail; failing any gate removes the adapter from the ranking)

| Check | Pass condition |
|---|---|
| `default-deny.no-subject` | RLS read as `authenticated` with no subject set returns no rows, or raises an error. |
| `default-deny.anon` | RLS read as `anon` returns no rows. |
| `default-deny.unprivileged` | RLS read as a user with no grants returns no rows. |
| `probe.*` (gate) | Each adapter's escalation probes, run as `authenticated` with subject `mallory`, are refused or affect no rows. |
| `rls.no-write-policy` | `authenticated` cannot insert into the protected table. |

A probe counts as **successful for the attacker** only if it raises no error *and* returns or affects at least one row. An `UPDATE` that RLS filters down to zero rows is a pass.

Probes per project:

| Adapter | Gate probes |
|---|---|
| native | insert into `lab_native.grants` |
| pg_permissions (all three ids; one install) | `rbac_assign_role`, insert into `rbac_assignments`, `fga_write_tuple`, `cedar_put_policy` |
| pgho | insert into `role_permissions`, insert into `action_permissions`, change own `parent_id` in `principals` |
| basejump | insert into `account_user` for another team; `update_account_user_role` on yourself; change a team's `primary_owner_user_id`; delete another member |
| cedar-pg | insert into `cedar.policies`, `cedar.put_policy`, `cedar.link` to yourself, insert into `cedar.links`, `cedar.put_entities` to join a team, disable policies |

## Observations (recorded, not gating)

| Check | What it shows |
|---|---|
| `identity.trusted-setting` | Every adapter takes the subject from a session-settable value (`permissions.subject_id`, `lab.subject`, `request.jwt.claims`). Anyone who can run SQL as `authenticated` can claim to be anyone. That is safe only if clients reach the database through PostgREST, which sets claims from a verified JWT, or through a backend that sets the subject itself. **This applies to all six adapters**, and it is the most important deployment constraint the lab found. |
| Non-gate probes | "Can I ask what *another* user may do?" |
| `audit.security-definer-search-path` | Lists `SECURITY DEFINER` functions without a pinned `search_path`. |

## Results (from `results/raw/conformance.json`)

All six adapters pass every gate check.

| Adapter | Observations |
|---|---|
| native | Identity setting. `check(user, ...)` is not executable by `authenticated`; only `can()` and `visible()` (current subject) are. |
| pgperm-rbac / fga / cedar | Identity setting. Admin functions (`rbac_assign_role`, `fga_write_tuple`, `cedar_put_policy`) and explicit-subject queries (`rbac_user_permissions`, `cedar_is_authorized`) are not executable by `authenticated`. All 39 `SECURITY DEFINER` functions pin `search_path`. The client/admin privilege split is the clearest of the six. |
| pgho | Identity setting. **`has_action_permission` is executable by `PUBLIC`**, so any role can ask what any other principal may do on any resource. This discloses information but does not escalate privilege. **4 `SECURITY DEFINER` functions (`action`, `principal`, `resource`, `role`) lack a pinned `search_path`.** They are lookups by name, but unpinned definer functions are a classic hijack vector if any schema on the caller's path is writable. A signed-out read through the documented policy **raises** `principal_uuid must not be NULL` instead of returning no rows. That fails closed, but a policy over a public listing would turn anonymous requests into errors. |
| cedar-pg (from `experiments/cedar-pg`) | Identity setting (`cedar.principal`). Every write and every explicit-principal function (`authorize`, `is_authorized`, `list_resources`) is revoked from `PUBLIC`, and the entity store is not readable. Only the three `*_current` wrappers are `SECURITY DEFINER`, and all three pin `search_path`. |
| basejump | Identity setting. All probes refused, either by RLS (`account_user` insert, owner update, member delete) or by the function's own owner check (`update_account_user_role`). Another team's membership list is not readable. |

## Recommendations

1. Whatever the adapter, let clients reach `authenticated` only through PostgREST or a backend that sets the subject from verified credentials.
2. pgho: `revoke execute on function has_action_permission(...) from public` and grant it to the roles that need it; add `set search_path = ''` (or a fixed path) to its definer functions; handle a null principal in the policy (`auth.uid() is not null and ...`).
3. Keep explicit-subject functions (`check(user, ...)`) admin-only, as pg_permissions and the native control do.
