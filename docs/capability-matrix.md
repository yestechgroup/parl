# Capability matrix

● native to the project · ◐ emulated (the adapter or application supplies logic the project does not) · ○ not supported.

The declarations live in each adapter's `info()`. `lab adapters` prints them with notes. A scenario runs only on adapters that declare every capability it needs, so each ● and ◐ below is exercised by named scenarios and random conformance. A declaration that an adapter couldn't honour would show up as failures.

| Capability | native | pgperm-rbac | pgperm-fga | pgperm-cedar | pgho | basejump | cedar-pg |
|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|
| RBAC | ● | ● | ● | ● | ● | ● | ● |
| Tenant-scoped roles | ● | ● | ● | ● | ● | ● | ● |
| Several roles per user and tenant | ● | ● | ● | ● | ● | ○ | ● |
| Role inheritance | ◐ | ● | ● | ● | ◐ | ◐ | ● |
| Group principals (teams) | ● | ○ | ● | ● | ● | ○ | ● |
| Nested teams | ● | ○ | ● | ● | ● | ○ | ● |
| User in several teams | ● | ○ | ● | ● | ○ | ○ | ● |
| Resource-level grants | ● | ○ | ● | ● | ● | ○ | ● |
| Resource hierarchy inheritance | ● | ○ | ● | ● | ● | ○ | ● |
| Reparenting resources | ● | ○ | ● | ● | ● | ○ | ● |
| Explicit deny | ● | ○ | ● | ● | ● | ○ | ● |
| Precedence model | deny overrides | – | deny overrides | deny overrides | most specific wins | – | deny overrides |
| Attribute conditions (ABAC) | ◐ | ○ | ○ | ● | ○ | ○ | ● |
| List accessible resources | ● | ● ¹ | ● | ● | ◐ | ● ¹ | ● |
| RLS enforcement | ● | ● | ● | ● | ● | ● | ● |
| Decision explanation | ○ | ○ | ○ | ● | ○ | ○ | ● |
| Accounts, memberships, invitations | ○ | ○ | ○ | ○ | ○ | ● | ○ |
| **Scenarios run (of 30)** | 28 | 10 | 26 | 28 | 25 | 8 | 28 |

¹ Lists scopes (pg_permissions RBAC: tenants; Basejump: accounts). Resources are filtered by joining on their tenant or account column.

## How each project was mapped

**Native control.** Plain tables with recursive CTEs. Role inheritance is expanded into `role_actions` at load time, which is enough because roles are static in the lab. The ABAC rule is hand-written SQL, so each new rule means new SQL; that is why it is ◐.

**pg_permissions RBAC** (`rbac_*`). Roles are created in inheritance order with `rbac_create_role`, and users are assigned per tenant scope. The model has no notion of a resource, so the lab uses the resource's tenant as the scope. That covers multi-tenant RBAC exactly and nothing finer.

**pg_permissions OpenFGA** (`fga_*`). The adapter writes an authorization model generated from the world's roles and actions:

- `user`; `team` with `member` (usersets, so nested teams work); `tenant` with one relation per role.
- `resource` with `parent`, `tenant`, `r_<role>` and `g_<role>` (granted, including inherited from parent and tenant), `d_<action>` (direct deny) and `x_<action>` (denied, including inherited) and `can_<action> = (union of granting roles) but not x_<action>`.

Grants, memberships and denies become tuples. Reparenting rewrites one `parent` tuple. OpenFGA's CEL conditions evaluate tuple and request context, not stored entity attributes, so the lab's ABAC rule ("same department and sufficient level") has no direct mapping. Resolution depth is limited to 25, so the 60-level chain scenario fails closed with an error.

**pg_permissions Cedar** (`cedar_*`). Users, teams, tenants and resources are entities whose parents encode membership, nesting and containment. Each role is a policy template (`permit (principal in ?principal, action in [...], resource in ?resource)`), and each grant links it. Each deny is a `forbid` template link. ABAC is one static policy using `when { principal.department == resource.department && principal.clearance >= resource.classification }`. `cedar_is_authorized` returns the determining policies, which is the only built-in decision explanation among the six.

**cedar-pg** (this lab's `extensions/cedar_pg`). Exactly the `pgperm-cedar` mapping: the same entities, one template per role, one forbid template per action and the same ABAC policy, with entity type `User` instead of `user`. Only the engine differs. Grants and denies are bulk-inserted rows of `cedar.links`, entities go through `cedar.put_entities`, checks use `cedar.authorize`, and listing and RLS use `cedar.list_resources[_current]`. Decisions come from the `cedar-policy` crate running inside the backend. `cedar.is_authorized` returns the determining policies.

**pgho_permissions.** Principals and resources form two trees, with closure tables maintained by triggers. Tenants are root resources, and teams are principals whose `parent_id` is their parent team; a user's `parent_id` is their team, so a user can belong to only one team. Roles in pgho are opaque names (`role_permissions`). What a role allows is application data, so the adapter expands each role grant into `ALLOW` rows in `action_permissions` and re-derives them on revoke. Denies are `DENY` rows. pgho resolves conflicts by **most specific wins**: the principal closest to the user first, then the resource closest to the target. The lab's oracle implements this as a separate precedence model, rather than marking pgho wrong for not doing deny-overrides.

**Basejump.** Tenants are team accounts. Users are created in `auth.users`, and Basejump's trigger creates their personal accounts. Roles are `account_role` enum values, which the lab extends with `ALTER TYPE ... ADD VALUE`, but `account_user` holds **one role per user and account**. Role meaning (which role may do which action) is application code, so the adapter keeps a `role_actions` table and checks `bool_or(has_role_on_account(account, role))` over the roles that grant the action. Basejump's real value is outside the matrix: personal and team accounts, invitations, owner transfer, billing hooks, and RLS on all of it.

## Scenario coverage per adapter

`results/reports/summary.md` contains the full scenario × adapter matrix (passed, failed, error, skipped with the missing capability).
