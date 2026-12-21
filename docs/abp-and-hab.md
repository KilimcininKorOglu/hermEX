---
id: abp-and-hab
title: Address Book Policies (ABP) and Hierarchical Address Book (HAB)
sidebar_label: ABP & HAB
description: Segment Global Address Lists, room lists, and Offline Address Books with Exchange-compatible Address Book Policies, and expose department trees and manager Org Charts via NSPI, OAB v4, and Webmail.
keywords: [ABP, Address Book Policy, HAB, Hierarchical Address Book, Segmented GAL, OAB, NSPI, Org Chart]
---

# Address Book Policies (ABP) and Hierarchical Address Book (HAB)

hermEX provides Exchange-standard **Address Book Policies (ABP)** for multi-brand or department-level GAL segmentation and a hybrid **Hierarchical Address Book (HAB)** combining department trees with manager-based Org Charts across NSPI (`[MS-NSPI]`), OAB v4 (`[MS-OXOAB]`, `[MS-OXWOAB]`), and Webmail.

## How ABP Works

An Address Book Policy defines two filters within an `org` or `domain` scope:

- **GAL Filter**: `gal_domains`, `gal_departments`, `gal_offices`, `gal_companies`, and an optional dynamic filter expression (`gal_filter_expr`).
- **Room List Filter**: `room_domains`, `room_departments`, `room_offices`, and an optional dynamic filter expression (`room_filter_expr`).

### Resolution Order

For every directory lookup (`SearchGAL`, `CountGAL`, `ListRooms`, `BuildHABTree`, and `ResolveUserOABScope`):

1. **Explicit user assignment** (`abp_user_assignments`) takes highest priority if the assigned policy is enabled.
2. **Domain default assignment** (`abp_domain_defaults`) applies next if enabled.
3. Otherwise the standard organization/domain scope applies.

The caller always remains visible in their own GAL slice. Optional `block_cross_abp_freebusy` (default `false`) also narrows Free/Busy scope checks between users assigned to different ABPs inside the same organization.

### Offline Address Book (OAB) Segmentation

When a user resolves to an active ABP, `ResolveUserOABScope` returns `scope_type="abp"` with `scope_id=<abp_id>`. The OAB builder automatically generates and serves an isolated OAB container and GUID for each ABP, preventing cross-segment directory leakage in Outlook offline caches.

## How HAB Works

HAB combines two synchronized structures, both automatically filtered by the caller's active ABP:

1. **Department Tree (`hab_groups` / `hab_members`)**: Hierarchical nodes ordered by `seniority_index DESC, name ASC`. Each node can match users dynamically via `auto_department`, explicitly via `hab_members`, or both.
2. **Manager Org Chart (`user_org_hierarchy`)**: Tracks each user's `manager_email` and `seniority_index` with cycle prevention, automatically syncing `PidTagManagerName` (`0x3A0C001F`).

### Protocol Wire Attributes (`[MS-OXPROPS]`, `[MS-OXOAB]`, `[MS-OXOABK]`)

- `PidTagAddressBookSeniorityIndex` (`0x8CA00003`)
- `PidTagAddressBookHierarchicalIsHierarchicalGroup` (`0x8CDD000B`)
- `PidTagAddressBookManagerDistinguishedName` (`0x8005001F` in NSPI, `0x8005001E` in OAB v4)

## Administration Surfaces

### Admin Panel UI and REST API

Open `/admin/ui/abp-hab` to create ABPs, preview matching GAL entries and rooms, configure domain default and explicit user assignments, manage HAB department nodes and members, and assign user manager links.

REST endpoints under `/admin/abp*` and `/admin/hab/*`:

- `GET/POST /admin/abp`, `GET/PUT/DELETE /admin/abp/{id}`, `GET /admin/abp/{id}/preview`
- `POST /admin/abp/domain-defaults`, `DELETE /admin/abp/domain-defaults/{domain_id}`
- `POST /admin/abp/user-assignments`, `DELETE /admin/abp/user-assignments?username=<email>`, `GET /admin/abp/assignments`
- `GET/POST /admin/hab/groups`, `PUT/DELETE /admin/hab/groups/{id}`, `PUT /admin/hab/groups/{id}/members`
- `PUT /admin/hab/hierarchy`, `GET /admin/hab/tree?caller=<email>`

### CLI (`hermex-admin`)

- `list-abps`, `create-abp`, `update-abp`, `delete-abp`, `preview-abp`
- `set-domain-default-abp`, `assign-user-abp`, `clear-user-abp`
- `list-hab-groups`, `create-hab-group`, `delete-hab-group`, `set-hab-members`
- `set-user-hierarchy`, `show-hab-tree`

### MCP Tools

All 15 tools mirror Admin UI and CLI with scoped RBAC enforcement: `list_abps`, `create_abp`, `update_abp`, `delete_abp`, `preview_abp`, `set_domain_default_abp`, `assign_user_abp`, `list_abp_assignments`, `list_hab_groups`, `create_hab_group`, `update_hab_group`, `delete_hab_group`, `set_hab_group_members`, `set_user_hierarchy`, `get_hab_tree`.

## Webmail

In **Contacts > Global Address List**, users can switch between **List** and **Hierarchy (HAB)** views backed by `GET /api/v1/directory/hab`, browse collapsible departments or the manager Org Chart, filter entries, and click any address to start composing.
