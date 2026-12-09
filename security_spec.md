# Security Specification & Threat Model

## 1. Data Invariants
1. Every document in `/lostItems/{itemId}` belongs to an authenticated, email-verified user (`ownerId == request.auth.uid`).
2. `itemId` must be a safe alphanumeric/underscore/hyphen string (`^[a-zA-Z0-9_\-]+$`, max 128 chars).
3. Newly created items must start with `status == '보관중'` and exact server timestamps (`createdAt == request.time`, `updatedAt == request.time`).
4. Only the owning user can read (`get`, `list`), create, update, or delete their items.
5. `status` can only transition forward from `'보관중'` to `'반환 완료'`, and once `'반환 완료'` (terminal state), no further updates are permitted.
6. Only `['status', 'updatedAt']` may change during an update; `ownerId`, `createdAt`, `itemName`, `category`, and `foundLocation` are immutable after creation.
7. Shadow/extra fields are strictly rejected via `keys().hasAll(...) && keys().hasOnly(...)` and `affectedKeys().hasOnly(...)`.

## 2. The "Dirty Dozen" Adversarial Payloads
1. Unauthenticated create (`request.auth == null`) -> `PERMISSION_DENIED`
2. Unverified email create (`email_verified == false`) -> `PERMISSION_DENIED`
3. Identity spoofing (`ownerId` != `request.auth.uid`) -> `PERMISSION_DENIED`
4. Initial status shortcut (`status: '반환 완료'` on create) -> `PERMISSION_DENIED`
5. Shadow field injection (`isAdmin: true` on create) -> `PERMISSION_DENIED`
6. Oversized `itemName` (> 100 chars) -> `PERMISSION_DENIED`
7. Empty `foundLocation` (0 chars) -> `PERMISSION_DENIED`
8. Fake client timestamp (`createdAt` != `request.time`) -> `PERMISSION_DENIED`
9. Invalid document ID (`itemId` containing `/` or > 128 chars) -> `PERMISSION_DENIED`
10. Cross-user read/list without `ownerId == request.auth.uid` -> `PERMISSION_DENIED`
11. Modifying immutable fields (`itemName` or `ownerId`) during update -> `PERMISSION_DENIED`
12. Reversing terminal status (`'반환 완료'` -> `'보관중'`) -> `PERMISSION_DENIED`
