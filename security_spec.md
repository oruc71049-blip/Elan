# ELANZA Security Specification (Phase 0)

## 1. Data Invariants
1. **Default Deny**: Any path not explicitly matched is denied for both read and write.
2. **PII Isolation**: `users/{userId}` (email, phone, balance, role) is strictly readable only by `userId == request.auth.uid` or verified admins/moderators. Public seller cards read `publicProfiles/{userId}` (no PII). Ad phone numbers live in `ads/{adId}/contact/info` (`allow list: if false`) and are fetched only on explicit click.
3. **No Self-Assigned Roles or Balance**: On user creation, `role` MUST be `'user'`, `isBlocked == false`, `isVerified == false`, `balance == 0`. Users may never update `role`, `isBlocked`, `isVerified`, `balance`, or `email`.
4. **Bootstrapped Admin Verification**: Admin email `oruc71049@gmail.com` is accepted ONLY when `request.auth.token.email_verified == true`.
5. **Ad Integrity**: Users cannot set `isVip: true`, `isPremium: true`, arbitrary `viewsCount`, or self-approve a `rejected` or `pending` ad.
6. **Atomic Favorite Count**: Updating `ads/{adId}.favoritesCount` requires `existsAfter` / `!existsAfter` on `favorites/{uid}_{adId}` in the same batch.
7. **Anti-Fake Reviews**: One review per reviewer per seller (`reviewId == reviewerId + '_' + targetUserId`), `reviewerId != targetUserId`, `targetUserId` must exist in `publicProfiles`.
8. **Chat Master Gate**: `conversations/{id}/messages/{msgId}` checks parent conversation `participants` membership via `get()`.
9. **Immutable Audit Logs**: `adminLogs` allows admin `create` and `read` only; `update` and `delete` are permanently denied.
10. **Temporal Integrity**: `createdAt == request.time` on create; `updatedAt == request.time` on update; `createdAt` is immutable.
11. **Path Variable Hardening**: Every single-doc `get`, `create`, `update`, `delete` validates `isValidId(id)` (`^[a-zA-Z0-9_\-]+$`, `<= 128` chars).
12. **Secure List Queries**: Public `ads` list queries strictly require `resource.data.status == 'active'` (unless owner querying own ads or admin). `favorites`, `notifications`, `payments`, `reports`, and `conversations` strictly scope `allow list` to `request.auth.uid`.

## 2. The "Dirty Dozen" Adversarial Payloads
1. **Self-Admin Escalation**: `POST /users/attacker` with `role: "admin"`, `balance: 99999` -> `PERMISSION_DENIED`.
2. **Email Spoofing**: Auth token `{ email: "oruc71049@gmail.com", email_verified: false }` reading `/adminLogs` -> `PERMISSION_DENIED`.
3. **PII Cross-Read**: Authenticated `userB` calling `get(/users/userA)` -> `PERMISSION_DENIED`.
4. **Contact Scraping**: Calling `list(/ads/ad1/contact)` -> `PERMISSION_DENIED`.
5. **Shadow Ghost Field**: Creating `/ads/ad1` with extra key `isSuperAdmin: true` -> `PERMISSION_DENIED`.
6. **Self-VIP Injection**: Owner updating `/ads/ad1` with `{ isVip: true }` -> `PERMISSION_DENIED`.
7. **Owner Spoofing**: `userA` creating `/ads/ad1` with `ownerId: "userB"` -> `PERMISSION_DENIED`.
8. **Self-Review**: `userA` creating `/reviews/userA_userA` with `targetUserId: "userA"` -> `PERMISSION_DENIED`.
9. **Fake Favorite Inflation**: Updating `/ads/ad1` `favoritesCount: +1` without creating `/favorites/uid_ad1` -> `PERMISSION_DENIED`.
10. **Chat Eavesdropping**: `userC` reading `/conversations/c1/messages/m1` where participants are `["userA", "userB"]` -> `PERMISSION_DENIED`.
11. **ID Poisoning**: Creating `/ads/${'a'.repeat(200)}` -> `PERMISSION_DENIED`.
12. **Audit Log Tampering**: Even admin calling `delete(/adminLogs/log1)` -> `PERMISSION_DENIED`.
