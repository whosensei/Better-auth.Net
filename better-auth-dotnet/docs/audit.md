# Authentication history

Install all library packages at the same version. Apply SQL Server migrations through `LinkedAccountIds` before deploying the new code. `AuthenticationHistory` creates the indexed `auth.AuditEvents` table and `AuditDetails` adds change summaries and the session issuance flag. Existing sessions have no retroactive login event.

`AddAuth` registers capture and `IAuditService`. A live platform session is mandatory to read history. Only trusted platform administrators can omit the tenant filter and search across tenants. A supplied slug resolves to the tenant ID, including suspended workspaces. A missing or invalid workspace never falls back to platform-wide history.

```csharp
var result = await audit.SearchAsync(
    new AuditQuery(Tenant: "northwind", Days: 30, UserId: userId,
        SessionsOnly: true), cancellationToken);
```

`MapAuthPlatform` exposes POST `/api/platform/audit/search` on the admin host. The JSON body accepts tenant, days (1–90), search, outcome, userId, sessionsOnly and before. Results are ordered by descending event ID. Pass next as before to retrieve up to 25 older rows. Counts reflect the entire current filter and can change as new events arrive. Search accepts action substrings or exact workspace, provider, IP, error code, trace or GUID. The dashboard exports the displayed page as JSON.

## Interpretation

- Login history includes every newly issued tenant or platform session, including registration and MFA completion. A challenge, verification request or social redirect is Pending. Failed includes rejections, cancellation and service errors. Limited indicates status 429. A successful password reset request does not establish that an account exists or that mail was delivered.
- The action records the requested operation. Read its outcome before inferring a change. Settings and policy updates record changed boolean and integer values. Session revocation reports the affected count. History searches themselves are logged. A trace ID identifies the current trace or a generated operation identifier. It does not span independent browser redirects.
- AdminId identifies a verified platform actor. UserId identifies the affected account when resolved, including the target of a failed sign-in. ResourceId can identify a session, invitation or target administrator. Unknown accounts may have no identifier. An address is the peer seen by the host. The local Next.js proxy supplies a loopback peer.
- Offline administrator creation and password replacement write within the SQL transaction. Other operations append after the handler returns. A crash or insert failure can leave a gap. Monitor critical audit insert errors. Unbound native authorization failures go to host warnings without requiring a database. Middleware rejections, invalid HTTP binding, application-owned business routes and direct database edits are outside the service log.
- The runtime API provides no edit or delete endpoint. Restrict database access separately. For production use a separate migration identity, limit the runtime principal to SELECT and INSERT on the audit table, protect exports and configure retention and archival according to your data policy. No automatic purge or tamper-evident archive is enabled. The 90-day search window does not delete data. History includes IP addresses and account identifiers. Avoid sensitive EF parameter logging.
- Social operations include `social.link-start`, `social.link`, `social.accounts`, `social.account-info` and `social.unlink`. The local account ID identifies a selected connection. Unlinking rotates the credential version and invalidates sessions in one transaction.
- `profile.update` records changed field names. `account.deletion-request` records the outcome of requesting a code. `account.delete` records the confirmation outcome. History retains the tenant and user IDs after deletion. Profile values, passwords and codes are excluded. Apply a retention policy to audit data independently.

## Administrative user actions

Use the workspace, administrator and user IDs to correlate a management request. The directory records user.list and user.read. Edits record field names. Password changes record user.set-password without the supplied secret. Suspension logs the deadline or indefinite status and the revocation count. The reason remains on the user record during the suspension.

Single-session revocation records user.session.revoke with the selected session ID. Delegated access records user.impersonate, impersonation.read and impersonation.stop with the original administrator, effective user and delegated session ID on successful resolution. An impersonation.read event records identity resolution. The application owns the outcome of its subsequent business operation and should record that separately. Audit records survive user deletion.
