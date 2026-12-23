# Deployment and troubleshooting

## Before serving traffic

1. Test the complete migration sequence on a database copy. Check the [module tables](modules.md) before planning rollback.
2. Verify HTTPS, host forwarding and tenant DNS. Preserve the original host and port from your trusted proxy. Check that a tenant session cannot open the platform console.
3. Configure a shared persistent data protection key ring. Supply email delivery and provider credentials through the host. Remove bootstrap credentials from the running service.
4. Review [security limits](security.md), [tenant overrides](administration.md) and [audit retention](audit.md). Exercise recovery with a test account.
5. Sign in, access a protected resource, revoke the session from a second device and repeat the protected request. Confirm that access ends.

## Diagnose a failed request

| Symptom | First check |
|---|---|
| Options returns 404 | Confirm the tenant slug exists, is active and matches the configured parent domain |
| Options returns 403 | Verify HTTPS and compare the Origin header with the request scheme, host and port |
| Only one feature returns 404 | Check the plugin registration before building the host and compare the [route prefix](routes.md) |
| Sign-in succeeds but no session appears | Inspect the MFA outcome and verification requirement. Check which host received the cookie |
| Renewal stops extending expiry | Compare the original sign-in time with MaximumLifetime. Sign in again for a legacy session |
| A replacement email code fails | Use the latest proof for the same tenant, address and purpose. Check attempts and expiry |
| Refresh fails after a retry | A concurrent exchange may have consumed the token. Serialize refresh and sign in again if the replacement was lost |

## Recover platform access

The sample server accepts `reset-admin-password` for an existing administrator. Supply the same two bootstrap environment variables as in [setup](setup.md), run the command offline and clear both variables afterward.

```sh
dotnet run --project samples/Auth.Server -- reset-admin-password
```
