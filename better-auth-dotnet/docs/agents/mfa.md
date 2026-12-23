# Auth.TwoFactor

Require a second factor during tenant sign-in.

## Integration checklist

1. Follow the [host setup](../../INTEGRATION.md). Reference [Auth.TwoFactor](../../src/Auth.TwoFactor/Auth.TwoFactor.csproj) at the host's Auth version. This plugin is optional.
2. Find the host's existing registrations before adding `AddTwoFactor`. See [shared module setup](modules.md) for policy callbacks and [routes](routes.md) for HTTP operations. Enable only the requested features.
3. Confirm that a pending challenge cannot open a protected route. Complete it and retry.

## Two-step verification

Reference Auth.TwoFactor (`src/Auth.TwoFactor/Auth.TwoFactor.csproj`) from the host, apply the TenantTwoFactor migration using the migration command in [host setup](../../INTEGRATION.md) and register the plugin after AddAuth. MapAuth includes its routes automatically. The plugin covers tenant password and social sign-in. Platform administrator authentication is separate.

```csharp
using Auth.TwoFactor;

builder.Services.AddTwoFactor(options =>
{
    options.Issuer = "Studio";
    options.ForTenant = (tenantId, slug) => new TwoFactorPolicy
    {
        Required = slug is "finance" or "mail",
        AllowTotp = slug != "mail",
        AllowEmail = slug is "studio" or "mail",
        AllowRecoveryCodes = slug != "finance",
        DeviceLifetime = slug == "studio" ? TimeSpan.FromDays(7) : TimeSpan.Zero
    };
});
```

Resolve policy from the validated tenant ID or slug. The defaults enable optional authenticator enrollment and recovery codes. Email OTP and device trust are opt-in. A required tenant must allow at least one primary method. Register AddCredentialEmails with a sender that handles CredentialPurpose.TwoFactor and VerifyEmail before enabling email. An email-only required tenant verifies the mailbox before starting enrollment.

| Tenant in the example | Sign-in options |
| --- | --- |
| finance | Required authenticator app without recovery codes or device trust |
| mail | Required email OTP for a verified address, plus recovery codes |
| studio | Optional enrollment. An enrolled authenticator and verified address allow either proof, plus recovery codes |

## Client flow

All routes below are relative to /api/auth on the tenant host. Send JSON for POST requests.

1. For optional setup, GET /two-factor/methods with an active session. Display the returned setup methods. POST `currentPassword` and `method` (totp or otp) to /two-factor/enable. Required enrollment can also begin during sign-in.
2. Check registration and sign-in for `verificationRequired` or `EMAIL_NOT_VERIFIED` before MFA. Complete email verification and sign in again. A `twoFactorRequired` response contains `operation`, `challenge`, `expiresAt`, `method`, `twoFactorMethods`, `canRecover` and `canTrustDevice`. A pending challenge grants no session or JWT.
3. Present only the methods in `twoFactorMethods`. A `totp` enrollment displays the PNG data URI in `qrCode` or manual `secret`. Never log or persist these in the browser. A later sign-in offers TOTP only after the user confirmed the authenticator. Email is available to verified accounts when permitted and configured.
4. When both methods are offered, selecting `otp` calls POST /two-factor/send-otp with `{"challenge":"..."}`. If the initial `method` is `email`, a code was already sent. Resending replaces the previous code after a 30-second cooldown. Switching methods preserves the original deadline, failed attempt count and challenge.
5. POST `challenge`, `code` and optional `trustDevice` to /two-factor/verify-totp or /two-factor/verify-otp. Use /two-factor/verify-backup-code when `canRecover` is true. Use `totpDigits` and `emailDigits` to size the inputs. Enrollment returns recovery codes when enabled. Completing enrollment by email discards any unconfirmed QR secret.
6. To remove optional MFA, POST `currentPassword` to /two-factor/disable and complete the challenge. Factor changes invalidate earlier sessions and device trust. A required tenant refuses removal.
7. POST /two-factor/forget-devices with a session to revoke remembered devices for the tenant account. Only an authenticator or email sign-in proof can establish trust. Normal sign-out retains trust. A trusted device still requires primary authentication.
8. See [two-factor management](services.md) for QR retrieval, replacement codes and re-verification.

See the MFA standards review (`../docs/mfa-standards.md`) for assurance limits, policy changes and test evidence.

Only the newest challenge for a tenant account can complete. By default challenges expire after five minutes and five failed proofs across challenges lock verification for ten minutes. Authenticator codes use 30-second steps with one adjacent step allowed in either direction. After a successful proof, wait for a new code before signing in again.

Persist and protect the ASP.NET Core Data Protection key ring. Replicas of the same application must share keys and application name. Losing keys makes encrypted authenticator secrets unreadable. Keep old keys available through rotations. Use HTTPS and prevent caching of enrollment responses.

## Two-factor management

Apply the FactorManagement migration first. It cancels pending challenges. Use a tenant cookie session for management. Pass `new FactorConfirmation(currentPassword)` for both provisioning and code replacement. With AllowPasswordless enabled, verified social-only users can omit the password during the first ten minutes of a social session. Accounts with a password must confirm it.

| ITwoFactorService | POST under /api/auth/two-factor | Result |
| --- | --- | --- |
| GetTotpUriAsync | get-totp-uri with currentPassword | totpUri and qrCode for the existing secret |
| GenerateBackupCodesAsync | generate-backup-codes with currentPassword | recoveryCodes replacing every previous code |
| BeginVerificationAsync | challenge without a body | A challenge for the current session |
| VerifyAsync | verify-totp, verify-otp or verify-backup-code with challenge and code | Completes the selected proof. Re-verification keeps the same session |

Use GET methods to check hasAuthenticator, canGenerateBackupCodes and allowPasswordless. The route selects the proof type. Direct callers supply Method as totp, otp or recovery. A backup sign-in proof with disableSession set to true consumes the code without issuing a session. Do not request device trust with that option. Keep sensitive actions on the server and check the result there.

Resolve ITwoFactorServerService only in trusted code. GenerateTotpAsync accepts a TotpSecret containing a Base32 key. ViewBackupCodesAsync takes FactorConfirmation for the current owner. Hash-only sets created before migration remain usable but cannot be displayed. Replace them on REGENERATE_BACKUP_CODES. Keep the Data Protection key ring durable and shared between replicas. Exclude secrets, QR images, provisioning URIs and codes from logs and caches.
