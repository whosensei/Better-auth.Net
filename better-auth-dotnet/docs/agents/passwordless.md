# Auth.Passwordless

Deliver email codes, magic links or phone verification.

## Integration checklist

1. Follow the [host setup](../../INTEGRATION.md). Reference [Auth.Passwordless](../../src/Auth.Passwordless/Auth.Passwordless.csproj) at the host's Auth version. This plugin is optional.
2. Find the host's existing registrations before adding `AddPasswordless or AddPhoneNumber`. See [shared module setup](modules.md) for policy callbacks and [routes](routes.md) for HTTP operations. Enable only the requested features.
3. Use a disposable sender and confirm that a consumed code cannot be reused.

## Phone, email codes and magic links

Register [Auth.Passwordless](modules.md) and configure delivery first. Paths below start at `/api/auth`.


SendAsync accepts sign-in, magic-link, email-verification, forget-password or change-email. The sender receives CredentialEmail with purpose, recipient, expiry, token and an HTTPS Link for magic links. Set LinkPage to a trusted tenant-specific HTTPS application page. Disable MagicLinks for hosts without that page. Read email and code from the URL fragment, remove it from history, show the destination account, then submit only on confirmation. Avoid third-party scripts on that page. The local HTTP demo enables email OTP and keys and uses its local test inbox.

| POST | Body |
|---|---|
| /sign-in/magic-link | email |
| /magic-link/verify or /sign-in/email-otp | email, code, optional name for registration |
| /email-otp/send-verification-otp | email, type, currentPassword when required |
| /email-otp/request-password-reset | email |
| /email-otp/request-email-change | new address as email, currentPassword when required |
| /email-otp/verify-email or /email-otp/change-email | email, code |
| /email-otp/reset-password | email, code, newPassword |

Numeric defaults are six digits, five minutes, three attempts and a 30-second resend interval. Resend after cooldown replaces the prior code. Proof consumption commits before the account operation so a later failure requires a fresh proof. Registration checks tenant policy and pending invitations. Existing unverified password accounts must verify before passwordless sign-in. Inspect SignInOutcome.TwoFactorRequired before assuming a session exists.

## Try an email code

Use the [browser helper](client.md) on the same tenant throughout. Preserve leading zeros by reading the code as text.

```js
await auth('email-otp/send-verification-otp', { email, type: 'sign-in' });
// After the recipient enters the code
const outcome = await auth('sign-in/email-otp', { email, code, name });
if (!outcome?.twoFactorRequired) await auth('get-session');
```

## Phone authentication

Apply `VerifiedPhoneNumbers` before starting the host. It adds a nullable `auth.Users.PhoneNumber` and a unique filtered index per tenant. Existing accounts have no phone login. Only verified numbers are stored, so clearing a number also clears `PhoneNumberVerified`. SCIM contact numbers and identity provider claims do not grant phone access.

Reference Auth.Passwordless and register phone support independently of AddPasswordless. Supply your own SMS transport. The following example assumes an application service named `sms` that accepts a PhoneMessage and a cancellation token.

```csharp
using Auth.Passwordless;

services.AddPhoneNumber(options =>
{
    options.ForTenant = (_, slug) => slug == "studio"
        ? new PhoneNumberPolicy(SignUpOnVerification: true)
        : null;
    options.SendOtp = (message, ct) => sms.SendAsync(message, ct);
});
```

Await delivery or durable queue acceptance. Never log the message or return codes to the browser. The default generates six digits with a five-minute lifetime, three attempts and a 30-second resend interval. Configure Auth.Security for client and destination limits. Codes use Data Protection and the tenant's SQL proof store. A resend after cooldown replaces the previous code. Verification and password recovery use separate purposes. Successful consumption commits before account writes. Request a fresh code if a later operation fails.

Resolve `IPhoneNumberService` from a tenant-bound scope or use these JSON POST paths under `/api/auth`. Use an international number with a leading plus and ASCII digits. Preserve leading zeros in codes.

| Path | Body and result |
|---|---|
| `/phone-number/send-otp` | `phoneNumber` requests verification |
| `/phone-number/verify` | `phoneNumber`, `code`, optional `name` for registration. Check `twoFactorRequired` before assuming sign-in completed. Set `disableSession` to verify without signing in |
| `/sign-in/phone-number` | `phoneNumber`, `password` use the local password policy |
| `/phone-number/request-password-reset` | `phoneNumber` returns the same acknowledgment for unknown numbers |
| `/phone-number/reset-password` | `phoneNumber`, `otp`, `newPassword` set or replace a password and revoke sessions |
| `/phone-number/remove` | Send `currentPassword` when applicable. A verified email is required to release the number |

The session principal reports `amr` as `sms` for a phone code and `pwd` for a phone password. Completed multi-factor sign-in reports `mfa`.

To link or replace a number, send a code to the new number and verify with `updatePhoneNumber: true` in the owner's cookie session. Supply `currentPassword` for local password accounts. Otherwise use a primary provider session less than ten minutes old. Linking and removal revoke the account's sessions. A number belonging to another user cannot be transferred. The server-only `ConsumeOtpAsync` spends a verification code without creating a user or session.

Registration defaults to off. Enabling it still respects tenant registration, invitation, email verification, MFA and provisioning policy. The default temporary mailbox is a random address under phone.invalid and remains unverified. To add a mailbox, set a password using phone recovery, sign in and complete the normal change-email flow. A deployment requiring verified email should link numbers from eligible existing accounts.

For additional registration fields, set `RegistrationFields = ["lastName"]` on the tenant's phone policy. Send `additionalFields` as a JSON object of strings on verification. The service rejects unknown field names, more than 32 entries, keys over 256 characters and values over 1,024 characters. On creation, the provisioning hook receives the fields in `ProvisioningRequest.Attributes`. Treat all values as untrusted profile data. Validate required fields in `BeforeCreateAsync` and save approved values in host tables in `BeforeCommitAsync`. Existing users' profiles are unchanged.

Use `Validate` to narrow accepted numbers. With `VerifyOtp` configured, `SendOtp` receives a random challenge reference in `Code`. Bind it to the provider's verification transaction, tenant, destination and purpose. The provider sends its own numeric code. Verify the submitted code against that transaction. The local attempt limit and single-use check still apply. `OnVerified` and `OnPasswordReset` are best-effort notifications. Use provisioning hooks for transactional registration decisions.
