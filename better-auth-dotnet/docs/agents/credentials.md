# Passwords and email

Run the CredentialLifecycle migration before deploying the updated library. Existing rows start with unverified email and matching credential versions. Enabling required verification also gates previously issued sessions. Users can request a verification code when signed out.

Import `Auth.Core.Credentials` for the delivery contracts. Register an implementation of ICredentialEmailSender (`src/Auth.Core/Credentials/ICredentialEmailSender.cs`) after AddAuth and before building the host. The provider receives the tenant ID, slug, recipient, purpose, single-use token and expiration. Queue delivery to the supplied recipient. Select sender settings from the tenant identity. Treat the token as a secret.

```csharp
using Auth.AspNetCore;
using Auth.Core.Credentials;

builder.Services.AddCredentialEmails<ApplicationEmailSender>(options =>
{
    options.ForTenant = (tenantId, slug) => new CredentialPolicy(RequireVerifiedEmail: slug == "finance")
    {
        ResetLifetime = TimeSpan.FromMinutes(30),
        VerificationLifetime = TimeSpan.FromHours(1)
    };
});
```

## Submit a credential request

All operations use POST under /api/auth on the tenant host. Email operations are opt-in. Password change works with AddAuth alone. The default verification policy is optional. With required verification, public registration returns verificationRequired and sends a code without starting a session. After confirmation the user signs in. Platform-provisioned users can request a code directly.

| Path | JSON fields | Effect |
|---|---|---|
| /send-verification-email | email | Send or replace a verification code |
| /verify-email | token | Verify the current address |
| /request-password-reset | email | Request recovery with the same public response for known and unknown addresses |
| /reset-password | token, newPassword | Set a new password |
| /change-password | currentPassword, newPassword | Authenticated password change |
| /change-email | currentPassword, newEmail | Authenticate the current session and send confirmation to the proposed address |
| /confirm-email-change | token | Set and verify the new address if it is still available |

Each code is bound to the tenant, user, credential version and purpose. SQL Server stores the hash. Reissue replaces the code for that purpose. Successful password changes, resets and confirmed address switches revoke all sessions and invalidate outstanding codes for that tenant user. A failed confirmation leaves the current address in place.

The POST confirmation contracts differ from upstream redirect flows. The sender is called inline. Delivery failure for public requests uses the same response as other requests and the user can retry. Host applications supply delivery infrastructure and throttling.

## Self-service accounts

Apply migration `20261213120000_ProfileImage` before starting the host. It adds nullable `auth.Users.Image`. Preview 7 removes the names-only list and moves the detailed list to `ILinkedAccounts`. Pass the returned local account ID to unlink. There are no compatibility aliases.

| Native method | Tenant route under /api/auth | Input |
|---|---|---|
| IAccountService.UpdateProfileAsync | POST /update-user | `{"name":"Lee","image":"https://example.org/lee.png"}` |
| IAccountService.RequestDeletionAsync | POST /delete-user | `{"currentPassword":"…"}` or `{}` for social-only sign-in |
| IAccountService.ConfirmDeletionAsync | POST /delete-user/confirm | `{"token":"…"}` |
| ILinkedAccounts.ListAsync | GET /social/accounts | Returns accountId, providerId, linkedAt and scopes |
| ILinkedAccounts.GetInfoAsync | POST /social/account-info | `{"accountId":"…"}` or providerId |
| ILinkedAccounts.UnlinkAsync | POST /social/unlink | `{"accountId":"…","currentPassword":"…"}` |

Profile updates only touch supplied fields. An explicit null image removes it. The host controls rendering. The library stores an HTTPS URL and never downloads it. UserInfo uses the existing provider access and refresh path, calls the fixed provider endpoint and verifies the subject. It returns selected profile fields without modifying the local account.

Link, unlink and deletion requests require a verified mailbox and password confirmation when enabled for the account. Otherwise use a social session under ten minutes old. When linking, a non-authoritative provider email requires an additional mailbox code from the original browser. Unlinking requires another enabled method and signs out every session.

Self-deletion defaults off. Register credential email delivery and configure the tenant predicate in the host. The following example enables it for every tenant.

```csharp
services.Configure<AccountOptions>(options => options.AllowDeletion = (_, _) => true);
```

Use the emailed code in a signed-in owner session. The code uses the tenant password-reset lifetime. Resending replaces it. Credential rotation invalidates it. The SQL transaction consumes the proof and deletes the user with cascading sessions, credentials, two-factor state and social grants. The host owns business data and audit retention. Deleting a link or user does not revoke upstream consent.

## Username sign-in

Apply the Usernames and TransientSessionCookies migrations, then register the optional service.

```csharp
builder.Services.AddUsername(slug => slug == "studio"
    ? new UsernameOptions { ImmutableUsername = true }
    : null);
```

POST an optional username and displayUsername with /api/auth/sign-up/email. The default identifier is 3–30 ASCII letters, digits, dots or underscores. The login key is lowercase and the original spelling is preserved for display. POST username to /api/auth/is-username-available to check availability. The database reserves the name only when registration or a profile edit commits.

POST username and password to /api/auth/sign-in/username. Use rememberMe false for browser-only cookies. An optional callbackURL must be a local path. Complete any MFA challenge before navigation. Both login methods share password lockouts and verification policy. Include the new endpoint in custom CAPTCHA policies.

Use /api/auth/update-user to edit either field. Immutability allows the first assignment and display changes. Native callers use IUsernameService.SignInAsync and IsUsernameAvailableAsync. Use the account ID for permissions.
