# Auth.Social

Sign in or link accounts with an external OAuth provider.

## Integration checklist

1. Follow the [host setup](../../INTEGRATION.md). Reference [Auth.Social](../../src/Auth.Social/Auth.Social.csproj) at the host's Auth version. This plugin is optional.
2. Find the host's existing registrations before adding `AddSocialLogin or AddGenericOAuth`. See [shared module setup](modules.md) for policy callbacks and [routes](routes.md) for HTTP operations. Enable only the requested features.
3. Verify the callback on the originating tenant and reject replay.

## Social login and Generic OAuth

Reference Auth.Social (`src/Auth.Social/Auth.Social.csproj`) and Auth.TwoFactor. Apply the TenantSocialAccounts and SocialSessionBinding migrations with the command above. Register after AddAuth and before building the host. Use an application-owned tenant configuration store and load secrets on the server.

```csharp
using Auth.Social;
using Auth.TwoFactor;

builder.Services.AddTwoFactor();
builder.Services.AddCredentialEmails<ApplicationEmailSender>();
builder.Services.AddSocialLogin(options =>
{
    options.ForTenant = (tenantId, slug) => slug switch
    {
        "studio" => new SocialPolicy
        {
            Callback = new Uri("https://studio.example.test/auth/callback"),
            Google = new ProviderCredentials(googleClientId, googleSecret),
            Microsoft = new ProviderCredentials(entraClientId, entraSecret),
            MicrosoftDirectoryId = directoryId
        },
        _ => null
    };
});
```

Use the existing AddTwoFactor and AddCredentialEmails registrations if already configured. MapAuth adds the social routes. Omit a provider to disable it. Microsoft requires a specific Entra directory GUID. Register the exact frontend callback as a web redirect URI with each enabled provider. The browser must use the same tenant host for the start, callback and completion requests. A same-origin proxy must forward host-only cookies and Set-Cookie headers and enforce origin checks.

## Browser protocol

| Endpoint under /api/auth | Client action |
| --- | --- |
| GET /social/providers | Display the returned provider names for the current tenant. |
| POST /social/start | Send `{"provider":"google"}` or `{"provider":"microsoft"}`. Navigate to the returned `url`. |
| POST /social/complete | On the registered callback page, take `code` and `state` from the query string, clear the URL and POST both as JSON. Stop on provider cancellation. |
| POST /social/confirm-email | When `socialVerificationRequired` is true, send the emailed `token` from the same browser. |
| POST /two-factor/verify-totp, /two-factor/verify-otp or /two-factor/verify-backup-code | When `twoFactorRequired` is true, follow the MFA protocol above. Wait for completion before requesting a JWT. |

For linking, send `link: true` from a verified session with `currentPassword` when password sign-in is available for that user. Social-only users need a recent session. Keep the original session through completion and any email challenge. The email must match. Success returns `linked: true`. Each user can have one link per provider. See [self-service accounts](services.md) for listing, provider profiles, unlinking, profile edits and confirmed account deletion.

## Policies and operations

- The authorization code flow uses S256 PKCE, a nonce and single-use SQL state bound to the tenant and browser. One pending flow per browser host is supported. Restart after five minutes. Redact callback query strings and request bodies from logs. Set a no-referrer policy on the callback page and rate-limit starts and email delivery in the host.
- The plugin validates signed OpenID Connect ID tokens and uses a hash of issuer and case-sensitive subject to identify a provider account within its tenant. Provider grants are encrypted with ASP.NET Core Data Protection. See [application and provider tokens](services.md) for consent, configuration and migration steps.
- Tenant registration policy applies to new identities. A new account needs a valid email claim. Microsoft and non-hosted Google addresses require a SocialRegistration email through ICredentialEmailSender. Verified Gmail or Google Workspace addresses can proceed directly. See [Google identity guidance](https://developers.google.com/identity/gsi/web/guides/verify-google-id-token) and [Microsoft ID token claims](https://learn.microsoft.com/en-us/entra/identity-platform/id-token-claims-reference).
- SocialPolicy.RequireMfa defaults to true and fails closed without the MFA plugin. A provider MFA claim cannot complete a local challenge. The existing trusted-device policy applies. Setting RequireMfa to false still respects tenant-wide requirements and enrolled factors.
- A disabled provider blocks its pending challenges, sessions and JWTs while disabled. Restoring the same settings can restore access to unexpired sessions. Revoke sessions explicitly when permanent invalidation is required.

## Token selection

Use [application and provider tokens](services.md) to select the right service. Use /api/auth/application-tokens/refresh for local JWT rotation. Google and Microsoft use /api/auth/social/tokens/refresh. Apply both new migrations and configure durable Data Protection keys before rollout.

## Generic OAuth

Use Auth.Social to sign in through an external OAuth 2.0 or OpenID Connect client. Apply the `GenericOAuth` SQL migration after `JwtSigningKeys` before upgrading the host. It widens provider IDs in requests, connections and audit events to 64 characters. It adds a nullable tenant setting. Existing Google and Microsoft IDs and session bindings are unchanged. Back up the database before rollout. Downgrade is blocked if any stored provider ID exceeds 16 characters.

Configure a single registry after AddAuth. Resolve credentials from the host's secret store. Keep the Data Protection keys shared across replicas for delegated grants. Register an email sender for local mailbox confirmation and Auth.TwoFactor for the default MFA policy.

```csharp
using Auth.Social;

builder.Services.AddGenericOAuth(options =>
{
    options.ForTenant = (_, slug) => slug == "studio" ? new SocialPolicy
    {
        Callback = new Uri("https://studio.example.test/auth/callback"),
        GenericOAuth =
        [
            OAuthPresets.Keycloak(new Uri("https://id.example.test/realms/studio"),
                new ProviderCredentials(clientId, clientSecret)) with
            {
                AuthorizationParameters = new Dictionary<string, string> { ["prompt"] = "select_account" }
            }
        ]
    } : null;
});
```

If you already call AddSocialLogin, populate GenericOAuth on that same SocialPolicy. Both registrations use the same services. IDs use lowercase ASCII letters, digits, hyphens and underscores. The IDs google and microsoft are reserved. Set genericOAuthEnabled to false in tenant settings to disable all generic providers. Null inherits host configuration. Removing a client or changing its configuration hash invalidates pending flows and prevents access through that binding. Increment Revision when changing mapping or transport callbacks.

### Sign in and link accounts

1. GET `/api/auth/social/providers` on the tenant host. POST `{"provider":"keycloak"}` to `/api/auth/social/start` and navigate to the returned URL. The host issues single-use state, a nonce and S256 PKCE bound to a five-minute browser cookie. Always use the registered callback. A provider-specific Callback overrides the policy default.
2. On the frontend, clear the callback URL and POST code, state and any returned iss value as issuer to `/api/auth/social/complete`. Reject duplicate fields and provider errors. FormPost uses the same completion request after a frontend form relay. Studio's /auth/form-post illustrates a 303 redirect with a fragment. Never log codes or pass them to another origin.
3. Complete socialVerificationRequired through `/api/auth/social/confirm-email` and twoFactorRequired through the returned MFA challenge. An unverified address requires local confirmation. Enable TrustVerifiedEmail only for providers authorized to attest to that mailbox. A matching address alone never links an existing user.
4. For explicit linking, send link and currentPassword on start from the verified owner's session. For invitations supply invitationToken. DisableSignUp blocks new registration. DisableImplicitSignUp requires requestSignUp on start or an invitation. Tenant registration restrictions always apply.
5. POST `{"providerId":"keycloak"}` to `/api/auth/social/logout-url` while signed in with a linked account. Save the URL, sign out locally, then navigate there for provider logout. The host can set EndSession, PostLogoutRedirect or DisableProviderLogout. Local sign-out alone does not end the provider session.

AllowIdpInitiated accepts an exact issuer hint on start from a trusted initiation page. This begins a new flow. Unsolicited callbacks cannot create a session. AllowDirectIdToken accepts idToken in place of code on completion only for a configured asymmetric OIDC client. Use the nonce and state issued by start. Direct sign-in does not create a delegated grant.

### Provider configuration

The defaults use OIDC discovery under Issuer with exact issuer matching and RS256. Pin Authorization, Token and Jwks for explicit endpoints. Discovered destinations must share the issuer origin or an entry in DiscoveryOrigins. Supply trusted HTTPS endpoints and keep redirects disabled. Discovery and signing keys are cached for five minutes. Use IdTokenAlgorithm to pin PS256, ES256 or confidential HS256, HS384 and HS512 web clients. Symmetric keys must have at least 32, 48 and 64 bytes respectively. Discovery headers also apply to same-origin signing keys. FetchUserInfo requires the profile subject to match the signed sub.

For plain OAuth, set OpenIdConnect to false and configure Authorization, Token and UserInfo or GetUserInfo. The default mapper uses id before sub, including numeric IDs. Override MapProfile for a stable account subject and custom claims. Generic connections are scoped by tenant, provider ID, issuer, client ID and subject. Changing identity mapping can require relinking.

Use Scopes, AuthorizationParameters, BasicAuthentication, TokenParameters, DiscoveryHeaders and TokenHeaders for provider-specific requests. Headers are restricted to custom X- names and exclude X-Forwarded- names. Protected authorization fields cannot be overridden. Exchange receives a prepared HTTP request for code redemption and refresh. Its response must use standard token fields. AccessTokenLifetime supplies a fallback when expires_in is absent. Keep credentials out of request logs and browser responses. IProviderTokenService and ILinkedAccounts use the same tenant and owner checks as built-in providers.

OAuthPresets includes Auth0, Gumroad, HubSpot, Keycloak, Line, MicrosoftEntraId, Okta, Patreon, Slack and Yandex. HubSpot requires a host-supplied token inspection callback so sensitive URLs stay out of the shared HTTP pipeline. Entra uses a single directory GUID. LINE web clients need a channel secret of at least 32 bytes. Check the provider's current consent and redirect settings before deployment.
