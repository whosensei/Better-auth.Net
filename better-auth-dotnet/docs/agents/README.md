# Auth .NET plugin guides

Start with [host integration](../../INTEGRATION.md). Choose a plugin by responsibility. Each guide includes registration, behavior and a verification task. Source paths in examples start at the library root. Edit the Mintlify sources and docs/export-guides.py to update these exports.

- [Auth.Enterprise](enterprise.md) — Connect a tenant to an approved OIDC or SAML identity provider.

- [Auth.GuestAccess](guest-access.md) — Allow temporary tenant visitors to use selected public forms.

- [Auth.Jwt](jwt.md) — Issue application tokens for an API that validates issuer and audience.

- [Auth.ApiKeys](keys.md) — Issue scoped API credentials with quotas and expiration.

- [Auth.TwoFactor](mfa.md) — Require a second factor during tenant sign-in.

- [Auth.Passwordless](passwordless.md) — Deliver email codes, magic links or phone verification.

- [Auth.Permissions](permissions.md) — Authorize a tenant user for a service action.

- [Auth.Redis](redis.md) — Share counters or cache selected reads across replicas. SQL still validates sessions.

- [Auth.Scim](scim.md) — Provision directory users, group memberships and lifecycle changes.

- [Auth.Security](security.md) — Limit attempts and enforce password policies.

- [Auth.Social](social.md) — Sign in or link accounts with an external OAuth provider.
