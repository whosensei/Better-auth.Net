# Settings and defaults

Use the registration example in each section to connect its policy to the host. The declarations below show constructor parameters and public properties. An initializer such as `new()` selects the default policy. A callback runs in application code and cannot be supplied as a JSON value.

## Host inputs

| Input | Used by |
|---|---|
| `ConnectionStrings__Auth` | SQL Server connection used by the sample and migrations |
| `Auth__Domain` | Parent DNS name without scheme or port |
| `Bootstrap__Email`, `Bootstrap__Password` | Offline platform commands |
| `Security` | Sample host security configuration |
| `Permissions` | Sample group configuration keyed by tenant ID |
| `Auth__SigningKey` | Optional JWT example, read explicitly by the host |

Read the current stored settings before replacing them. See [the platform example](administration.md) for the complete JSON payload and [policy updates](services.md) for scoped changes.

## Accounts

[Usage and configuration](credentials.md)

### AccountOptions

```csharp
AccountOptions
// Whether the tenant allows confirmed self-deletion.
Func<Guid, string, bool> AllowDeletion { get; set; } = (_, _) => false;
```

### ExternalUserOptions

```csharp
ExternalUserOptions
// Register additional stable subtype identifiers through services.Configure.
ISet<string> Types { get; } = new HashSet<string>(StringComparer.Ordinal) { "supplier", "invited" };
```

### CredentialOptions

```csharp
CredentialOptions
// Defaults to optional verification, a 30-minute reset and one-hour verification.
Func<Guid, string, CredentialPolicy> ForTenant { get; set; } = (_, _) => new();
```

### CredentialPolicy

```csharp
CredentialPolicy(bool RequireVerifiedEmail = false)
// Validity window for password reset codes.
TimeSpan ResetLifetime { get; init; } = TimeSpan.FromMinutes(30);
// Validity window for verification and change-of-address codes.
TimeSpan VerificationLifetime { get; init; } = TimeSpan.FromHours(1);
```

## Session expiration

[Usage and configuration](sessions.md)

### TenantSessionOptions

```csharp
TenantSessionOptions
// Configure lifetime and renewal limits independently per tenant.
Func<Guid, string, SessionPolicy> ForTenant { get; set; } = (_, _) => new();
```

### SessionPolicy

```csharp
SessionPolicy
// Initial validity and the maximum interval granted by a renewal.
TimeSpan Lifetime { get; init; } = TimeSpan.FromDays(7);
// Hard limit since sign-in, including all renewals.
TimeSpan MaximumLifetime { get; init; } = TimeSpan.FromDays(30);
// Maximum lifetime of a signed access token.
TimeSpan AccessTokenLifetime { get; init; } = TimeSpan.FromMinutes(15);
```

## Tenant overrides

[Usage and configuration](administration.md)

### TenantSettingsRequest

```csharp
TenantSettingsRequest(string RegistrationMode, bool? AllowPassword,
    bool? GoogleEnabled = null, bool? MicrosoftEnabled = null, bool? RequireMfa = null,
    bool? AllowTotp = null, bool? AllowEmailOtp = null, TenantPasswordPolicy? PasswordPolicy = null,
    RateLimitPolicy? RateLimits = null, SessionLimits? Sessions = null, FactorPolicy? Factors = null,
    PasswordScreening? Screening = null, bool? GenericOAuthEnabled = null)
```

### PolicyUpdate

```csharp
PolicyUpdate(TenantPasswordPolicy? PasswordPolicy = null, RateLimitPolicy? RateLimits = null,
    SessionLimits? Sessions = null, FactorPolicy? Factors = null, PasswordScreening? Screening = null)
```

### TenantPasswordPolicy

```csharp
TenantPasswordPolicy(int? PasswordLifetimeSeconds, int FailureLimit,
    int FailureWindowMinutes, int LockDurationMinutes)
```

### RateLimitPolicy

```csharp
RateLimitPolicy(int? RequestLimit = null, int? SensitiveRequestLimit = null,
    int? DeliveryLimit = null, int? RequestWindowSeconds = null)
```

### FactorPolicy

```csharp
FactorPolicy(int? TrustedDeviceMinutes = null, bool? AllowRecoveryCodes = null)
```

## Abuse protection

[Usage and configuration](security.md)

### SecurityOptions

```csharp
SecurityOptions
// Resolve a policy from a verified tenant ID and slug.
Func<Guid, string, SecurityPolicy> ForTenant { get; set; } = (_, _) => new();
// Independent policy for platform sign-in and administrative bootstrap.
SecurityPolicy Platform { get; set; } = new();
```

### SecurityPolicy

```csharp
SecurityPolicy
// All authentication requests from one client address per window.
int RequestLimit { get; init; } = 300;
// Per-route limit for sensitive operations from one client address.
int SensitiveRequestLimit { get; init; } = 30;
// Password reset and mailbox verification requests per destination and route.
int DeliveryLimit { get; init; } = 3;
// Period for request and delivery limits.
TimeSpan RequestWindow { get; init; } = TimeSpan.FromMinutes(1);
// Maximum password age. Null disables expiration.
TimeSpan? PasswordLifetime { get; init; }
// Unsuccessful password checks before blocking further attempts.
int FailureLimit { get; init; } = 5;
// Interval over which to count failed password checks.
TimeSpan FailureWindow { get; init; } = TimeSpan.FromMinutes(10);
// How long to block password attempts after reaching the limit.
TimeSpan LockDuration { get; init; } = TimeSpan.FromMinutes(15);
// Also check new passwords against the Pwned Passwords range API. Fail closed if unavailable.
bool CheckPwnedPasswords { get; init; }
// Additional SHA-256 digests of UTF-8 passwords, as uppercase hexadecimal strings.
IReadOnlySet<string> BlockedPasswordHashes { get; init; } = new HashSet<string>();
```

## Second factors

[Usage and configuration](mfa.md)

### TwoFactorOptions

```csharp
TwoFactorOptions
// Application name displayed by authenticator apps together with the tenant slug.
string Issuer { get; set; } = "Auth";
// Resolve settings for a tenant after the host name has been validated.
Func<Guid, string, TwoFactorPolicy> ForTenant { get; set; } = (_, _) => new();
```

### TwoFactorPolicy

```csharp
TwoFactorPolicy
// Require enrollment before granting any tenant session.
bool Required { get; init; }
// Allow authenticator enrollment and time-based codes.
bool AllowTotp { get; init; } = true;
// Issue and accept single-use recovery codes.
bool AllowRecoveryCodes { get; init; } = true;
// Offer email codes to verified addresses when a sender is configured.
bool AllowEmail { get; init; }
// Use zero to disable remembered devices.
TimeSpan DeviceLifetime { get; init; } = TimeSpan.Zero;
// Time available to complete enrollment or sign-in.
TimeSpan ChallengeLifetime { get; init; } = TimeSpan.FromMinutes(5);
// Enforce lockout across challenges in addition to the per-challenge limit.
bool AccountLockoutEnabled { get; init; } = true;
// Failed proofs across challenges before the account is temporarily locked.
int AttemptLimit { get; init; } = 5;
// Delay after the failed attempt limit is reached.
TimeSpan LockDuration { get; init; } = TimeSpan.FromMinutes(10);
// Permit management by a recent verified social-only session.
bool AllowPasswordless { get; init; }
// Maximum failed proofs on one challenge, independent of account lockout.
int ChallengeAttemptLimit { get; init; } = 5;
// Number of single-use codes issued together.
int RecoveryCodeCount { get; init; } = 8;
// Length of an emailed numeric code.
int EmailDigits { get; init; } = 6;
// Maximum email code age, always capped at challenge expiry.
TimeSpan EmailLifetime { get; init; } = TimeSpan.FromMinutes(3);
// Authenticator code length.
int TotpDigits { get; init; } = 6;
// Authenticator time step in seconds.
int TotpPeriod { get; init; } = 30;
// Authenticator HMAC algorithm, SHA1, SHA256 or SHA512.
string TotpAlgorithm { get; init; } = "SHA1";
```

## Social providers

[Usage and configuration](social.md)

### SocialOptions

```csharp
SocialOptions
// Return null to disable social sign-in for this tenant.
Func<Guid, string, SocialPolicy?> ForTenant { get; set; } = (_, _) => null;
```

### SocialPolicy

```csharp
SocialPolicy
// Registered frontend callback URI, including its path.
required Uri Callback { get; init; }
// Google OAuth web application credentials.
ProviderCredentials? Google { get; init; }
// Microsoft Entra application credentials.
ProviderCredentials? Microsoft { get; init; }
// Only this Entra directory may issue Microsoft identities.
Guid MicrosoftDirectoryId { get; init; }
// Enforce local MFA even when tenant-wide enrollment is optional.
bool RequireMfa { get; init; } = true;
```

### ProviderCredentials

```csharp
ProviderCredentials(string clientId, string clientSecret)
// Additional OAuth scopes approved by the host.
IReadOnlyList<string> Scopes { get; init; } = [];
// Request Google offline access so the provider can issue a refresh token.
bool RequestOfflineAccess { get; init; }
```

## Access groups

[Usage and configuration](permissions.md)

### GroupPermissionOptions

```csharp
GroupPermissionOptions
// Groups within each tenant. Memberships are indexed by user ID.
Dictionary<Guid, List<PermissionGroup>> Tenants { get; set; } = [];
```

### PermissionGroup

```csharp
PermissionGroup
// Members and their authorized external resource owners. Org users use an empty array.
Dictionary<Guid, string[]> Members { get; set; } = [];
// Numeric actions granted by this group for each service.
Dictionary<string, int[]> Services { get; set; } = [];
```

## Email proofs

[Usage and configuration](passwordless.md)

### PasswordlessOptions

```csharp
PasswordlessOptions
// Trusted application page for fragment-based magic links.
Func<Guid,string,Uri?> LinkPage { get; set; } = (_,_) => null;
// Return null to disable passwordless operations for this tenant.
Func<Guid, string, PasswordlessPolicy?> ForTenant { get; set; } = (_, _) => new();
```

### PasswordlessPolicy

```csharp
PasswordlessPolicy(bool MagicLinks = true, bool EmailOtp = true, bool AllowSignUp = true,
    int Digits = 6, int LifetimeSeconds = 300, int Attempts = 3, int ResendSeconds = 30, bool RequireMfa = false)
```

## Key grants

[Usage and configuration](keys.md)

### ApiKeyOptions

```csharp
ApiKeyOptions
// Return null to disable keys.
Func<Guid,string,ApiKeyPolicy?> ForTenant { get; set; } = (_, _) => new();
// Named configurations in addition to the default.
Func<Guid,string,IReadOnlyDictionary<string,ApiKeyPolicy>> Configurations { get; set; } = (_, _) => new Dictionary<string,ApiKeyPolicy>();
// Organizations the actor can manage for the given operation.
Func<Guid,Guid,string,IEnumerable<Guid>> ManagedOrganizations { get; set; } = (_, _, _) => [];
// Live organization grant check including organization existence.
Func<Guid,Guid,string,IReadOnlyList<string>,bool> OrganizationGrant { get; set; } = (_, _, _, _) => false;
// Authorize the complete grant at issue, update and verification time.
Func<Guid,Guid,IReadOnlyList<string>,bool> Authorize { get; set; } = (_, _, permissions) => permissions.Count == 0;
```

### ApiKeyPolicy

```csharp
ApiKeyPolicy(string Prefix = "ba_", int Requests = 60, int WindowSeconds = 60,
    int MaxLifetimeSeconds = 31536000, int? MaxQuota = null, int? RefillSeconds = null, int? RefillAmount = null, bool OrganizationOwned = false)
```

## Federation

[Usage and configuration](enterprise.md)

### EnterpriseOptions

```csharp
EnterpriseOptions
// Explicit tenant administrator grant. Disabled by default.
Func<Guid,Guid,bool> CanManage { get; set; } = (_, _) => false;
// Approve exact endpoints, domain and directory against trusted host policy.
Func<Guid,ProviderRegistration,bool> Approve { get; set; } = (_, _) => false;
Func<Guid,Uri,bool> AllowDiscovery { get; set; } = (_, _) => false;
Func<Guid,int> ProviderLimit { get; set; } = _ => int.MaxValue;
bool ProvisionUserOnEveryLogin { get; set; }
// Resolve TXT records through the system resolvers or a trusted host adapter.
Func<string,CancellationToken,Task<string[]>> ResolveTxt { get; set; } = DomainVerification.ResolveAsync;
// Host-owned service provider signing and decryption key.
Func<Guid,string,System.Security.Cryptography.X509Certificates.X509Certificate2?> Certificate { get; set; } = (_, _) => null;
// Return enabled providers for a bound tenant.
Func<Guid,string,IReadOnlyList<EnterpriseProvider>> ForTenant { get; set; } = (_,_) => [];
```

### EnterpriseProvider

```csharp
EnterpriseProvider(string Id, string Domain, string Issuer, string Audience, Uri Login,
    Uri Callback, OidcEndpoints? Oidc = null, string? SigningCertificatePem = null, string? Directory = null,
    bool AllowRegistration = false, bool RequireMfa = false, Uri? Logout = null, bool AllowIdpInitiated = false, string? Generation = null,
    bool AllowFirstLoginBinding = false,
    EnterpriseMapping? Mapping = null, OidcClientOptions? OidcOptions = null, string? NameIdFormat = null, SamlOptions? SamlOptions = null)
```

### OidcEndpoints

```csharp
OidcEndpoints(Uri Token, Uri Keys, string? ClientSecret = null)
```

### EnterpriseMapping and OidcClientOptions

```csharp
EnterpriseMapping(string Email = "email", string? Name = null, string? EmailVerified = null,
    string? DirectoryExternalId = null, string? FirstName = null, string? LastName = null,
    IReadOnlyDictionary<string,string>? Extra = null)

OidcClientOptions(string[]? Scopes = null, string TokenAuthentication = "client_secret_post",
    Uri? UserInfo = null, string? KeyId = null, TimeSpan? ClockSkew = null, TimeSpan? RequestLifetime = null)

SamlOptions(string[]? AdditionalSigningCertificatesPem = null, bool SignRequests = false,
    TimeSpan? ClockSkew = null, TimeSpan? RequestLifetime = null)
```

See [tenant provider mapping](enterprise.md#tenant-provider-mapping) for trust settings and examples.

## Directories

[Usage and configuration](scim.md)

### ScimOptions

```csharp
ScimOptions
Func<Guid,IReadOnlyList<ScimGroupRole>> GroupRoles { get; set; } = _ => [];
Func<Guid,Guid,bool> CanManage { get; set; } = (_, _) => false;
Func<Guid,string,bool> ApproveDomain { get; set; } = (_, _) => false;
int MaxActiveCredentials { get; set; } = 2;
Func<Guid,string,CancellationToken,Task<ScimOAuthPrincipal?>>? VerifyOAuth { get; set; }
// Return enabled directories from trusted host configuration.
Func<Guid,string,IReadOnlyList<ScimDirectory>> ForTenant { get; set; } = (_,_) => [];
```

### ScimDirectory

```csharp
ScimDirectory(string Id, string Domain, string? TokenHash = null,
    bool ManageLinkedProfile = false, bool PurgeCreatedAccount = false, ScimBearer[]? Credentials = null)
ScimBearer(string TokenHash, string[] Scopes, DateTimeOffset? Expires = null)
ScimOAuthPrincipal(Guid TenantId, string Directory, string[] Scopes, DateTimeOffset Expires)
```
