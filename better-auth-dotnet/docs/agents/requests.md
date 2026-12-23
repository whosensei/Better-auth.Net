# Request fields

Match the input name in the [route index](routes.md) to its C# declaration. For JSON use `currentPassword` for `CurrentPassword`, for example. A nullable parameter allows the server to receive a missing value and validate it. Individual operations may still require that field. See [policy defaults](settings.md) for nested policy objects.

Email sign-up and email OTP sign-in reject a nonempty `phoneNumber`. Use [phone verification](passwordless.md#phone-authentication) to associate a number.

## AcceptInvitationRequest

```csharp
AcceptInvitationRequest(string? Token, string? Name, string? Password)
```

## AdminUserUpdate

```csharp
AdminUserUpdate(string? Name = null, string? Email = null, bool? EmailVerified = null,
    string? Image = null, bool RemoveImage = false, string? Username = null, string? DisplayUsername = null)
```

## ApiKeyCreate

```csharp
ApiKeyCreate(string Name, string[]? Permissions = null, int? ExpiresIn = null, int? Quota = null, string? Metadata = null,
    string ConfigId = "default", Guid? OrganizationId = null)
```

## ApiKeyUpdate

```csharp
ApiKeyUpdate(Guid Id, string? Name = null, bool? Enabled = null, string[]? Permissions = null, string? Metadata = null)
```

## AuditQuery

```csharp
AuditQuery(string? Tenant = null, int Days = 7, string? Outcome = null,
    string? Search = null, long? Before = null, Guid? UserId = null, bool SessionsOnly = false)
```

## ChangeEmailRequest

```csharp
ChangeEmailRequest(string? CurrentPassword, string? NewEmail)
```

## ChangePasswordRequest

```csharp
ChangePasswordRequest(string? CurrentPassword, string? NewPassword)
```

## ConfirmEmailRequest

```csharp
ConfirmEmailRequest(string? Token)
```

## CreateTenantRequest

```csharp
CreateTenantRequest(string? Slug, bool AllowRegistration = false, string? RegistrationMode = null)
```

## CreateTenantUserRequest

```csharp
CreateTenantUserRequest(string? Email, string? Password, string? Name,
    bool IsExternal = false, string? ExternalType = null, string? Username = null, string? DisplayUsername = null)
```

## DeleteAccountRequest

```csharp
DeleteAccountRequest(string? CurrentPassword = null)
```

## DeleteKey

```csharp
DeleteKey(Guid Id)
```

## EmailChallengeRequest

```csharp
EmailChallengeRequest(string Email, string Type = "sign-in", string? CurrentPassword = null)
```

## EmailRedemption

```csharp
EmailRedemption(string Email, string Code, string? Name = null, string? NewPassword = null,
    string? PhoneNumber = null)
```

## EmailRequest

```csharp
EmailRequest(string? Email)
```

## EnterpriseRequest

```csharp
EnterpriseRequest(string? ProviderId = null, string? Email = null, string? Domain = null)
```

## FactorConfirmation

```csharp
FactorConfirmation(string? CurrentPassword = null)
```

## PolicyUpdate

```csharp
PolicyUpdate(TenantPasswordPolicy? PasswordPolicy = null, RateLimitPolicy? RateLimits = null,
    SessionLimits? Sessions = null, FactorPolicy? Factors = null, PasswordScreening? Screening = null)
```

## ProviderRegistration

```csharp
ProviderRegistration(string Id, string Domain, string Issuer, string Audience, Uri? Login,
    Uri Callback, Uri? Token = null, Uri? Keys = null, string? ClientSecret = null,
    string? SigningCertificatePem = null, string? Directory = null, bool AllowRegistration = false,
    bool RequireMfa = false, Uri? Logout = null, bool AllowIdpInitiated = false, bool AllowFirstLoginBinding = false,
    EnterpriseMapping? Mapping = null, OidcClientOptions? OidcOptions = null, string? NameIdFormat = null,
    SamlOptions? SamlOptions = null, bool DiscoverOidc = false, string? SamlMetadataXml = null)
```

See [provider updates](enterprise.md#management-and-provisioning) for partial changes and verification.

## ProviderTokenRequest

```csharp
ProviderTokenRequest(string? ProviderId = null, Guid? AccountId = null)
```

## RefreshTokenRequest

```csharp
RefreshTokenRequest(string? RefreshToken)
```

## ResetPasswordRequest

```csharp
ResetPasswordRequest(string? Token, string? NewPassword)
```

## RevokeSessionRequest

```csharp
RevokeSessionRequest(Guid SessionId)
```

## SendOtpRequest

```csharp
SendOtpRequest(string? Challenge)
```

## SetUserPasswordRequest

```csharp
SetUserPasswordRequest(string? Password)
```

## SetupRequest

```csharp
SetupRequest(string? CurrentPassword, string Method = "totp")
```

## SignInRequest

```csharp
SignInRequest(string? Email, string? Password)
```

## SignUpRequest

```csharp
SignUpRequest(string? Email, string? Password, string? Name, string? PhoneNumber = null,
    string? Username = null, string? DisplayUsername = null)
```

## SocialCallback

```csharp
SocialCallback(string? State, string? Code = null, string? IdToken = null, string? Issuer = null)
```

## StartSocialLogin

```csharp
StartSocialLogin(string Provider, bool Link = false, string? CurrentPassword = null,
    string? InvitationToken = null, string? Issuer = null, bool RequestSignUp = false)
```

## SuspensionRequest

```csharp
SuspensionRequest(string? Reason = null, int? DurationSeconds = null)
```

## TenantSettingsRequest

```csharp
TenantSettingsRequest(string RegistrationMode, bool? AllowPassword,
    bool? GoogleEnabled = null, bool? MicrosoftEnabled = null, bool? RequireMfa = null,
    bool? AllowTotp = null, bool? AllowEmailOtp = null, TenantPasswordPolicy? PasswordPolicy = null,
    RateLimitPolicy? RateLimits = null, SessionLimits? Sessions = null, FactorPolicy? Factors = null,
    PasswordScreening? Screening = null, bool? GenericOAuthEnabled = null)
```

## UnlinkRequest

```csharp
UnlinkRequest(Guid AccountId, string? CurrentPassword = null)
```

## UpdateProfileRequest

Send any combination of `name`, `image`, `username` and `displayUsername`. Use an HTTPS image URL. Omit an unchanged field or send an explicit null to clear the image. The server tracks whether the image was present.

```json
{"name":"Alex Chen","image":null}
```

## UsernameRequest

```csharp
UsernameRequest(string? Username)
```

## UsernameSignInRequest

```csharp
UsernameSignInRequest(string? Username, string? Password, bool RememberMe = true, string? CallbackURL = null)
```

## UserQuery

```csharp
UserQuery(int Offset = 0, int Limit = 100, string? Search = null, string? Email = null,
    bool? Suspended = null, bool? Verified = null, bool? External = null, bool? TwoFactor = null,
    string Sort = "email", bool Descending = false)
```

## VerifyChallengeRequest

```csharp
VerifyChallengeRequest(string? Challenge, string? Code, bool TrustDevice = false,
    string? Method = null, bool DisableSession = false)
```

## Managed SCIM requests

See [administration and expiry](scim.md#managed-scim-connections) for scopes and rotation behavior.

```csharp
ScimGrant(string[] Scopes, DateTimeOffset Expires)
ScimConnectionCreate(Guid RequestId, string Name, string Domain, ScimGrant Grant)
ScimConnectionUpdate(string Name)
ScimRotation(ScimGrant Grant, Guid? Replace = null)
```

## Phone credentials

```csharp
PhoneRequest(string PhoneNumber)
PhoneVerification(string PhoneNumber, string Code, bool UpdatePhoneNumber = false,
    bool DisableSession = false, string? Name = null, string? CurrentPassword = null,
    IReadOnlyDictionary<string, string>? AdditionalFields = null)
PhoneSignIn(string PhoneNumber, string Password)
PhoneReset(string PhoneNumber, string Otp, string NewPassword)
PhoneRemoval(string? CurrentPassword = null)
```

The server-only `ConsumeOtpAsync` takes a number and code directly. See [phone authentication](passwordless.md#phone-authentication) for the owner checks on updates and removal.
