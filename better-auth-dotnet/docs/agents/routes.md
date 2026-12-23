# HTTP routes

Use HTTPS on the tenant hostname except for the platform group, which uses the reserved admin hostname. Replace path parameters with actual values. For example, `{userId:guid}` takes a user UUID. Send JSON with camelCase property names for typed POST bodies. See [request fields](requests.md) for each type. GET parameters outside the path use the query string.

## Capabilities

[Usage guide](client.md)

| Method | Path | Input beyond path parameters |
|---|---|---|
| GET | `/api/auth/options` | — |

## Accounts and sessions

[Usage guide](sessions.md)

| Method | Path | Input beyond path parameters |
|---|---|---|
| POST | `/api/auth/update-user` | [UpdateProfileRequest](requests.md#updateprofilerequest) |
| POST | `/api/auth/delete-user` | [DeleteAccountRequest](requests.md#deleteaccountrequest) |
| POST | `/api/auth/delete-user/confirm` | [ConfirmEmailRequest](requests.md#confirmemailrequest) |
| POST | `/api/auth/sign-up/email` | [SignUpRequest](requests.md#signuprequest) |
| POST | `/api/auth/sign-in/username` | [UsernameSignInRequest](requests.md#usernamesigninrequest) |
| POST | `/api/auth/is-username-available` | [UsernameRequest](requests.md#usernamerequest) |
| POST | `/api/auth/sign-in/email` | [SignInRequest](requests.md#signinrequest) |
| POST | `/api/auth/sign-out` | — |
| POST | `/api/auth/change-password` | [ChangePasswordRequest](requests.md#changepasswordrequest) |
| GET | `/api/auth/token` | Live session with [JWT issuance](jwt.md) enabled |
| GET | `/api/auth/jwks` | Public tenant keys. Path configurable with JwksPath |
| GET | `/api/auth/get-session` | — |
| GET | `/api/auth/list-sessions` | — |
| GET | `/api/auth/multi-session/list-device-sessions` | AddAuthMultiSession |
| POST | `/api/auth/multi-session/set-active` | AddAuthMultiSession, sessionId |
| POST | `/api/auth/multi-session/revoke` | AddAuthMultiSession, sessionId |
| POST | `/api/auth/refresh-session` | — |
| POST | `/api/auth/revoke-session` | [RevokeSessionRequest](requests.md#revokesessionrequest) |
| POST | `/api/auth/revoke-other-sessions` | — |
| POST | `/api/auth/revoke-sessions` | — |
| POST | `/api/auth/invitations/accept` | [AcceptInvitationRequest](requests.md#acceptinvitationrequest) |
| POST | `/api/auth/application-tokens/exchange` | — |
| POST | `/api/auth/application-tokens/refresh` | [RefreshTokenRequest](requests.md#refreshtokenrequest) |

## Credential email

[Usage guide](credentials.md)

| Method | Path | Input beyond path parameters |
|---|---|---|
| POST | `/api/auth/request-password-reset` | [EmailRequest](requests.md#emailrequest) |
| POST | `/api/auth/reset-password` | [ResetPasswordRequest](requests.md#resetpasswordrequest) |
| POST | `/api/auth/change-email` | [ChangeEmailRequest](requests.md#changeemailrequest) |
| POST | `/api/auth/confirm-email-change` | [ConfirmEmailRequest](requests.md#confirmemailrequest) |
| POST | `/api/auth/send-verification-email` | [EmailRequest](requests.md#emailrequest) |
| POST | `/api/auth/verify-email` | [ConfirmEmailRequest](requests.md#confirmemailrequest) |

## Second factors

[Usage guide](mfa.md)

| Method | Path | Input beyond path parameters |
|---|---|---|
| GET | `/api/auth/two-factor/methods` | — |
| POST | `/api/auth/two-factor/enable` | [SetupRequest](requests.md#setuprequest) |
| POST | `/api/auth/two-factor/disable` | [SetupRequest](requests.md#setuprequest) |
| POST | `/api/auth/two-factor/send-otp` | [SendOtpRequest](requests.md#sendotprequest) |
| POST | `/api/auth/two-factor/challenge` | — |
| POST | `/api/auth/two-factor/verify-totp` | [VerifyChallengeRequest](requests.md#verifychallengerequest) |
| POST | `/api/auth/two-factor/verify-otp` | [VerifyChallengeRequest](requests.md#verifychallengerequest) |
| POST | `/api/auth/two-factor/verify-backup-code` | [VerifyChallengeRequest](requests.md#verifychallengerequest) |
| POST | `/api/auth/two-factor/get-totp-uri` | [FactorConfirmation](requests.md#factorconfirmation) |
| POST | `/api/auth/two-factor/generate-backup-codes` | [FactorConfirmation](requests.md#factorconfirmation) |
| POST | `/api/auth/two-factor/forget-devices` | — |

## Social accounts

[Usage guide](social.md)

| Method | Path | Input beyond path parameters |
|---|---|---|
| GET | `/api/auth/social/accounts` | — |
| POST | `/api/auth/social/account-info` | [ProviderTokenRequest](requests.md#providertokenrequest) |
| POST | `/api/auth/social/tokens/access` | [ProviderTokenRequest](requests.md#providertokenrequest) |
| POST | `/api/auth/social/tokens/refresh` | [ProviderTokenRequest](requests.md#providertokenrequest) |
| POST | `/api/auth/social/unlink` | [UnlinkRequest](requests.md#unlinkrequest) |
| GET | `/api/auth/social/providers` | — |
| POST | `/api/auth/social/start` | [StartSocialLogin](requests.md#startsociallogin) |
| POST | `/api/auth/social/logout-url` | Linked providerId for [Generic OAuth](social.md#generic-oauth) |
| POST | `/api/auth/social/complete` | [SocialCallback](requests.md#socialcallback) |
| POST | `/api/auth/social/confirm-email` | [ConfirmEmailRequest](requests.md#confirmemailrequest) |

## Phone authentication

[Usage guide](passwordless.md#phone-authentication)

| Method | Path | Input beyond path parameters |
|---|---|---|
| POST | `/api/auth/phone-number/send-otp` | [PhoneRequest](requests.md#phone-credentials) |
| POST | `/api/auth/phone-number/verify` | [PhoneVerification](requests.md#phone-credentials) |
| POST | `/api/auth/sign-in/phone-number` | [PhoneSignIn](requests.md#phone-credentials) |
| POST | `/api/auth/phone-number/request-password-reset` | [PhoneRequest](requests.md#phone-credentials) |
| POST | `/api/auth/phone-number/reset-password` | [PhoneReset](requests.md#phone-credentials) |
| POST | `/api/auth/phone-number/remove` | [PhoneRemoval](requests.md#phone-credentials) |

## Email proofs

[Usage guide](passwordless.md)

| Method | Path | Input beyond path parameters |
|---|---|---|
| POST | `/api/auth/sign-in/magic-link` | [EmailRequest](requests.md#emailrequest) |
| POST | `/api/auth/magic-link/verify` | [EmailRedemption](requests.md#emailredemption) |
| POST | `/api/auth/sign-in/email-otp` | [EmailRedemption](requests.md#emailredemption) |
| POST | `/api/auth/email-otp/send-verification-otp` | [EmailChallengeRequest](requests.md#emailchallengerequest) |
| POST | `/api/auth/email-otp/request-password-reset` | [EmailRequest](requests.md#emailrequest) |
| POST | `/api/auth/email-otp/request-email-change` | [EmailChallengeRequest](requests.md#emailchallengerequest) |
| POST | `/api/auth/email-otp/verify-email` | [EmailRedemption](requests.md#emailredemption) |
| POST | `/api/auth/email-otp/reset-password` | [EmailRedemption](requests.md#emailredemption) |
| POST | `/api/auth/email-otp/change-email` | [EmailRedemption](requests.md#emailredemption) |

## API keys

[Usage guide](keys.md)

| Method | Path | Input beyond path parameters |
|---|---|---|
| POST | `/api/auth/api-key/create` | [ApiKeyCreate](requests.md#apikeycreate) |
| GET | `/api/auth/api-key/list` | `Guid? organizationId`, `string? configId` |
| GET | `/api/auth/api-key/get` | `Guid id` |
| POST | `/api/auth/api-key/update` | [ApiKeyUpdate](requests.md#apikeyupdate) |
| POST | `/api/auth/api-key/delete` | [DeleteKey](requests.md#deletekey) |
| POST | `/api/auth/api-key/delete-all-expired-api-keys` | — |

## Enterprise providers

[Usage guide](enterprise.md)

| Method | Path | Input beyond path parameters |
|---|---|---|
| POST | `/api/auth/sso/register` | [ProviderRegistration](requests.md#providerregistration) |
| POST | `/api/auth/sso/verify-domain/{id}` | — |
| POST | `/api/auth/sso/delete-provider/{id}` | — |
| GET | `/api/auth/sso/providers` | `string? domain` |
| POST | `/api/auth/sign-in/sso` | [EnterpriseRequest](requests.md#enterpriserequest) |
| GET | `/api/auth/sso/callback/{providerId}` | `string state`, `string code` |
| GET | `/api/auth/sso/saml2/sp/metadata/{providerId}` | — |
| POST | `/api/auth/sso/saml2/logout/{providerId}` | — |
| POST | `/api/auth/sso/saml2/slo/{providerId}` | `SAML form` |
| POST | `/api/auth/sso/saml2/finish/{providerId}` | `SAML form` |
| POST | `/api/auth/sso/saml2/sp/acs/{providerId}` | `SAML form` |
| POST | `/api/auth/sso/saml2/verify/{providerId}` | `SAML form` |

## Directory provisioning

[Usage guide](scim.md)

| Method | Path | Input beyond path parameters |
|---|---|---|
| GET, POST | `/api/auth/scim/connections` | List or [create a managed connection](scim.md#managed-scim-connections) |
| GET, PATCH, DELETE | `/api/auth/scim/connections/{id}` | Details, rename or retire |
| POST | `/api/auth/scim/connections/{id}/rotate` | ScimRotation |
| POST | `/api/auth/scim/connections/{id}/revoke/{credential}` | Credential ID |
| GET | `/api/auth/scim/connections/{id}/events` | Optional after sequence |
| GET, POST, PUT, PATCH, DELETE | `/api/auth/scim/v2/{resource}/{id?}` | SCIM resource or query, directory bearer |

## Platform administration

[Usage guide](administration.md)

| Method | Path | Input beyond path parameters |
|---|---|---|
| POST | `/api/platform/audit/search` | [AuditQuery](requests.md#auditquery) |
| POST | `/api/platform/sign-in/email` | [SignInRequest](requests.md#signinrequest) |
| POST | `/api/platform/sign-out` | — |
| GET | `/api/platform/tenants` | `int offset = 0` |
| POST | `/api/platform/tenants` | [CreateTenantRequest](requests.md#createtenantrequest) |
| GET | `/api/platform/tenants/{slug}` | — |
| POST | `/api/platform/tenants/{slug}/suspend` | — |
| POST | `/api/platform/tenants/{slug}/reactivate` | — |
| POST | `/api/platform/tenants/{slug}/settings` | [TenantSettingsRequest](requests.md#tenantsettingsrequest) |
| POST | `/api/platform/tenants/{slug}/policies` | [PolicyUpdate](requests.md#policyupdate) |
| GET | `/api/platform/tenants/{slug}/users` | [UserQuery](requests.md#userquery) |
| GET | `/api/platform/tenants/{slug}/users/{userId:guid}` | — |
| POST | `/api/platform/tenants/{slug}/users` | [CreateTenantUserRequest](requests.md#createtenantuserrequest) |
| POST | `/api/platform/tenants/{slug}/users/{userId:guid}/update` | [AdminUserUpdate](requests.md#adminuserupdate) |
| POST | `/api/platform/tenants/{slug}/users/{userId:guid}/set-password` | [SetUserPasswordRequest](requests.md#setuserpasswordrequest) |
| POST | `/api/platform/tenants/{slug}/users/{userId:guid}/suspend` | [SuspensionRequest](requests.md#suspensionrequest) |
| POST | `/api/platform/tenants/{slug}/users/{userId:guid}/reactivate` | — |
| GET | `/api/platform/tenants/{slug}/users/{userId:guid}/sessions` | — |
| POST | `/api/platform/tenants/{slug}/users/{userId:guid}/sessions/{sessionId:guid}/revoke` | — |
| POST | `/api/platform/tenants/{slug}/users/{userId:guid}/revoke-sessions` | — |
| POST | `/api/platform/tenants/{slug}/users/{userId:guid}/delete` | — |
| POST | `/api/platform/tenants/{slug}/users/{userId:guid}/impersonate` | — |
| GET | `/api/platform/tenants/{slug}/users/impersonation` | — |
| POST | `/api/platform/tenants/{slug}/users/impersonation/stop` | — |
| GET | `/api/platform/tenants/{slug}/invitations` | `int offset = 0` |
| POST | `/api/platform/tenants/{slug}/invitations` | — |
| POST | `/api/platform/tenants/{slug}/invitations/{id:guid}/resend` | — |
| POST | `/api/platform/tenants/{slug}/invitations/{id:guid}/revoke` | — |

## Guest Access

Register `AddAuthGuestAccess()` and call `app.MapGuestAccess()` to enable POST `/api/auth/guest/start` and POST `/api/auth/guest/end`. Both require HTTPS, a matching Origin and `X-Guest-Access: 1`. Success returns 204. See [Guest Access](modules.md#guest-access) for endpoint registration and browser requests.
