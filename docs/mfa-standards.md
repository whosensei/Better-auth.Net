# MFA method selection and standards review

This review covers the tenant MFA plugin and the password and social sign-in paths. Platform administration uses separate authentication. The review covers implementation and automated tests. Production delivery, authenticator interoperability on physical devices and independent certification remain outside this review.

## Method choices

The [Better Auth two-factor documentation](https://better-auth.com/docs/plugins/2fa) and [upstream implementation](../better-auth-main/packages/better-auth/src/plugins/two-factor/index.ts) expose `twoFactorMethods` for user choice. The .NET plugin uses `totp` for an enrolled authenticator and `otp` for host-delivered email. Recovery is offered separately. The .NET HTTP contract uses an opaque challenge, method-specific endpoints backed by one verifier and a verified-mailbox requirement. The .NET plugin enforces local policy for social sign-in too.

## Standards and limits

| Area | Review result |
| --- | --- |
| TOTP | [RFC 6238](https://www.rfc-editor.org/rfc/rfc6238) with Otp.NET, a random 160-bit key, HMAC-SHA1, 30-second steps and six digits by default. TotpAlgorithm also supports SHA256 and SHA512. TotpPeriod accepts 1–300 seconds and TotpDigits accepts 6 or 8. Coordinate changes with enrolled users because their authenticator must use the same settings. The verifier accepts one adjacent step either way and rejects any step at or before the last accepted one. Unit tests use the six SHA-1 reference times in Appendix B, reduced to six digits. |
| Provisioning | The otpauth URI and QR code are interoperability conventions. The issuer includes the tenant slug. ASP.NET Core Data Protection binds the stored secret to the tenant, account and purpose. |
| Email OTP | [NIST SP 800-63B-4, section 3.1.3](https://pages.nist.gov/800-63-4/sp800-63b.html#out-of-band) excludes email for out-of-band authentication. Leave AllowEmail false where this requirement applies. Email verification establishes control of an address. A mailbox shared with password recovery or social identity can reduce factor independence. |
| Challenge handling | Email codes (EmailDigits 6–8, default 6) use the .NET cryptographic random generator. The protected code is bound to the challenge. SQL Server update locks serialize sends and verification. Completing any proof consumes the challenge. By default five failures across methods lock the tenant account for ten minutes. Neither method provides phishing resistance. |

## Preview 9 choices relative to Better Auth 1.7.30

- The host controls the tenant issuer and delivery. Enrollment always requires a successful proof before activation or code issuance. Removal also requires proof. The newest challenge supersedes the previous one. For settings and re-verification it must be completed in the originating live session. Social sign-in follows local MFA requirements.
- EmailLifetime defaults to three minutes and cannot extend ChallengeLifetime (five minutes by default). Each is limited to ten minutes. Resend requires 30 seconds. ChallengeAttemptLimit ends one challenge at five failures by default. AttemptLimit counts across challenges and defaults to five with LockDuration of ten minutes. The two limits are independent. AccountLockoutEnabled defaults to true. Disabling it leaves the per-challenge limit active but allows repeated fresh challenges, so retain account lockout for ordinary deployments.
- RecoveryCodeCount accepts 1–100 and defaults to eight random 32-character hexadecimal codes. SQL stores hashes for verification and Data Protection ciphertext for server retrieval, bound to tenant, user and code hash. Consumption removes both. Replacement invalidates the set in a transaction with rowversion checks. There is no configurable plaintext store or custom code generator. A compromise of both database and key ring could expose unused codes.
- Server retrieval requires confirmation by the signed-in owner. It accepts no arbitrary user ID. Neither retrieval nor server TOTP generation has an HTTP route. Trust is opt-in with a fixed expiry. A recovery proof cannot establish trust. Custom upstream storage callbacks, client cookie semantics and skip-verification options are outside this contract.

## Deployment checks

- Confirm the tenant sender, verified addresses, authenticator enrollment and recovery paths before tightening policy. An email-only account has no authenticator secret. If email will be disabled, arrange re-enrollment before removing access.
- A change in allowed primary methods invalidates the current device trust check. Pending sends and proofs recheck tenant policy. Existing authenticated sessions do not record the specific factor. Revoke existing sessions when an immediate change in assurance is needed.
- Protect the Data Protection key ring across replicas, restrict logs and apply host-level request limits for email abuse. Disable recovery and device trust when every sign-in must require a new authenticator code.
- See [unit tests](../better-auth-dotnet/tests/Auth.UnitTests/TwoFactorTests.cs), [method policy tests](../better-auth-dotnet/tests/Auth.IntegrationTests/TwoFactor/MethodPolicyTests.cs), [method selection tests](../better-auth-dotnet/tests/Auth.IntegrationTests/TwoFactor/MethodChoiceTests.cs) and [browser tests](../auth-demo/web/tests/two-factor.spec.ts). Browser email uses the local test inbox and social tests use simulated providers.

## Behavioural evidence

Source files below are relative to the [upstream plugin](../better-auth-main/packages/better-auth/src/plugins/two-factor). Local cases are in [SQL integration tests](../better-auth-dotnet/tests/Auth.IntegrationTests/TwoFactor) and [unit tests](../better-auth-dotnet/tests/Auth.UnitTests/TwoFactorTests.cs).

| Upstream suite | Behaviour and .NET evidence | Scope still open |
| --- | --- | --- |
| two-factor.account-lockout | MixedProofFailuresResetOnlyAfterSuccess covers all three methods and reset. AttemptBudgetSurvivesNewChallengesAndExpires covers renewal and release. AccountOptOutPreservesPerChallengeCap covers disabled account lockout. SimultaneousFailuresCountTowardTheSameLimit checks concurrent counting. | SQL rows start with zero failures. Legacy adapter fallbacks do not apply. |
| two-factor.attempt-cap | SimultaneousFailuresCountTowardTheSameLimit covers bursts. AccountOptOutPreservesPerChallengeCap covers invalid backup codes and cancellation. FailedCommitPublishesNothingAndRestoresProof checks retry after a failed SQL commit. | SQL update locks serialize competing proofs. A commit failure differs from an upstream adapter conflict or encoder exception. |
| two-factor.totp-single-use | TotpStepsAndTrustedCookiesAreTenantAndUserBound checks enrollment replay. PreviousSha256StepHasOneWinnerAcrossSessionsAndChallenges covers previous steps, SHA-256, concurrent submissions and subsequent challenges. ACodeSharedByAdjacentStepsCannotBeReplayed covers collisions. | Hook cancellation and secondary storage have no equivalents. |
| two-factor.security | MandatoryEnrollmentPrecedesSessionsAndJwtExchange checks pending access. MethodChangesCannotExtendExpiryOrResetTheAttemptLimit rejects expired delivery. RegenerationInvalidatesOldCodesAndSessionlessProofConsumesOne checks sessionless proof. | No chunked session cache or cookie-based challenge. Expiry is a typed SQL value. |
| two-factor | EnrollmentTests, MethodPolicyTests, ManagementTests and browser journeys cover enrollment, removal, delivery and replacement. | Full option and case mapping remains open. |
