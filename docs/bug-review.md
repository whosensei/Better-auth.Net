# Better Auth port review findings

## Low severity: large access-token lifetimes can overflow

`better-auth-dotnet/src/Auth.Core/Sessions/SessionPolicy.cs:16-19` validates that `AccessTokenLifetime` is at least one second but does not bound it above. A tenant policy can be supplied through `TenantSessionOptions.ForTenant`. The administrative tenant-settings path has separate bounds; this finding concerns a host-supplied policy without a persisted tenant override.

`better-auth-dotnet/src/Auth.AspNetCore/Sessions/TokenIssuer.cs:18-20` adds that duration to the current time before clamping the result to the session expiry. A sufficiently large value (for example `TimeSpan.MaxValue`) passes validation but can make `DateTimeOffset.Add` throw `ArgumentOutOfRangeException`, so token issuance fails even when the session expiry would otherwise cap the token.

Consider bounding configured durations and comparing the duration with the remaining session lifetime before adding. The additions in `SessionPolicy.Renew` should also be checked for overflow.

This is a static finding; no dedicated regression test was run. The review was targeted, not exhaustive.

## Checks (VS Code, Debug)

- Unit tests: 89 passed.
- Plugin tests: 6 passed.
- Architecture tests: 14 passed.
- Integration tests: 49 of 140 completed with no failures shown; still running at the time of writing.