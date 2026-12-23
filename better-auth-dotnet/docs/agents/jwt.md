# Auth.Jwt

Issue application tokens for an API that validates issuer and audience.

## Integration checklist

1. Follow the [host setup](../../INTEGRATION.md). Reference [Auth.Jwt](../../src/Auth.Jwt/Auth.Jwt.csproj) at the host's Auth version. This plugin is optional.
2. Find the host's existing registrations before adding `AddAuthJwt`. See [shared module setup](modules.md) for policy callbacks and [routes](routes.md) for HTTP operations. Enable only the requested features.
3. Verify a token for the intended API and reject it for another audience.

## JWT and public keys

Reference Auth.Jwt (`src/Auth.Jwt/Auth.Jwt.csproj`) and register the plugin before building the application. Use a dedicated base64-encoded random secret of at least 32 bytes provided by the host.

```csharp
using Auth.Jwt;

builder.Services.AddAuthJwt("https://auth.example.test", "studio-api",
    Convert.FromBase64String(builder.Configuration["Auth:SigningKey"]!));
```

1. Sign in with the existing tenant endpoints. POST /api/auth/application-tokens/exchange with the session cookie to receive accessToken, refreshToken, expiresAt and refreshExpiresAt. Issuing a new pair replaces the session's refresh credential.
2. Send the access token in the Authorization header using the Bearer scheme on the same tenant host. The handler validates the signed tenant, session and user binding against current SQL state on each request. An invalid compact application JWT never falls back to cookies.
3. POST /api/auth/application-tokens/refresh with `{"refreshToken":"<opaque token>"}` to exchange a live refresh token. Serialize refresh attempts and replace the stored pair on success. Only one concurrent exchange can succeed. The application must sign in again if it loses the replacement. The bearer alone cannot request new credentials.

The plugin uses HS256 and one signing key per registration. It validates issuer, audience, type and time. Refresh credentials are stored as hashes. Session revocation and credential changes invalidate both forms of access immediately. The separate asymmetric registration below can run alongside this exchange.

## Publicly verifiable tenant JWTs

Reference Auth.Jwt and apply the `JwtSigningKeys` migration after `TransientSessionCookies` for the built-in SQL store. Persist the ASP.NET Core Data Protection key ring, protect it at rest and share it across replicas with the same application name. Register the plugin after AddAuth and before building the host. MapAuth supplies the routes.

```csharp
using Auth.Jwt;

builder.Services.AddAuthJwt(new JwtOptions
{
    Issuer = "https://{tenant}.example.test",
    Audiences = ["reports-api"],
    Algorithms = ["ES256"],
    Lifetime = TimeSpan.FromMinutes(10),
    RotationInterval = TimeSpan.FromDays(30),
    GracePeriod = TimeSpan.FromDays(1)
});
```

1. Sign in on a tenant host. GET `/api/auth/token` with the live session cookie to receive a JSON object with a `token` field. Keep the response out of logs and shared caches. A compact access JWT cannot mint another JWT.
2. Fetch `/api/auth/jwks` on the issuer's trusted tenant host. Select the matching public key by `kid` and enforce the expected algorithm, issuer, audience, tenant, signature and lifetime. Cache separately by tenant and refresh on unknown key IDs. Set `JwksPath` to change the route under `/api/auth`.
3. Use short lifetimes. Issuance rechecks the SQL session and caps expiry at session expiry. Offline verification can still succeed after sign-out until token expiry or key retirement. Use the session-backed application exchange when each request needs a live revocation check.

The issuer placeholder expands to the validated tenant slug. The default signing algorithm is EdDSA with Ed25519 keys. Additional choices are Ed25519, ES256, ES384, ES512, RS256, PS256, ML-DSA-44, ML-DSA-65 and ML-DSA-87. Check support in each consumer. The first configured algorithm is the default. Others generate a key on first use. Rotation occurs on demand. Preserve old algorithms through the grace period when changing defaults. Newly generated keys use the configured signing and grace windows. Existing rows retain their deadlines. Retired keys immediately leave discovery and verification and are cleaned up on subsequent key generation.

`SetSessionHeader = true` adds `set-auth-jwt` to successful session reads when issuance succeeds. It defaults to false because it exposes a credential to browser scripts. The default lifetime is 15 minutes. Use `Subject` and `Payload` callbacks to select the user identifier and additional claims. Default claims are iss, aud, sub, iat, nbf, exp, jti, tenant_id and, for a session, sid. Callbacks cannot overwrite reserved claims. Keep profile information minimal.

### Trusted signing and verification

Resolve `IJwtServerService` from the current request or a dedicated tenant-bound scope. Only trusted server code may choose a subject or claims. The library maps no HTTP signing or verification endpoint.

```csharp
using Auth.Abstractions;

var jwt = services.GetRequiredService<IJwtServerService>();
var signed = await jwt.SignJwtAsync(new JwtSignRequest("report-worker",
    new Dictionary<string, object?> { ["scope"] = "reports.read" },
    Algorithm: "ES256", Lifetime: TimeSpan.FromMinutes(2)), ct);
if (signed.Value is { } assertion)
{
    var verified = await jwt.VerifyJwtAsync(assertion.Token, ct);
    if (!verified.IsSuccess) throw new InvalidOperationException("Invalid assertion.");
}
```

`KeyId` pins a live key. A missing or retired ID fails without generating a replacement. An optional audience must be configured. A lifetime override can only shorten the configured lifetime. Verification checks the tenant, registered claims and signature using the current key set. Assertions are separate from the ASP.NET session authentication scheme.

To replace persistence, register a scoped `IJwtKeyStore` after AddAuth and preserve tenant filtering and atomic creation. For external signing, supply both `RemoteKeys` and `Sign`. Fetch public keys through a trusted tenant-specific adapter, return the preferred signing key first and mark grace keys with CanSign set to false. The signer receives the tenant, public key and exact signing input and returns raw signature bytes. The plugin checks the result before returning it. The adapter owns remote authentication, timeouts, cache refresh and retirement. Token headers never select a remote URL.
