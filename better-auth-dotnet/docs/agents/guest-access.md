# Auth.GuestAccess

Allow temporary tenant visitors to use selected public forms.

## Integration checklist

1. Follow the [host setup](../../INTEGRATION.md). Reference [Auth.GuestAccess](../../src/Auth.GuestAccess/Auth.GuestAccess.csproj) at the host's Auth version. This plugin is optional.
2. Find the host's existing registrations before adding `AddAuthGuestAccess and MapGuestAccess`. See [shared module setup](modules.md) for policy callbacks and [routes](routes.md) for HTTP operations. Enable only the requested features.
3. Verify a guest can use the public form but cannot open a member-only endpoint.

## Guest access

Use this optional ASP.NET Core plugin for public forms with dynamic dropdowns. Every guest of an active tenant may call **every** guest-enabled endpoint in that tenant. Review each lookup for public fields and eligible rows. Validate submitted values again against the current tenant. A dropdown selection is untrusted input.

Reference `Auth.GuestAccess` alongside `Auth.AspNetCore` at the same version and apply the `GuestAccess` migration after `VerifiedPhoneNumbers`. Keep the normal `Auth` session scheme as the default. Add the following to a host that already calls `AddAuth`, `AddAuthentication("Auth").AddAuthSession()`, `UseAuthentication` and `UseAuthorization`.

```csharp
using Auth.GuestAccess;

// Before builder.Build()
builder.Services.AddAuthGuestAccess();

// After app.MapAuth()
app.MapGuestAccess();
app.MapGet("/ratings", () => Results.Ok(new[] { 1, 2, 3, 4, 5 })).AllowGuest();
app.MapPost("/feedback", SaveFeedback).AllowGuest();
```

For MVC use action attributes on an authorized controller. Keep the rest of the controller private.

```csharp
[Authorize]
[ApiController]
[Route("feedback")]
public sealed class FeedbackController : ControllerBase
{
    [AllowGuest, HttpGet("ratings")]
    public IActionResult Ratings() => Ok(new[] { 1, 2, 3, 4, 5 });

    [AllowGuest, HttpPost]
    public async Task<IActionResult> Save([FromBody] int rating, [FromServices] AuthDb db,
        CancellationToken cancellation)
    {
        if (rating is < 1 or > 5) return BadRequest();
        var tenant = Guid.Parse(User.FindFirst("tenant_id")!.Value);
        await db.Database.ExecuteSqlInterpolatedAsync(
            $"INSERT dbo.Feedback (TenantId, Rating) VALUES ({tenant}, {rating})", cancellation);
        return NoContent();
    }
}
```

The example uses the application's own feedback table, `Auth.SqlServer` and `Microsoft.EntityFrameworkCore`. Register and map controllers normally. Use `[AllowGuest]` for both reads and writes. Keep `[AllowAnonymous]` off these actions because it bypasses authorization. Named, role and scheme-specific authorization attributes deny guest access. Valid user sessions take priority on guest-enabled endpoints. Invalid user credentials must be cleared before using a guest session.

### Browser requests

Start once on the tenant's HTTPS origin. The server returns 204 and a host-only Secure, HttpOnly, SameSite=Strict cookie. Send the custom header on start, end and guest writes. Browsers supply Origin for these writes. A reverse proxy must validate the external origin before translating it to the trusted backend origin.

```js
const headers = { "X-Guest-Access": "1" };
const started = await fetch("/api/auth/guest/start", { method: "POST", headers });
if (!started.ok) throw new Error("Guest access unavailable");
const ratings = await fetch("/feedback/ratings");
if (!ratings.ok) throw new Error("Unable to load ratings");
const choices = await ratings.json();

// Run when the visitor clicks Save.
async function submit(rating) {
  return fetch("/feedback", {
    method: "POST",
    headers: { ...headers, "Content-Type": "application/json" },
    body: JSON.stringify(rating)
  });
}
```

Starting again revokes the presented guest cookie, including for other tabs sharing it. To abandon the form, POST to `/api/auth/guest/end` with the same header. Session tokens never enter JavaScript. The guest principal has authentication type `Auth.Guest` and a tenant claim only. It has no user ID, roles or regular session.

### Repeated submissions

The same session can read and submit repeatedly until it expires, is replaced or is revoked. Guest Access checks the credential and rate limits on each request. The application controls transactions, validation and duplicate prevention. If a form must accept only one submission per applicant, enforce that business rule in the application.

### Limits

The default absolute `Lifetime` is 30 minutes, configurable from one second to one day. Each tenant and remote address gets five starts and five ends per ten minutes (`StartLimit`), 60 lookups per minute (`ReadLimit`) and ten write attempts per minute (`SubmitLimit`). Configure these through `AddAuthGuestAccess(options => ...)`. Throttling returns 429 and Retry-After. Configure trusted forwarded headers behind a proxy or visitors may share its limits. The server stores token fingerprints and removes up to 64 expired rows for that tenant on issuance.

Anyone can request a new session. Use business uniqueness constraints, verification or bot protection where repeated submissions from fresh sessions would cause harm.
