using Auth.Jwt;
using Auth.GuestAccess;
using Auth.Abstractions;
using Auth.ApiKeys;
using Auth.Passwordless;
using Auth.Permissions;
using Auth.Security;
using Auth.Redis;
using Auth.TwoFactor;
using System.Security.Claims;
using Auth.AspNetCore;
using Auth.SqlServer;
using Microsoft.EntityFrameworkCore;

var builder = WebApplication.CreateBuilder(args);
var password = Environment.GetEnvironmentVariable("DEMO_PASSWORD")
    ?? throw new InvalidOperationException("Run the demo using api.sh.");
#if SOCIAL_TESTS
const string database = "StudioSocialTests";
#else
const string database = "StudioDemo";
#endif
var sqlPort = builder.Configuration.GetValue("DemoSqlPort", 15439);
var connection = $"Server=127.0.0.1,{sqlPort};Database={database};User Id=sa;Password={password};TrustServerCertificate=True";
builder.Services.AddAuth(connection, "example.test");
builder.Services.AddAuthMultiSession();
builder.Services.Configure<TenantSessionOptions>(options =>
{
    options.LastSeenInterval = TimeSpan.FromMinutes(builder.Configuration.GetValue("Session:LastSeenMinutes", 1));
    // Server components cannot forward Set-Cookie. The browser reads get-session on mount.
    options.ShouldRenew = http => !http.Request.Headers.ContainsKey("X-Studio-Render");
    options.ForTenant = (_, _) => new()
    {
        SlidingExpiration = true,
        RenewalInterval = TimeSpan.FromSeconds(builder.Configuration.GetValue("DemoRenewalSeconds", 86400)),
        AccessTokenLifetime = TimeSpan.FromSeconds(builder.Configuration.GetValue("DemoAccessSeconds", 900))
    };
});
builder.Services.AddReportClient();
builder.Services.AddAuthJwt(new JwtOptions
{
    Issuer = "https://{tenant}.example.test",
    Audiences = ["studio-api"],
    Algorithms = ["ES256"]
});
builder.Services.Configure<AccountOptions>(options => options.AllowDeletion = (_, _) => true);
builder.Services.AddUsername();
if (builder.Configuration["Bearer:SigningKey"] is { } bearerKey)
    builder.Services.AddAuthBearer(Convert.FromBase64String(bearerKey), options => options.RequireSignature = true);
builder.Services.AddStudioSocialLogin(builder.Configuration);
builder.Services.AddCredentialEmails<LocalTestInbox>();
builder.Services.AddPasswordless(options => options.ForTenant = (_, _) => new(MagicLinks: false));
var phoneInbox = new LocalTestInbox(builder.Environment);
builder.Services.AddPhoneNumber(options =>
{
    options.ForTenant = (_, _) => new(SignUpOnVerification: true);
    options.SendOtp = phoneInbox.SendPhoneAsync;
});
builder.Services.AddApiKeys();
builder.Services.AddTwoFactor(options =>
{
    options.Issuer = "Studio";
    options.ForTenant = (_, _) => new TwoFactorPolicy
    {
        AllowTotp = true,
        AllowEmail = true,
        AllowRecoveryCodes = true,
        DeviceLifetime = TimeSpan.FromDays(7)
    };
});
builder.WebHost.ConfigureKestrel(server =>
    server.Listen(System.Net.IPAddress.Loopback, 7249, endpoint =>
        endpoint.UseHttps(System.Security.Cryptography.X509Certificates.X509Certificate2
            .CreateFromPemFile("../demo.crt", "../demo.key"))));

if (builder.Configuration["Recaptcha:SecretKey"] is { } secret)
{
    if (string.IsNullOrWhiteSpace(secret)) throw new InvalidOperationException("Missing reCAPTCHA secret.");
    builder.Services.AddGoogleRecaptcha(slug => new GoogleRecaptchaOptions
    {
        SecretKey = secret,
        Endpoints = ["/sign-in/email", "/sign-in/username", "/sign-up/email", "/request-password-reset"],
        AllowedHostnames = slug == "studio" ? ["localhost", "127.0.0.1", "studio.localhost"] : [slug + ".localhost"],
        ExpectedAction = route => route switch
        {
            "/sign-in/username" => "sign_in_username",
            "/sign-in/email" => "sign_in",
            "/sign-up/email" => "sign_up",
            "/request-password-reset" => "password_reset",
            _ => throw new InvalidOperationException()
        }
    });
}
builder.Services.AddAuthSecurity(options =>
    options.UseConfiguration(builder.Configuration.GetSection("Security")));
if (builder.Configuration.GetConnectionString("Redis") is { Length: > 0 } redis)
    builder.Services.AddAuthRedis(redis, "studio:auth", new AuthRedisOptions
    {
        CacheApiKeys = builder.Configuration.GetValue<bool>("Redis:CacheApiKeys"),
        CachePermissions = builder.Configuration.GetValue<bool>("Redis:CachePermissions"),
        CacheTemporaryState = builder.Configuration.GetValue<bool>("Redis:CacheTemporaryState"),
        CacheTenants = builder.Configuration.GetValue<bool>("Redis:CacheTenants"),
        CacheSessions = builder.Configuration.GetValue<bool>("Redis:CacheSessions"),
        UseCounters = builder.Configuration.GetValue("Redis:UseCounters", true)
    });
builder.Services.AddAuthentication("Auth").AddAuthSession();
builder.Services.AddAuthGuestAccess();
builder.Services.AddPermissions<StudioPermissionProvider>();
var app = builder.Build();
using (var scope = app.Services.CreateScope())
{
    var db = scope.ServiceProvider.GetRequiredService<AuthDb>();
    await db.Database.MigrateAsync();
    if (args is ["bootstrap-admin" or "reset-admin-password"])
    {
        var email = builder.Configuration["Bootstrap:Email"] ?? "";
        var passwordInput = builder.Configuration["Bootstrap:Password"] ?? "";
        if (args[0] == "bootstrap-admin")
            await scope.ServiceProvider.CreatePlatformAdminAsync(email, passwordInput);
        else
            await scope.ServiceProvider.ResetPlatformPasswordAsync(email, passwordInput);
        return;
    }
#if SOCIAL_TESTS
    await db.Database.ExecuteSqlRawAsync("""
        IF NOT EXISTS (SELECT 1 FROM auth.Tenants WHERE Slug = 'expiry')
            INSERT INTO auth.Tenants (Id, Slug, Active, AllowRegistration, AllowPassword)
            VALUES (NEWID(), 'expiry', 1, 1, 1);
        UPDATE auth.Tenants SET PasswordLifetimeSeconds = 2, FailureLimit = 2 WHERE Slug = 'expiry';
        """);
    await TestAdmin.CreateAsync(scope.ServiceProvider, app.Environment);
#endif
    // This fixture belongs only to the isolated demo database.
    await db.Database.ExecuteSqlRawAsync("""
        IF OBJECT_ID(N'dbo.Feedback') IS NULL
            CREATE TABLE dbo.Feedback (Id bigint IDENTITY PRIMARY KEY, TenantId uniqueidentifier NOT NULL, Rating int NOT NULL);
        """);
    await db.Database.ExecuteSqlRawAsync("""
        IF NOT EXISTS (SELECT 1 FROM auth.Tenants WHERE Slug = 'studio')
            INSERT INTO auth.Tenants (Id, Slug, Active, AllowRegistration, AllowPassword)
            VALUES (NEWID(), 'studio', 1, 1, 1);
        """);
}

app.UseAuthentication();
app.UseAuthorization();
app.MapAuth();
app.MapGuestAccess();
app.MapFeedback();
app.MapAuthPlatform();
app.MapWorkspace();
app.MapReportPreview();
app.MapGet("/api/me", async (ClaimsPrincipal principal, HttpContext http) =>
{
    var result = await http.GetRequestSessionAsync();
    if (!result.IsSuccess) return Results.StatusCode(result.StatusCode);
    if (result.Value is not { } current) return Results.Unauthorized();
    return Results.Ok(new
    {
        current.User.Username,
        current.User.DisplayUsername,
        current.User.Image,
        current.User.PhoneNumber,
        authenticationMethod = principal.FindFirstValue("amr"),
        sessionExpiresAt = current.Session.ExpiresAt,
        name = principal.Identity!.Name,
        email = principal.FindFirstValue(ClaimTypes.Email),
        externalType = principal.FindFirstValue("external_type"),
        hasPassword = principal.FindFirstValue("has_password") == "true",
        twoFactorEnabled = principal.FindFirstValue("two_factor_enabled") == "true",
        emailVerified = principal.FindFirstValue("email_verified") == "true",
        tenantId = principal.FindFirstValue("tenant_id")
    });
}).RequireAuthorization();
app.Run();
