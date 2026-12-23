using System.Net.Http.Headers;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Auth.Abstractions;
using Auth.Jwt;
using Microsoft.Extensions.Caching.Memory;

internal sealed class ReportPreview(TimeProvider clock, IMemoryCache cache)
{
    private readonly Lock gate = new();

    // All tabs of one tenant session share the same rotating pair in this single-process demo.
    internal ApplicationTokenClient Client(Guid tenant, Guid session)
    {
        lock (gate)
            return cache.GetOrCreate((tenant, session), entry =>
            {
                entry.SlidingExpiration = TimeSpan.FromHours(1);
                return new ApplicationTokenClient(clock, TimeSpan.FromSeconds(2), renewSession: false);
            })!;
    }
}

internal static class ReportEndpoints
{
    internal static void AddReportClient(this IServiceCollection services)
    {
        // Ephemeral, demo-only application key. ES256 assertions remain a separate registration.
        services.AddAuthJwt("studio-demo", "studio-reports", RandomNumberGenerator.GetBytes(32));
        services.AddMemoryCache();
        services.AddSingleton<ReportPreview>();
        using var certificate = X509Certificate2.CreateFromPem(File.ReadAllText("../demo.crt"));
        var pin = certificate.GetCertHash(HashAlgorithmName.SHA256);
        services.AddHttpClient("reports").ConfigurePrimaryHttpMessageHandler(() => new HttpClientHandler
        {
            AllowAutoRedirect = false,
            UseCookies = false,
            UseProxy = false,
            ServerCertificateCustomValidationCallback = (_, cert, _, _) => cert != null &&
                cert.GetCertHash(HashAlgorithmName.SHA256).SequenceEqual(pin) &&
                DateTime.UtcNow >= cert.NotBefore.ToUniversalTime() && DateTime.UtcNow < cert.NotAfter.ToUniversalTime()
        });
    }

    internal static void MapReportPreview(this WebApplication app)
    {
        app.MapGet("/api/workspace/report-preview", async Task<IResult> (HttpContext http,
            IApplicationTokenService tokens, ReportPreview reports, IHttpClientFactory factory, CancellationToken ct) =>
        {
            if (http.Request.Headers.ContainsKey("Authorization") ||
                !Guid.TryParse(http.User.FindFirstValue("tenant_id"), out var tenant) ||
                !Guid.TryParse(http.User.FindFirstValue("sid"), out var session))
                return Results.Unauthorized();
            using var transport = factory.CreateClient("reports");
            using var response = await reports.Client(tenant, session).GetAsync(tokens, async (access, cancellation) =>
            {
                using var request = new HttpRequestMessage(HttpMethod.Get, "https://127.0.0.1:7249/api/workspace/reports");
                request.Headers.Host = http.Request.Host.Host;
                request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", access);
                return await transport.SendAsync(request, cancellation);
            }, ct);
            if (!response.IsSuccessStatusCode) return Results.StatusCode((int)response.StatusCode);
            return Results.Ok(await response.Content.ReadFromJsonAsync<string[]>(ct));
        }).RequireAuthorization();
    }
}
