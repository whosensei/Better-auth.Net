using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Auth.Core.Security;
using Microsoft.Extensions.DependencyInjection;

namespace Auth.Security;

/// <summary>Google siteverify policy. Set ExpectedAction for v3 to require both action and score.</summary>
public sealed class GoogleRecaptchaOptions
{
    /// <summary>Server-only Google secret.</summary>
    public required string SecretKey { get; init; }
    /// <summary>Exact tenant operation paths relative to /api/auth.</summary>
    public string[] Endpoints { get; init; } = ["/sign-up/email", "/sign-in/email", "/sign-in/username", "/request-password-reset"];
    /// <summary>Lowest acceptable v3 score.</summary>
    public double MinScore { get; init; } = 0.5;
    /// <summary>Expected v3 action by operation. Leave unset for v2.</summary>
    public Func<string, string>? ExpectedAction { get; init; }
    /// <summary>Allowed browser hostnames without ports.</summary>
    public string[] AllowedHostnames { get; init; } = [];
    /// <summary>Include the connection address only when the proxy configuration is trusted.</summary>
    public bool SendRemoteIp { get; init; }
}

/// <summary>Optional Google reCAPTCHA integration.</summary>
public static class GoogleRecaptchaExtensions
{
    /// <summary>Named HTTP client for Google verification.</summary>
    public const string ClientName = "Auth.Security.GoogleRecaptcha";

    /// <summary>Resolve a policy per tenant slug, returning null for disabled tenants.</summary>
    public static IServiceCollection AddGoogleRecaptcha(this IServiceCollection services,
        Func<string, GoogleRecaptchaOptions?> forTenant)
    {
        ArgumentNullException.ThrowIfNull(forTenant);
        services.AddHttpClient(ClientName, client =>
        {
            client.Timeout = TimeSpan.FromSeconds(10);
            client.MaxResponseContentBufferSize = 16384;
        }).RemoveAllLoggers().ConfigurePrimaryHttpMessageHandler(() =>
            new HttpClientHandler { AllowAutoRedirect = false, UseCookies = false });
        return services.AddScoped<ICaptchaVerifier>(sp =>
            new GoogleRecaptcha(sp.GetRequiredService<IHttpClientFactory>(), forTenant));
    }
}

internal sealed class GoogleRecaptcha(IHttpClientFactory clients, Func<string, GoogleRecaptchaOptions?> forTenant)
    : ICaptchaVerifier
{
    private sealed record Result(bool Success, double? Score, string? Hostname, string? Action);

    public async Task<SecurityDenial?> VerifyAsync(string tenant, string route, string? response, IPAddress? address,
        CancellationToken cancellation)
    {
        var policy = forTenant(tenant);
        if (policy == null || !policy.Endpoints.Contains(route, StringComparer.OrdinalIgnoreCase)) return null;
        var action = policy.ExpectedAction?.Invoke(route);
        var unavailable = new SecurityDenial(503, "CAPTCHA_UNAVAILABLE");
        if (string.IsNullOrWhiteSpace(policy.SecretKey) || !(policy.MinScore >= 0 && policy.MinScore <= 1) ||
            (policy.ExpectedAction != null && string.IsNullOrWhiteSpace(action))) return unavailable;
        if (string.IsNullOrWhiteSpace(response)) return new(400, "MISSING_RESPONSE");
        var denied = new SecurityDenial(403, "VERIFICATION_FAILED");
        if (response.Contains(',')) return denied;

        var form = new Dictionary<string, string> { ["secret"] = policy.SecretKey, ["response"] = response };
        if (policy.SendRemoteIp && address != null) form["remoteip"] = address.ToString();
        using var client = clients.CreateClient(GoogleRecaptchaExtensions.ClientName);
        using var content = new FormUrlEncodedContent(form);
        try
        {
            using var reply = await client.PostAsync("https://www.google.com/recaptcha/api/siteverify", content, cancellation);
            if (!reply.IsSuccessStatusCode) return unavailable;
            var result = await reply.Content.ReadFromJsonAsync<Result>(cancellation);
            if (result == null) return unavailable;
            if (!result.Success || (result.Score is double score && (score < policy.MinScore || score > 1)) ||
                (action != null && (result.Action != action || result.Score == null)) ||
                (policy.AllowedHostnames.Length > 0 &&
                 !policy.AllowedHostnames.Contains(result.Hostname, StringComparer.OrdinalIgnoreCase))) return denied;
            return null;
        }
        catch (OperationCanceledException) when (!cancellation.IsCancellationRequested) { return unavailable; }
        catch (HttpRequestException) { return unavailable; }
        catch (JsonException) { return unavailable; }
    }
}
