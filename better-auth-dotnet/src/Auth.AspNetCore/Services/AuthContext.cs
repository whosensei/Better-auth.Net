using System.Net;
using Auth.Core;
using Microsoft.AspNetCore.Http;

namespace Auth.AspNetCore;

/// <summary>One non-web client per DI scope. No caller-supplied identities or session claims.</summary>
internal sealed class AuthContext(IHttpContextAccessor accessor, Domain domain, TimeProvider clock,
    SessionBearerClient? bearer = null) : IAuthContext
{
    private string? origin;
    private IPAddress? address;
    private readonly Dictionary<string, (string Value, DateTimeOffset? Expires)> state = new();

    public void UseTenant(string slug, IPAddress clientAddress)
    {
        if (TenantHost.Resolve($"{slug}.{domain.Value}", domain.Value) == null)
            throw new ArgumentException("Invalid tenant slug.", nameof(slug));
        Bind(slug, clientAddress);
    }

    public void UsePlatform(IPAddress clientAddress) => Bind("admin", clientAddress);

    private void Bind(string slug, IPAddress clientAddress)
    {
        ArgumentNullException.ThrowIfNull(clientAddress);
        if (accessor.HttpContext != null || origin != null)
            throw new InvalidOperationException("The caller is already bound. Use a fresh service scope.");
        origin = $"{slug}.{domain.Value}";
        address = clientAddress;
    }

    internal OperationContext Open()
    {
        if (accessor.HttpContext is { } request) return WebClient.Open(request, domain.Value);
        if (origin == null)
            throw new InvalidOperationException("Bind IAuthContext to a tenant or platform in a dedicated scope first.");
        return new(origin, domain.Value, address, Read, Write)
        {
            HasAuthorization = bearer?.IsExplicit == true,
            Authorization = bearer?.Authorization,
            PublishBearer = bearer == null ? null : bearer.Publish
        };
    }

    private string? Read(string key) =>
        state.TryGetValue(key, out var item) && !(item.Expires <= clock.GetUtcNow()) ? item.Value : null;

    private void Write(string key, string? value, DateTimeOffset? expires, bool strict, TimeSpan? maxAge)
    {
        if (value == null) state.Remove(key);
        else state[key] = (value, expires ?? (clock.GetUtcNow() + maxAge));
    }
}
