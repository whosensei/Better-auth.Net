namespace Auth.Passwordless;

/// <summary>Tenant policy for mailbox sign-in, registration and confirmation.</summary>
public sealed record PasswordlessPolicy(bool MagicLinks = true, bool EmailOtp = true, bool AllowSignUp = true,
    int Digits = 6, int LifetimeSeconds = 300, int Attempts = 3, int ResendSeconds = 30, bool RequireMfa = false);

/// <summary>Resolve policy after binding a tenant.</summary>
public sealed class PasswordlessOptions
{
    /// <summary>Trusted application page for fragment-based magic links.</summary>
    public Func<Guid,string,Uri?> LinkPage { get; set; } = (_,_) => null;
    /// <summary>Return null to disable passwordless operations for this tenant.</summary>
    public Func<Guid, string, PasswordlessPolicy?> ForTenant { get; set; } = (_, _) => new();
}

/// <summary>Optional email sign-in plugin.</summary>
public static class PasswordlessExtensions
{
    /// <summary>Register primary email authentication and OTP confirmation services.</summary>
    public static IServiceCollection AddPasswordless(this IServiceCollection services, Action<PasswordlessOptions>? configure = null)
    {
        services.AddOptions<PasswordlessOptions>();
        if (configure != null) services.Configure(configure);
        services.AddScoped<EmailPolicy>();
        services.AddScoped<ISignInPolicy>(sp => sp.GetRequiredService<EmailPolicy>());
        services.AddScoped<IPasswordlessService, PasswordlessService>();
        services.AddScoped<EmailIssuer>();
        services.AddScoped<EmailVerifier>();
        return services;
    }
}

internal sealed class EmailPolicy(IPluginTenant tenant, IOptionsSnapshot<PasswordlessOptions> options) : ISignInPolicy
{
    private readonly Lazy<PasswordlessPolicy?> current = new(() =>
    {
        var policy = options.Value.ForTenant(tenant.Id, tenant.Slug);
        if (policy is { Digits: < 6 or > 8 } or { LifetimeSeconds: < 30 or > 900 } or { Attempts: < 1 or > 10 }
            or { ResendSeconds: < 0 } || policy != null && policy.ResendSeconds >= policy.LifetimeSeconds)
            throw new InvalidOperationException("Invalid passwordless policy.");
        return policy;
    });

    internal PasswordlessPolicy? Value => current.Value;
    public IEnumerable<string> ConfiguredNames => [];
    internal string Fingerprint(string kind) => OpaqueToken.Hash($"email:{kind}:{Value?.RequireMfa}");
    public IEnumerable<string> EnabledHashes
    {
        get
        {
            if (Value?.MagicLinks == true) yield return Fingerprint("magic-link");
            if (Value?.EmailOtp == true) yield return Fingerprint("sign-in");
        }
    }
    public bool RequiresMfa(string configurationHash) => Value?.RequireMfa == true && EnabledHashes.Contains(configurationHash);
}
