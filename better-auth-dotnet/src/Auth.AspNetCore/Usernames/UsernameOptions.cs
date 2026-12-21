using Microsoft.Extensions.DependencyInjection;

namespace Auth.AspNetCore;

/// <summary>Per-tenant username rules. Keep normalization stable for persisted identifiers.</summary>
public sealed class UsernameOptions
{
    /// <summary>Map a new social profile to a username. Never used for linking existing users.</summary>
    public Func<string, string, string?>? SocialUsername { get; init; }
    /// <summary>Send a fresh verification proof after valid credentials when verification is required.</summary>
    public bool SendVerificationOnSignIn { get; init; }
    /// <summary>Trusted HTTPS confirmation page. Receives proof and encoded callback in its fragment.</summary>
    public Uri? VerificationPage { get; init; }
    /// <summary>Minimum length at validation time.</summary>
    public int MinUsernameLength { get; init; } = 3;
    /// <summary>Maximum length at validation time, up to 256.</summary>
    public int MaxUsernameLength { get; init; } = 30;
    /// <summary>Canonicalization function. Set to null for case-sensitive identifiers.</summary>
    public Func<string, string>? UsernameNormalization { get; init; } = value => value.ToLowerInvariant();
    /// <summary>Optional transformation for the public rendering.</summary>
    public Func<string, string>? DisplayUsernameNormalization { get; init; }
    /// <summary>Override the default ASCII letters, digits, underscore and dot check.</summary>
    public Func<string, CancellationToken, ValueTask<bool>>? UsernameValidator { get; init; }
    /// <summary>Optional validator for explicitly supplied display values.</summary>
    public Func<string, CancellationToken, ValueTask<bool>>? DisplayUsernameValidator { get; init; }
    /// <summary>Validate the canonical username instead of the submitted value.</summary>
    public bool ValidateUsernameAfterNormalization { get; init; }
    /// <summary>Validate the transformed display value.</summary>
    public bool ValidateDisplayUsernameAfterNormalization { get; init; }
    /// <summary>Allow initial assignment but prevent changes to an assigned username.</summary>
    public bool ImmutableUsername { get; init; }
    /// <summary>Store a separate public rendering of the identifier.</summary>
    public bool IncludeDisplayUsername { get; init; } = true;
}

internal sealed record UsernameRegistration(Func<string, UsernameOptions?> Resolve);

/// <summary>Username authentication for tenants.</summary>
public static class UsernameExtensions
{
    /// <summary>Enable usernames. A null policy disables the plugin for that tenant.</summary>
    public static IServiceCollection AddUsername(this IServiceCollection services,
        Func<string, UsernameOptions?>? forTenant = null)
    {
        services.AddSingleton(new UsernameRegistration(forTenant ?? (_ => new UsernameOptions())));
        return services.AddScoped<IUsernameService, UsernameService>();
    }
}
