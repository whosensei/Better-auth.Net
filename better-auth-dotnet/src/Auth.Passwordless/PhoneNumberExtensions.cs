namespace Auth.Passwordless;

/// <summary>Phone sign-in is independent of mailbox OTP and is never an MFA method.</summary>
public sealed record PhoneNumberPolicy(bool SignUpOnVerification = false, int Digits = 6, int LifetimeSeconds = 300,
    int AllowedAttempts = 3, int ResendSeconds = 30, bool RequireMfa = false)
{
    /// <summary>Exact names of untrusted registration fields passed only to host provisioning hooks.</summary>
    public IReadOnlyCollection<string> RegistrationFields { get; init; } = [];
}

/// <summary>Deliver this message privately. Never log or return the code.</summary>
public sealed record PhoneMessage(Guid TenantId, string TenantSlug, string PhoneNumber, string Code,
    bool PasswordReset, DateTimeOffset ExpiresAt)
{
    /// <inheritdoc/>
    public override string ToString() => nameof(PhoneMessage);
}

/// <summary>Host-supplied transport and tenant controls.</summary>
public sealed class PhoneNumberOptions
{
    /// <summary>Return null to disable all operations for a tenant.</summary>
    public Func<Guid, string, PhoneNumberPolicy?> ForTenant { get; set; } = (_, _) => new();
    /// <summary>Await delivery or durable queue acceptance.</summary>
    public Func<PhoneMessage, CancellationToken, Task>? SendOtp { get; set; }
    /// <summary>When set, SendOtp receives a random challenge reference in Code. The provider issues
    /// its own code and verifies the submitted value against that exact challenge.</summary>
    public Func<PhoneMessage, string, CancellationToken, Task<bool>>? VerifyOtp { get; set; }
    /// <summary>Best-effort notification after successful verification or linking.</summary>
    public Func<Guid, Guid, string, CancellationToken, Task>? OnVerified { get; set; }
    /// <summary>Best-effort notification after a password reset commits.</summary>
    public Func<Guid, Guid, string, CancellationToken, Task>? OnPasswordReset { get; set; }
    /// <summary>Optional additional restrictions on a canonical international number.</summary>
    public Func<Guid, string, bool> Validate { get; set; } = (_, _) => true;
    /// <summary>Optional host mailbox for new registrations. It remains unverified.</summary>
    public Func<Guid, string, string> TemporaryEmail { get; set; } = (_, _) => $"{Guid.NewGuid():N}@phone.invalid";
}

/// <summary>Primary phone authentication in Auth.Passwordless.</summary>
public static class PhoneNumberExtensions
{
    /// <summary>Register verified phone credentials and optional phone registration.</summary>
    public static IServiceCollection AddPhoneNumber(this IServiceCollection services, Action<PhoneNumberOptions> configure)
    {
        services.Configure(configure);
        services.AddScoped<PhonePolicy>();
        services.AddScoped<ISignInPolicy>(sp => sp.GetRequiredService<PhonePolicy>());
        services.AddScoped<IPhoneNumberService, PhoneNumberService>();
        services.AddScoped<PhoneProofs>();
        services.AddScoped<PhoneHandler>();
        return services;
    }
}

internal sealed class PhonePolicy(IPluginTenant tenant, IOptionsSnapshot<PhoneNumberOptions> options) : ISignInPolicy
{
    internal PhoneNumberOptions Options => options.Value;
    private readonly Lazy<PhoneNumberPolicy?> policy = new(() =>
    {
        var value = options.Value.ForTenant(tenant.Id, tenant.Slug);
        if (value is { Digits: < 6 or > 8 } or { LifetimeSeconds: < 30 or > 900 } or { AllowedAttempts: < 0 or > 10 }
            or { ResendSeconds: < 0 } || value != null && value.ResendSeconds >= value.LifetimeSeconds)
            throw new InvalidOperationException("Invalid phone number policy.");
        return value;
    });

    internal PhoneNumberPolicy? Value => policy.Value;
    internal bool Valid(string number) => number is { Length: >= 3 and <= 16 } && number[0] == '+' &&
        number[1] != '0' && number.AsSpan(1).IndexOfAnyExceptInRange('0', '9') < 0 && Options.Validate(tenant.Id, number);

    public IEnumerable<string> ConfiguredNames => [];
    internal string Fingerprint(bool password) => OpaqueToken.Hash($"phone:{password}:{Value?.RequireMfa}");
    public IEnumerable<string> EnabledHashes
    {
        get
        {
            if (Value == null) yield break;
            yield return Fingerprint(false);
            if (tenant.AllowPassword) yield return Fingerprint(true);
        }
    }
    public string AuthenticationMethod(string configurationHash) =>
        configurationHash == Fingerprint(true) ? "pwd" : "sms";
    public bool RequiresMfa(string configurationHash) => Value?.RequireMfa == true && EnabledHashes.Contains(configurationHash);
}
