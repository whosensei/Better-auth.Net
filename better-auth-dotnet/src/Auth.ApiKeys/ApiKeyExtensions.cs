namespace Auth.ApiKeys;

/// <summary>Resolve the current allowed permissions from a trusted grant source.</summary>
public sealed record ApiKeyPolicy(string Prefix = "ba_", int Requests = 60, int WindowSeconds = 60,
    int MaxLifetimeSeconds = 31536000, int? MaxQuota = null, int? RefillSeconds = null, int? RefillAmount = null, bool OrganizationOwned = false);

/// <summary>Settings and current permissions are resolved for each tenant and key owner.</summary>
public sealed class ApiKeyOptions
{
    /// <summary>Return null to disable keys.</summary>
    public Func<Guid,string,ApiKeyPolicy?> ForTenant { get; set; } = (_, _) => new();
    /// <summary>Named configurations in addition to the default.</summary>
    public Func<Guid,string,IReadOnlyDictionary<string,ApiKeyPolicy>> Configurations { get; set; } =
        (_, _) => new Dictionary<string,ApiKeyPolicy>();
    /// <summary>Organizations the actor can manage for the given operation.</summary>
    public Func<Guid,Guid,string,IEnumerable<Guid>> ManagedOrganizations { get; set; } = (_, _, _) => [];
    /// <summary>Live organization grant check including organization existence.</summary>
    public Func<Guid,Guid,string,IReadOnlyList<string>,bool> OrganizationGrant { get; set; } = (_, _, _, _) => false;
    /// <summary>Authorize the complete grant at issue, update and verification time.</summary>
    public Func<Guid,Guid,IReadOnlyList<string>,bool> Authorize { get; set; } = (_, _, permissions) => permissions.Count == 0;
}

/// <summary>Install independent key services.</summary>
public static class ApiKeyExtensions
{
    /// <summary>Register API key management and verification.</summary>
    public static IServiceCollection AddApiKeys(this IServiceCollection services, Action<ApiKeyOptions>? configure = null)
    {
        services.AddOptions<ApiKeyOptions>();
        if (configure != null) services.Configure(configure);
        services.AddScoped<IApiKeyService, ApiKeyService>();
        services.AddScoped<KeyHandler>();
        return services;
    }
}
