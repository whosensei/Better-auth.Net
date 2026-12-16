namespace Auth.Abstractions;

/// <summary>Local account selector and consent metadata. Older records may lack a link date.</summary>
public sealed record ProviderAccount(Guid AccountId, string ProviderId, DateTimeOffset? LinkedAt,
    IReadOnlyList<string> Scopes);
