namespace Auth.Abstractions;

/// <summary>Manage the signed-in user's provider connections.</summary>
public interface ILinkedAccounts
{
    /// <summary>List account IDs, providers, link dates and scopes without disclosing provider subject IDs.</summary>
    Task<AuthResult<IReadOnlyList<ProviderAccount>>> ListAsync(CancellationToken cancellation = default);

    /// <summary>Read live profile fields for one linked identity.</summary>
    Task<AuthResult<ProviderProfile>> GetInfoAsync(ProviderTokenRequest request, CancellationToken cancellation = default);

    /// <summary>Confirm ownership, disconnect one account and invalidate all sessions.</summary>
    Task<AuthResult<Confirmation>> UnlinkAsync(UnlinkRequest request, CancellationToken cancellation = default);
}
