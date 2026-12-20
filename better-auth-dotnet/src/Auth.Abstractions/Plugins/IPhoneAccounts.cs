namespace Auth.Abstractions.Plugins;

/// <summary>Local credentials and verified phone ownership for the bound tenant.</summary>
public interface IPhoneAccounts
{
    /// <summary>Find an existing verified owner.</summary>
    Task<PluginUser?> FindAsync(string number, CancellationToken ct);
    /// <summary>Stage a verified number with an unverified mailbox.</summary>
    PluginUser Create(string number, string email, string name);
    /// <summary>Persist a registration when session creation is disabled.</summary>
    Task SaveAsync(CancellationToken ct);
    /// <summary>Verify a local password with normal failure accounting.</summary>
    Task<(PluginUser? User, AuthFailure? Error)> AuthenticateAsync(string number, string password, CancellationToken ct);
    /// <summary>Apply password screening before spending a recovery code.</summary>
    Task<AuthFailure?> CheckPasswordAsync(string password, CancellationToken ct);
    /// <summary>Replace the credential of the verified owner.</summary>
    Task<AuthResult<Confirmation>> ResetAsync(PluginUser owner, string password, CancellationToken ct);
    /// <summary>Change phone ownership and revoke stale sessions.</summary>
    Task<AuthResult<Confirmation>> ChangeAsync(PluginUser owner, string? number, CancellationToken ct);
}
