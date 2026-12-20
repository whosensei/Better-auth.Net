namespace Auth.Abstractions.Plugins;

/// <summary>Protected proof bound to a specific credential generation or pending registration.</summary>
public sealed record EmailTicket(string Email, string Kind, string ProtectedCode, Guid? OwnerId, Guid? Version,
    DateTimeOffset IssuedAt, DateTimeOffset ExpiresAt)
{
    /// <inheritdoc/>
    public override string ToString() => nameof(EmailTicket);
}

/// <summary>Atomic proof issue, replacement and attempt accounting.</summary>
public interface IEmailProofStore
{
    /// <summary>Replace the previous proof subject to cooldown.</summary>
    Task<bool> IssueAsync(EmailTicket ticket, TimeSpan cooldown, CancellationToken cancellation);
    /// <summary>Compare under lock and consume on success or exhaustion.</summary>
    Task<EmailTicket?> RedeemAsync(string email, string kind, Func<EmailTicket,bool> matches, int limit, CancellationToken cancellation);
    /// <summary>Reserve a provider guess, then consume only the unchanged proof after external verification.</summary>
    Task<EmailTicket?> RedeemExternalAsync(string recipient, string kind, Func<EmailTicket, Task<bool>> verify,
        int limit, CancellationToken cancellation);
    /// <summary>Revoke a failed delivery without affecting a later replacement.</summary>
    Task CancelAsync(EmailTicket ticket, CancellationToken cancellation);
}

/// <summary>Tenant-bound primary account operations shared by first-factor plugins.</summary>
public interface IPrimaryAccounts
{
    /// <summary>Load a sign-in candidate without password material.</summary>
    Task<PluginUser?> FindAsync(string email, CancellationToken cancellation);
    /// <summary>Load the owner of a stable provider identity after an address change.</summary>
    Task<PluginUser?> FindByIdAsync(Guid id, CancellationToken cancellation) => Task.FromResult<PluginUser?>(null);
    /// <summary>Check registration and invitation restrictions.</summary>
    Task<bool> CanRegisterAsync(string email, CancellationToken cancellation);
    /// <summary>Stage a new verified account or confirm ownership of an existing address.</summary>
    PluginUser Verify(string email, string name, Guid? owner);
    /// <summary>Apply a confirmed credential change using shared screening and revocation policies.</summary>
    Task<AuthResult<Confirmation>> ApplyAsync(EmailTicket ticket, string? password, CancellationToken cancellation);
}
