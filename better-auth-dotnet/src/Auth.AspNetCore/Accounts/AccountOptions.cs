namespace Auth.AspNetCore;

/// <summary>Account lifecycle settings. Self-deletion requires explicit tenant opt-in.</summary>
public sealed class AccountOptions
{
    /// <summary>Whether the tenant allows confirmed self-deletion.</summary>
    public Func<Guid, string, bool> AllowDeletion { get; set; } = (_, _) => false;
}
