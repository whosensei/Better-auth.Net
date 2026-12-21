namespace Auth.Abstractions;

/// <summary>Administrator-issued credentials and classification.</summary>
public sealed record CreateTenantUserRequest(string? Email, string? Password, string? Name,
    bool IsExternal = false, string? ExternalType = null,
    string? Username = null, string? DisplayUsername = null)
{
    /// <inheritdoc/>
    public override string ToString() => nameof(CreateTenantUserRequest);
}
