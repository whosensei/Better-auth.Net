namespace Auth.Abstractions;

/// <summary>Remove one linked identity by its local account ID.</summary>
public sealed record UnlinkRequest(Guid AccountId, string? CurrentPassword = null)
{
    /// <inheritdoc/>
    public override string ToString() => nameof(UnlinkRequest);
}
