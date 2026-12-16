namespace Auth.Abstractions;

/// <summary>One-time invitation proof and new credentials.</summary>
public sealed record AcceptInvitationRequest(string? Token, string? Name, string? Password)
{
    /// <inheritdoc/>
    public override string ToString() => nameof(AcceptInvitationRequest);
}
