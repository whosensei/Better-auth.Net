namespace Auth.Abstractions;

/// <summary>Pending challenge for email proof.</summary>
public sealed record SendOtpRequest(string? Challenge)
{
    /// <inheritdoc/>
    public override string ToString() => nameof(SendOtpRequest);
}
