namespace Auth.Abstractions;

/// <summary>Registration credentials.</summary>
public sealed record SignUpRequest(string? Email, string? Password, string? Name, string? PhoneNumber = null,
    string? Username = null, string? DisplayUsername = null)
{
    /// <inheritdoc/>
    public override string ToString() => nameof(SignUpRequest);
}
