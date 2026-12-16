namespace Auth.Abstractions;

/// <summary>Outcome of an in-process operation. Failures never contain a success payload.</summary>
public sealed record AuthResult<T>(int StatusCode, T? Value, string? ErrorCode = null, int? RetryAfterSeconds = null)
{
    /// <inheritdoc/>
    public override string ToString() => $"AuthResult ({StatusCode})";

    /// <summary>Whether the operation completed successfully. A sign-in may still require MFA.</summary>
    public bool IsSuccess => StatusCode is >= 200 and < 300;
}
