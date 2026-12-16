namespace Auth.Abstractions.Plugins;

/// <summary>Operation rejection without response data.</summary>
public sealed record AuthFailure(int Status, string? Code = null, int? RetryAfter = null)
{
    /// <summary>Convert this rejection to a typed result.</summary>
    public AuthResult<T> As<T>() => new(Status, default, Code, RetryAfter);
}
