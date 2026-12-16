namespace Auth.Abstractions;

/// <summary>Provider authorization address.</summary>
public sealed record SocialRedirect(string Url)
{
    /// <inheritdoc/>
    public override string ToString() => nameof(SocialRedirect);
}
