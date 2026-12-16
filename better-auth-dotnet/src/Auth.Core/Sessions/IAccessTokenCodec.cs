namespace Auth.Core.Sessions;

/// <summary>Optional access token format for server-backed tenant sessions.</summary>
public interface IAccessTokenCodec
{
    /// <summary>Issue a signed representation of the session binding.</summary>
    string Issue(AccessTokenSubject subject, DateTimeOffset issuedAt, DateTimeOffset expiresAt);

    /// <summary>Return the verified identity for this tenant or null for invalid tokens.</summary>
    Task<AccessTokenSubject?> ValidateAsync(string token, Guid tenantId, DateTimeOffset now);
}
