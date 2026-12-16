namespace Auth.Core.Sessions;

/// <summary>Binding between a signed access token and its authenticating session.</summary>
public sealed record AccessTokenSubject(Guid TenantId, Guid UserId, Guid SessionId);
