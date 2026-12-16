namespace Auth.Core.Users;

/// <summary>Tenant identity derived exclusively from the authenticated session.</summary>
public sealed record TenantUser(Guid TenantId, Guid UserId, UserClassification Classification);
