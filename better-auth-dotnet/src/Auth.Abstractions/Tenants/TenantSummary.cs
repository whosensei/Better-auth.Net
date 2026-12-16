namespace Auth.Abstractions;

/// <summary>Platform directory entry.</summary>
public sealed record TenantSummary(Guid Id, string Slug, bool Active);
