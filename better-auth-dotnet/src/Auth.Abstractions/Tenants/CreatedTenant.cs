namespace Auth.Abstractions;

/// <summary>New workspace identity.</summary>
public sealed record CreatedTenant(Guid Id, string Slug, bool AllowRegistration);
