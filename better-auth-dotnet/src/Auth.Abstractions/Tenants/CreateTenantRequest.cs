namespace Auth.Abstractions;

/// <summary>Registration mode takes precedence over AllowRegistration.</summary>
public sealed record CreateTenantRequest(string? Slug, bool AllowRegistration = false, string? RegistrationMode = null);
