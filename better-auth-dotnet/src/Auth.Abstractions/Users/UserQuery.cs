namespace Auth.Abstractions;

/// <summary>Tenant directory filters. Search matches name or email. Sort by email, name or id.</summary>
public sealed record UserQuery(int Offset = 0, int Limit = 100, string? Search = null, string? Email = null,
    bool? Suspended = null, bool? Verified = null, bool? External = null, bool? TwoFactor = null,
    string Sort = "email", bool Descending = false);
