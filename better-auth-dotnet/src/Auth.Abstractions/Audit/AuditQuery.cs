namespace Auth.Abstractions;

/// <summary>Search the last 1–90 days. Before is an exclusive event cursor. Filters apply together.</summary>
public sealed record AuditQuery(string? Tenant = null, int Days = 7, string? Outcome = null,
    string? Search = null, long? Before = null, Guid? UserId = null, bool SessionsOnly = false);
