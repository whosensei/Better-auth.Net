namespace Auth.Abstractions;

/// <summary>Recorded operation. UserId is the affected account, including on failed attempts.</summary>
public sealed record AuditEntry(long Id, DateTimeOffset OccurredAt, Guid? TenantId, string? Tenant,
    string Action, string Outcome, int Status, string? ErrorCode, Guid? AdminId, Guid? UserId,
    Guid? ResourceId, string? Provider, string? Address, string Source, string TraceId, string? Details, bool SessionIssued);
