namespace Auth.Abstractions;

/// <summary>Counts cover all matching records before pagination. Next retrieves the next older page.</summary>
public sealed record AuditPage(IReadOnlyList<AuditEntry> Events, long Total, long Failed,
    long Limited, long Pending, long? Next);
