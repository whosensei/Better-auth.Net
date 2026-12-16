using Auth.SqlServer;

namespace Auth.AspNetCore;

// One instance per operation. Only internal names and validated settings belong in details.
internal sealed class AuditSubject : PluginAudit
{
    internal bool Issued { get; set; }

    internal void CapturePolicy(AuthDb db)
    {
        var changes = db.Entry(db.Current!).Properties
            .Where(p => p.IsModified && p.Metadata.ClrType is var type &&
                (type == typeof(bool) || type == typeof(bool?) || type == typeof(int) || type == typeof(int?)))
            .Select(p => $"{p.Metadata.Name} {p.OriginalValue ?? "inherited"} → {p.CurrentValue ?? "inherited"}");
        Details = string.Join(", ", changes);
    }
}
