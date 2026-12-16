using Auth.SqlServer;
using Microsoft.EntityFrameworkCore;

namespace Auth.AspNetCore;

internal sealed class AuditSearch(AuthDb db, TimeProvider clock)
{
    internal async Task<AuthResult<AuditPage>> SearchAsync(AuditQuery query, CancellationToken ct)
    {
        if (query.Days is < 1 or > 90 || query.Before <= 0 || query.Search?.Length > 120 ||
            query.Outcome is not (null or "Success" or "Failed" or "Limited" or "Pending"))
            return new(400, null);

        var since = clock.GetUtcNow().AddDays(-query.Days);
        var rows = db.Database.SqlQuery<AuditEntry>($"SELECT * FROM auth.AuditEvents WHERE OccurredAt >= {since}");
        if (query.Tenant != null)
        {
            var tenantId = db.Current!.Id;
            rows = rows.Where(e => e.TenantId == tenantId);
        }
        if (query.SessionsOnly) rows = rows.Where(e => e.SessionIssued);
        if (query.UserId is Guid user) rows = rows.Where(e => e.UserId == user);
        if (query.Outcome != null) rows = rows.Where(e => e.Outcome == query.Outcome);
        if (query.Search?.Trim() is { Length: > 0 } text)
        {
            if (Guid.TryParse(text, out var id))
                rows = rows.Where(e => e.AdminId == id || e.UserId == id || e.ResourceId == id ||
                    e.TenantId == id || e.TraceId == text);
            else
                rows = rows.Where(e => e.Action.Contains(text) || e.Tenant == text || e.Provider == text ||
                    e.Address == text || e.TraceId == text || e.ErrorCode == text);
        }
        var counts = await rows.GroupBy(e => e.Outcome)
            .Select(g => new { Outcome = g.Key, Count = g.LongCount() })
            .ToDictionaryAsync(x => x.Outcome, x => x.Count, ct);
        if (query.Before is long cursor) rows = rows.Where(e => e.Id < cursor);
        var page = await rows.OrderByDescending(e => e.Id).Take(26).ToListAsync(ct);
        long? next = page.Count == 26 ? page[24].Id : null;
        if (next != null) page.RemoveAt(25);
        return new(200, new(page, counts.Values.Sum(), counts.GetValueOrDefault("Failed"),
            counts.GetValueOrDefault("Limited"), counts.GetValueOrDefault("Pending"), next));
    }
}
