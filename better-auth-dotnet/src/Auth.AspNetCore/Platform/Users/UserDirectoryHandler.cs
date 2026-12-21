using Auth.SqlServer;
using Microsoft.EntityFrameworkCore;

namespace Auth.AspNetCore;

internal sealed class UserDirectoryHandler(AuthDb db, TimeProvider clock)
{
    private static IQueryable<UserSummary> Project(IQueryable<User> query, DateTimeOffset now)
    {
        return query.Select(u => new UserSummary(u.Id, u.Name, u.Email, u.EmailVerified,
            u.IsExternal, u.ExternalType, u.TwoFactorEnabled, u.SuspendedUntil > now,
            u.SuspendedUntil > now && u.SuspendedUntil != DateTimeOffset.MaxValue ? u.SuspendedUntil : null,
            u.SuspendedUntil > now ? u.SuspensionReason : null, u.Image, u.Username, u.DisplayUsername));
    }

    internal async Task<AuthResult<UserSummary>> GetAsync(Guid id, CancellationToken ct) =>
        await Project(db.Users.Where(u => u.Id == id), clock.GetUtcNow()).SingleOrDefaultAsync(ct) is { } user ? new(200, user) : new(404, null);

    internal async Task<AuthResult<UserPage>> ListAsync(UserQuery input, CancellationToken ct)
    {
        if (input.Limit is < 1 or > 100 || input.Offset < 0 || input.Search?.Length > 254 ||
            input.Email?.Length > 254 || input.Sort is not ("name" or "email" or "id")) return new(400, null);
        var now = clock.GetUtcNow();
        var users = db.Users.AsNoTracking();
        if (!string.IsNullOrWhiteSpace(input.Email)) users = users.Where(u => u.Email == input.Email.Trim());
        if (!string.IsNullOrWhiteSpace(input.Search))
        {
            var term = input.Search.Trim();
            users = users.Where(u => u.Name.Contains(term) || u.Email.Contains(term));
        }
        if (input.Suspended is bool suspended) users = suspended
            ? users.Where(u => u.SuspendedUntil > now)
            : users.Where(u => u.SuspendedUntil == null || u.SuspendedUntil <= now);
        if (input.Verified is bool verified) users = users.Where(u => u.EmailVerified == verified);
        if (input.External is bool external) users = users.Where(u => u.IsExternal == external);
        if (input.TwoFactor is bool factor) users = users.Where(u => u.TwoFactorEnabled == factor);
        var total = await users.CountAsync(ct);
        var ordered = (input.Sort, input.Descending) switch
        {
            ("name", true) => users.OrderByDescending(u => u.Name),
            ("name", false) => users.OrderBy(u => u.Name),
            ("id", true) => users.OrderByDescending(u => u.Id),
            ("id", false) => users.OrderBy(u => u.Id),
            (_, true) => users.OrderByDescending(u => u.Email),
            _ => users.OrderBy(u => u.Email)
        };
        var page = await Project(ordered.ThenBy(u => u.Id).Skip(input.Offset).Take(input.Limit), now).ToArrayAsync(ct);
        return new(200, new(page, total, input.Offset, input.Limit));
    }
}
