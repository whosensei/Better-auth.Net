using Auth.GuestAccess;
using Auth.SqlServer;
using Microsoft.EntityFrameworkCore;

internal static class Feedback
{
    internal static void MapFeedback(this WebApplication app)
    {
        app.MapGet("/api/feedback/ratings", () => Results.Ok(new[] { 1, 2, 3, 4, 5 })).AllowGuest();
        app.MapPost("/api/feedback", async (Rating input, HttpContext http, AuthDb db, CancellationToken ct) =>
        {
            if (input.Value is < 1 or > 5) return Results.BadRequest();
            var tenant = Guid.Parse(http.User.FindFirst("tenant_id")!.Value);
            await db.Database.ExecuteSqlInterpolatedAsync(
                $"INSERT dbo.Feedback (TenantId, Rating) VALUES ({tenant}, {input.Value})", ct);
            return Results.NoContent();
        }).AllowGuest();
    }

    private sealed record Rating(int Value);
}
