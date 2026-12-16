using Auth.SqlServer;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace Auth.AspNetCore;

public static partial class Endpoints
{
    /// <summary>Creates a platform identity from a trusted, offline service scope.</summary>
    public static Task CreatePlatformAdminAsync(this IServiceProvider services, string email,
        string password, CancellationToken cancellation = default) =>
        SetPlatformPasswordAsync(services, email, password, false, cancellation);

    /// <summary>Replaces an existing administrator password from a trusted offline scope and revokes sessions.</summary>
    public static Task ResetPlatformPasswordAsync(this IServiceProvider services, string email,
        string password, CancellationToken cancellation = default) =>
        SetPlatformPasswordAsync(services, email, password, true, cancellation);

    private static async Task SetPlatformPasswordAsync(IServiceProvider services, string email, string password,
        bool reset, CancellationToken cancellation)
    {
        var db = services.GetRequiredService<AuthDb>();
        if (db.Current != null) throw new InvalidOperationException("Use an unbound platform scope.");
        email = AccountEmail.Normalize(email) ?? "";
        if (email.Length == 0 || password.Length is < 15 or > 128 || string.IsNullOrWhiteSpace(password))
            throw new ArgumentException("Provide a valid email and a password of 15 to 128 characters.");

        var check = services.GetRequiredService<AuthProtection>();
        if (await check.ScreenAsync(password, cancellation) != null)
            throw new InvalidOperationException("Platform password rejected or screening unavailable.");

        var hasher = services.GetRequiredService<IPasswordHasher<PlatformAdmin>>();
        var admin = reset
            ? await db.PlatformAdmins.SingleOrDefaultAsync(a => a.Email == email, cancellation)
                ?? throw new InvalidOperationException("Platform administrator not found.")
            : new PlatformAdmin { Email = email };
        if (reset && hasher.VerifyHashedPassword(admin, admin.PasswordHash, password) != PasswordVerificationResult.Failed)
            throw new ArgumentException("Choose a different administrator password.");

        admin.PasswordChangedAt = services.GetRequiredService<TimeProvider>().GetUtcNow();
        admin.PasswordHash = hasher.HashPassword(admin, password);
        if (!reset) db.PlatformAdmins.Add(admin);
        await using var transaction = await db.Database.BeginTransactionAsync(cancellation);
        await db.SaveChangesAsync(cancellation);
        if (reset)
        {
            await db.PlatformSessions.Where(s => s.AdminId == admin.Id).ExecuteDeleteAsync(cancellation);
            await check.ClearFailuresAsync(admin.Email, cancellation);
        }
        await services.GetRequiredService<AuditWriter>().RecordOfflineAsync(admin.Id, reset, cancellation);
        await transaction.CommitAsync(cancellation);
    }
}
