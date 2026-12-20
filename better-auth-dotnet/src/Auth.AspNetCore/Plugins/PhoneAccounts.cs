using Auth.SqlServer;
using Microsoft.EntityFrameworkCore;

namespace Auth.AspNetCore;

internal sealed class PhoneAccounts(AuthDb db, CredentialService credentials, CredentialChanges changes,
    AuthProtection protection, TimeProvider clock) : IPhoneAccounts
{
    private Task<User?> OwnerAsync(string number, CancellationToken ct) =>
        db.Users.SingleOrDefaultAsync(u => u.PhoneNumber == number, ct);

    public async Task<PluginUser?> FindAsync(string number, CancellationToken ct) =>
        await OwnerAsync(number, ct) is { } user ? ProfileMapping.Snapshot(user) : null;

    public PluginUser Create(string number, string email, string name) =>
        ProfileMapping.Snapshot(db.Users.Add(new User
        {
            TenantId = db.Current!.Id, PhoneNumber = number, Email = email, Name = name
        }).Entity);

    public Task SaveAsync(CancellationToken ct) => db.SaveChangesAsync(ct);

    public async Task<(PluginUser? User, AuthFailure? Error)> AuthenticateAsync(string number, string password, CancellationToken ct)
    {
        var user = await OwnerAsync(number, ct);
        var check = await credentials.VerifyUserAsync(user, "phone:" + number, password, ct);
        return (check.User == null ? null : ProfileMapping.Snapshot(check.User), check.Error);
    }

    public Task<AuthFailure?> CheckPasswordAsync(string password, CancellationToken ct) =>
        protection.CheckNewPasswordAsync(password, ct);

    private async Task<User?> LocalAsync(PluginUser owner, CancellationToken ct)
    {
        var now = clock.GetUtcNow();
        return await db.Users.SingleOrDefaultAsync(u => u.Id == owner.Id &&
            u.CredentialVersion == owner.CredentialVersion && !(u.SuspendedUntil > now) &&
            !db.Set<DirectoryUser>().Any(d => d.UserId == u.Id), ct);
    }

    public async Task<AuthResult<Confirmation>> ResetAsync(PluginUser owner, string password, CancellationToken ct)
    {
        var user = await LocalAsync(owner, ct);
        if (user?.PhoneNumber == null || !db.Current!.AllowPassword) return new(400, null);
        if (changes.ReusesPassword(user, password)) return AuthProtection.Reused().As<Confirmation>();
        if (!await changes.ChangePasswordAsync(user, password, ct)) return new(409, null);
        await protection.ClearFailuresAsync(user.Email, ct);
        return new(200, new());
    }

    public async Task<AuthResult<Confirmation>> ChangeAsync(PluginUser owner, string? number, CancellationToken ct)
    {
        var user = await LocalAsync(owner, ct);
        if (user == null) return new(403, null);
        user.PhoneNumber = number;
        return await changes.PersistAsync(user, true, ct) ? new(200, new()) : new(409, null);
    }
}
