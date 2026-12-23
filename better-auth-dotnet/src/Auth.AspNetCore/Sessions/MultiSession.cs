using System.Security.Cryptography;
using Auth.SqlServer;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace Auth.AspNetCore;

public static partial class Endpoints
{
    /// <summary>Remember up to the specified number of tenant accounts per client, including the active one.</summary>
    public static IServiceCollection AddAuthMultiSession(this IServiceCollection services, int maximumSessions = 5)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(maximumSessions, 1);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(maximumSessions, 10);
        services.AddDataProtection();
        services.AddSingleton(new DeviceSlots(maximumSessions));
        services.AddScoped<MultiSession>();
        return services.AddScoped<IMultiSessionService, MultiSessionService>();
    }
}

internal sealed record DeviceSlots(int Count);

internal sealed class MultiSession(AuthDb db, SessionReader reader, IDataProtectionProvider protection, DeviceSlots slots)
{
    private sealed record Held(int Slot, string Token, Session Session);

    private static string Name(OperationContext client, int slot) =>
        $"{client.Bearer?.CookieName ?? SessionCookie.Name}.device_{slot}";

    private IDataProtector Protector(OperationContext client, int slot) =>
        protection.CreateProtector("Auth.MultiSession.v1", db.Current!.Id.ToString("N"), Name(client, slot));

    private Dictionary<string, (int Slot, string Token)> Read(OperationContext client)
    {
        var tokens = new Dictionary<string, (int, string)>();
        for (var slot = 0; slot < slots.Count; slot++)
        {
            if (client.Read(Name(client, slot)) is not { } value) continue;
            try
            {
                var token = Protector(client, slot).Unprotect(value);
                tokens.TryAdd(OpaqueToken.Hash(token), (slot, token));
            }
            catch (CryptographicException)
            {
                // A damaged cookie or retired protection key conveys no authority.
            }
        }
        return tokens;
    }

    private async Task<List<Held>> LiveAsync(OperationContext client)
    {
        var tokens = Read(client);
        if (tokens.Count == 0) return [];
        var hashes = tokens.Keys.ToArray();
        var sessions = await reader.Active().Include(s => s.User)
            .Where(s => s.PlatformSessionHash == null && hashes.Contains(s.TokenHash))
            .ToListAsync(client.Cancellation);
        return sessions.Select(s => new Held(tokens[s.TokenHash].Slot, tokens[s.TokenHash].Token, s))
            .OrderBy(h => h.Slot).ToList();
    }

    // Renewal must never allocate a slot or evict a different account.
    internal void RenewSlot(OperationContext client, Session session, string token, DateTimeOffset? expires)
    {
        if (client.HasAuthorization || !Read(client).TryGetValue(session.TokenHash, out var held)) return;
        client.Store(Name(client, held.Slot), Protector(client, held.Slot).Protect(token), expires);
    }

    internal async Task RememberAsync(OperationContext client, Session session, string token, DateTimeOffset? expires)
    {
        if (client.HasAuthorization) return;
        var live = await LiveAsync(client);
        var same = live.FirstOrDefault(h => h.Session.UserId == session.UserId);
        var slot = same?.Slot ?? Enumerable.Range(0, slots.Count)
            .FirstOrDefault(i => live.All(h => h.Slot != i), -1);
        if (slot < 0) slot = live.MinBy(h => h.Session.CreatedAt)!.Slot;
        var value = Protector(client, slot).Protect(token);
        var previous = live.FirstOrDefault(h => h.Slot == slot);
        if (previous != null && previous.Session.Id != session.Id)
        {
            var previousId = previous.Session.Id;
            await db.Sessions.Where(s => s.Id == previousId && s.PlatformSessionHash == null)
                .ExecuteDeleteAsync(client.Cancellation);
        }
        client.Store(Name(client, slot), value, expires);
    }

    internal async Task SignOutAsync(OperationContext client, Session? current)
    {
        var hashes = Read(client).Keys.ToList();
        if (current != null) hashes.Add(current.TokenHash);
        if (hashes.Count > 0)
            await db.Sessions.Where(s => s.PlatformSessionHash == null && hashes.Contains(s.TokenHash))
                .ExecuteDeleteAsync(client.Cancellation);
        for (var slot = 0; slot < slots.Count; slot++)
            if (client.Read(Name(client, slot)) != null) client.Clear(Name(client, slot));
    }

    private static CurrentSession Describe(Held held, bool active) =>
        new(ProfileMapping.Profile(held.Session.User), ProfileMapping.Session(held.Session, active ? held.Session.Id : Guid.Empty));

    internal async Task<AuthResult<IReadOnlyList<CurrentSession>>> ListAsync(OperationContext client)
    {
        if (client.HasAuthorization) return new(401, null);
        var live = await LiveAsync(client);
        var current = SessionCookie.Read(client);
        return new(200, live.Select(h => Describe(h, h.Token == current)).ToArray());
    }

    private static void Activate(OperationContext client, Held held)
    {
        client.Audit.UserId = held.Session.UserId;
        SessionCookie.Write(client, held.Token, held.Session.TransientCookie ? null : held.Session.ExpiresAt);
    }

    internal async Task<AuthResult<CurrentSession>> ActivateAsync(OperationContext client, Guid id)
    {
        if (client.HasAuthorization) return new(401, null);
        var target = (await LiveAsync(client)).SingleOrDefault(h => h.Session.Id == id);
        if (target == null) return new(401, null);
        Activate(client, target);
        return new(200, Describe(target, true));
    }

    internal async Task<AuthResult<Confirmation>> RevokeAsync(OperationContext client, Guid id)
    {
        if (client.HasAuthorization) return new(401, null);
        var live = await LiveAsync(client);
        var target = live.SingleOrDefault(h => h.Session.Id == id);
        if (target == null) return new(401, null);
        var deleted = await db.Sessions.Where(s => s.Id == id && s.TokenHash == target.Session.TokenHash)
            .ExecuteDeleteAsync(client.Cancellation);
        if (deleted == 0) return new(401, null);
        client.Clear(Name(client, target.Slot));
        if (SessionCookie.Read(client) == target.Token)
        {
            if (live.FirstOrDefault(h => h != target) is { } next) Activate(client, next);
            else SessionCookie.Clear(client);
        }
        client.Audit.UserId = target.Session.UserId;
        return new(200, new Confirmation());
    }
}
