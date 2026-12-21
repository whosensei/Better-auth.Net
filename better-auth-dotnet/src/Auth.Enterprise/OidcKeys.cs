namespace Auth.Enterprise;

using Microsoft.IdentityModel.Tokens;

internal sealed class OidcKeys
{
    private sealed class Entry
    {
        internal readonly SemaphoreSlim Gate = new(1);
        internal long LastUse;
        internal DateTimeOffset Loaded, Attempted;
        internal IList<SecurityKey>? Keys;
    }

    private readonly Dictionary<(Guid, string, string), Entry> entries = [];
    private long sequence;

    internal async Task<IList<SecurityKey>> GetAsync(Guid tenant, EnterpriseProvider provider, HttpClient http,
        DateTimeOffset now, IList<SecurityKey>? rejected, CancellationToken ct)
    {
        var endpoint = provider.Oidc!.Keys;
        var key = (tenant, provider.Policy, endpoint.AbsoluteUri);
        Entry entry;
        lock (entries)
        {
            if (!entries.TryGetValue(key, out entry!))
            {
                if (entries.Count >= 100) entries.Remove(entries.MinBy(pair => pair.Value.LastUse).Key);
                entries[key] = entry = new();
            }
            entry.LastUse = ++sequence;
        }

        await entry.Gate.WaitAsync(ct);
        try
        {
            if (entry.Keys != null && now < entry.Loaded.AddMinutes(10) &&
                (!ReferenceEquals(entry.Keys, rejected) || now < entry.Attempted.AddSeconds(30)))
                return entry.Keys;

            entry.Attempted = now;
            var keys = new JsonWebKeySet(await http.GetStringAsync(endpoint, ct)).GetSigningKeys();
            if (keys.Count == 0) throw new SecurityTokenException("Missing OIDC signing keys.");
            entry.Loaded = now;
            return entry.Keys = keys;
        }
        finally { entry.Gate.Release(); }
    }
}
