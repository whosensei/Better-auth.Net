using System.Text.Json;

namespace Auth.Social;

internal sealed record OAuthGrant(string Access, DateTimeOffset? Expires, string? Refresh,
    DateTimeOffset? RefreshExpires, string[] Scopes)
{
    public override string ToString() => nameof(OAuthGrant);

    internal static OAuthGrant? Read(JsonElement body, DateTimeOffset now, string requested, TimeSpan? fallback = null)
    {
        string? Text(string name) => body.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String
            && !string.IsNullOrWhiteSpace(value.GetString()) ? value.GetString() : null;
        DateTimeOffset? Expiry(string name)
        {
            if (!body.TryGetProperty(name, out var value)) return null;
            if (!int.TryParse(value.ToString(), out var seconds) || seconds < 0) throw new JsonException();
            return now.AddSeconds(seconds);
        }

        if (body.ValueKind != JsonValueKind.Object || Text("access_token") is not { } access) return null;
        return new(access, Expiry("expires_in") ?? (fallback.HasValue ? now.Add(fallback.Value) : null), Text("refresh_token"), Expiry("refresh_token_expires_in"),
            (Text("scope") ?? requested).Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries)
                .Distinct(StringComparer.Ordinal).ToArray());
    }

    internal OAuthGrant WithPrevious(OAuthGrant? previous) => previous == null || Refresh != null ? this :
        this with { Refresh = previous.Refresh, RefreshExpires = RefreshExpires ?? previous.RefreshExpires };
}
