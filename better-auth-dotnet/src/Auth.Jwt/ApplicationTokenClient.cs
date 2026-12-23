using System.Net;
using Auth.Abstractions;

namespace Auth.Jwt;

/// <summary>One in-memory application token pair per tenant session. Share only within that session.</summary>
public sealed class ApplicationTokenClient(TimeProvider clock, TimeSpan refreshAhead, bool renewSession = true)
{
    private readonly SemaphoreSlim gate = new(1, 1);
    private TokenPair? pair;
    private bool rejected;
    private readonly TimeSpan lead = refreshAhead >= TimeSpan.Zero ? refreshAhead :
        throw new ArgumentOutOfRangeException(nameof(refreshAhead));

    /// <summary>Call a trusted read endpoint, refreshing on demand and retrying a 401 only once.
    /// The callback must construct a fresh, replay-safe GET request for each attempt.</summary>
    public async Task<HttpResponseMessage> GetAsync(IApplicationTokenService tokens,
        Func<string, CancellationToken, Task<HttpResponseMessage>> sendGet, CancellationToken cancellation = default)
    {
        var first = await AcquireAsync(tokens, null, cancellation);
        if (first.Value == null) return new((HttpStatusCode)first.StatusCode);
        var response = await sendGet(first.Value.AccessToken, cancellation);
        if (response.StatusCode != HttpStatusCode.Unauthorized) return response;

        response.Dispose();
        var retry = await AcquireAsync(tokens, first.Value, cancellation);
        return retry.Value == null ? new((HttpStatusCode)retry.StatusCode)
            : await sendGet(retry.Value.AccessToken, cancellation);
    }

    private async Task<AuthResult<TokenPair>> AcquireAsync(IApplicationTokenService tokens,
        TokenPair? failed, CancellationToken cancellation)
    {
        await gate.WaitAsync(cancellation);
        try
        {
            var now = clock.GetUtcNow();
            if (rejected || pair?.RefreshExpiresAt <= now)
                return new(401, null);
            if (pair != null && (failed == null ? pair.ExpiresAt - now > lead :
                !ReferenceEquals(pair, failed) && pair.ExpiresAt > now))
                return new(200, pair);

            var result = pair == null
                ? await tokens.ExchangeAsync(cancellation)
                : await tokens.RefreshAsync(new(pair.RefreshToken) { RenewSession = renewSession }, cancellation);
            if (result.StatusCode == 401)
            {
                rejected = true;
                pair = null;
            }
            else if (result.IsSuccess) pair = result.Value;
            return result;
        }
        finally
        {
            gate.Release();
        }
    }
}
