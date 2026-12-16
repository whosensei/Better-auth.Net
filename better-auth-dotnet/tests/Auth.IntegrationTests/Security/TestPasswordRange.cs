using System.Net;
using System.Security.Cryptography;
using System.Text;
using Shouldly;

namespace Auth.IntegrationTests;

internal sealed class TestPasswordRange : HttpMessageHandler
{
    internal const string Compromised = "fixture-known-breached-value";
    internal const string Offline = "fixture-range-unavailable";
    internal const string Custom = "fixture-company-restricted";
    internal static readonly HashSet<string> CustomHashes = [Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(Custom)))];

    private static string Digest(string input) => Convert.ToHexString(SHA1.HashData(Encoding.UTF8.GetBytes(input)));

    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellation)
    {
        request.Method.ShouldBe(HttpMethod.Get);
        request.Content.ShouldBeNull();
        request.RequestUri!.AbsoluteUri.ShouldMatch("^https://api[.]pwnedpasswords[.]com/range/[A-F0-9]{5}$");
        request.Headers.GetValues("Add-Padding").Single().ShouldBe("true");
        var prefix = request.RequestUri.Segments.Last();
        if (prefix == Digest(Offline)[..5])
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.ServiceUnavailable));
        var suffix = prefix == Digest(Compromised)[..5] ? Digest(Compromised)[5..] : new string('B', 35);
        return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent(suffix + ":123\r\n" + new string('0', 35) + ":0\r\n")
        });
    }
}
