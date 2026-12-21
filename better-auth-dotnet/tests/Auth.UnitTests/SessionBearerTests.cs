using System.Security.Cryptography;
using Auth.AspNetCore;
using Auth.Core.Credentials;
using Microsoft.AspNetCore.Http;
using Shouldly;

namespace Auth.UnitTests;

public class SessionBearerTests
{
    [Fact]
    public void AcceptsEncodedAndDecodedSignaturesAndRotatesKeys()
    {
        var old = RandomNumberGenerator.GetBytes(32);
        var key = RandomNumberGenerator.GetBytes(32);
        var token = OpaqueToken.Generate();
        var original = new SessionBearer(old, new());
        var signed = original.Sign(token);
        var rotation = new SessionBearer(key, new() { RequireSignature = true, PreviousSigningKeys = [old] });
        var retired = new SessionBearer(key, new() { RequireSignature = true });
        (rotation.Decode(Uri.EscapeDataString(signed)) == token).ShouldBeTrue();
        (rotation.Decode(signed) == token).ShouldBeTrue();
        (original.Decode(token) == token).ShouldBeTrue();
        (rotation.Decode(token) == null).ShouldBeTrue();
        (retired.Decode(signed) == null).ShouldBeTrue();
        (retired.Decode(rotation.Sign(token)) == token).ShouldBeTrue();
        (rotation.Decode(OpaqueToken.Generate() + signed[OpaqueToken.Length..]) == null).ShouldBeTrue();
        (rotation.Decode(token + "." + new string('%', 44)) == null).ShouldBeTrue();
    }

    [Fact]
    public void ConfigurationRejectsShortKeysAndInvalidCookieNames()
    {
        var key = RandomNumberGenerator.GetBytes(32);
        Should.Throw<ArgumentException>(() => new SessionBearer([], new()));
        Should.Throw<ArgumentException>(() => new SessionBearer(key, new() { PreviousSigningKeys = [[]] }));
        Should.Throw<ArgumentException>(() => new SessionBearer(key, new() { CookiePrefix = "bad;name" }));
    }

    [Fact]
    public void PublishingMergesExposedHeadersAndClearingRemovesTheCredential()
    {
        var http = new DefaultHttpContext();
        http.Request.Scheme = "https";
        http.Request.Host = new HostString("one.example.test");
        http.Response.Headers.AccessControlExposeHeaders = "ETag, X-Trace";
        var client = Auth.AspNetCore.WebClient.Open(http, "example.test");
        client.Bearer = new SessionBearer(RandomNumberGenerator.GetBytes(32), new());
        SessionCookie.Write(client, OpaqueToken.Generate(), null);
        http.Response.Headers.ContainsKey(SessionBearer.Header).ShouldBeFalse();
        client.Publish();
        http.Response.Headers.ContainsKey(SessionBearer.Header).ShouldBeTrue();
        var exposed = http.Response.Headers.GetCommaSeparatedValues("Access-Control-Expose-Headers");
        exposed.ShouldBe(new[] { "ETag", "X-Trace", SessionBearer.Header });
        SessionCookie.Clear(client);
        client.Publish();
        http.Response.Headers.ContainsKey(SessionBearer.Header).ShouldBeFalse();
    }
}
