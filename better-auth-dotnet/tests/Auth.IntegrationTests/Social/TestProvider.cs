using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using Auth.Social;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace Auth.IntegrationTests;

// Only compiled into test hosts. Exercises the real token exchange, PKCE and signature validation.
internal sealed class TestProvider : HttpMessageHandler
{
    internal static readonly Guid DirectoryId = Guid.Parse("11111111-2222-3333-4444-555555555555");
    private static readonly RsaSecurityKey Key = new(RSA.Create(2048)) { KeyId = "fixture" };

    internal static SocialPolicy Policy(Uri callback, bool require = true) => new()
    {
        Callback = callback, Google = new("google-test", "fixture-secret") { RequestOfflineAccess = true },
        Microsoft = new("microsoft-test", "fixture-secret"), MicrosoftDirectoryId = DirectoryId,
        RequireMfa = require
    };

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellation)
    {
        if (request.Method == HttpMethod.Get)
        {
            if (request.RequestUri!.AbsolutePath.EndsWith("/userinfo", StringComparison.Ordinal))
            {
                var header = request.Headers.Authorization;
                if (header?.Scheme != "Bearer" || header.Parameter is not { } access ||
                    !access.StartsWith("profile-", StringComparison.Ordinal))
                    return new HttpResponseMessage(HttpStatusCode.Unauthorized);
                var subject = Encoding.UTF8.GetString(Base64UrlEncoder.DecodeBytes(access[8..]));
                return Json(new { sub = subject, name = "Mira", email = subject, email_verified = true,
                    picture = "https://example.test/mira.png", private_data = "hidden" });
            }
            var key = Key.Rsa.ExportParameters(false);
            return Json(new { keys = new[] { new { kty = "RSA", kid = Key.KeyId, use = "sig",
                n = Base64UrlEncoder.Encode(key.Modulus!), e = Base64UrlEncoder.Encode(key.Exponent!) } } });
        }

        var data = QueryHelpers.ParseQuery(await request.Content!.ReadAsStringAsync(cancellation));
        var microsoft = request.RequestUri!.Host == "login.microsoftonline.com";
        var client = microsoft ? "microsoft-test" : "google-test";
        if (data["grant_type"] == "refresh_token" && data["client_id"] == client &&
            data["client_secret"] == "fixture-secret")
        {
            if (microsoft && !data["scope"].ToString().Contains("offline_access", StringComparison.Ordinal))
                return new HttpResponseMessage(HttpStatusCode.BadRequest);
            if (data["refresh_token"].ToString().StartsWith("signed:", StringComparison.Ordinal))
                return Json(new { access_token = "renewed", id_token = data["refresh_token"].ToString()[7..], expires_in = 60 });
            if (data["refresh_token"] == client + "-initial")
                return Json(new { access_token = client + "-second", expires_in = 60, refresh_token = client + "-rotated" });
            if (data["refresh_token"] == client + "-rotated")
                return Json(new { access_token = client + "-third", expires_in = 60 });
            return new HttpResponseMessage(HttpStatusCode.BadRequest);
        }
        var parts = data["code"].ToString().Split('|');
        var challenge = Base64UrlEncoder.Encode(SHA256.HashData(Encoding.ASCII.GetBytes(data["code_verifier"].ToString())));
        if (parts.Length != 4 || parts[1] != challenge || data["client_id"] != client ||
            data["client_secret"] != "fixture-secret" || data["grant_type"] != "authorization_code")
            return new HttpResponseMessage(HttpStatusCode.BadRequest);

        var scenario = parts[3];
        if (scenario == "missing") return Json(new { });
        if (scenario == "offline") throw new HttpRequestException();
        var issuer = microsoft ? $"https://login.microsoftonline.com/{DirectoryId}/v2.0" : "https://accounts.google.com";
        var token = new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            Issuer = scenario == "issuer" ? "https://wrong.test" : issuer,
            Audience = scenario == "audience" ? "wrong" : client,
            NotBefore = DateTime.UtcNow.AddMinutes(-10),
            IssuedAt = DateTime.UtcNow.AddMinutes(-10),
            Expires = DateTime.UtcNow.AddMinutes(scenario == "expired" ? -5 : 5),
            Claims = new Dictionary<string, object>
            {
                ["nonce"] = scenario == "nonce" ? "wrong" : parts[0],
                ["tid"] = scenario == "directory" ? Guid.Empty.ToString() : DirectoryId.ToString(),
                ["sub"] = scenario == "replacement" ? "another-subject" : parts[2], ["name"] = "Mira", ["email"] = scenario == "mismatch" ? "other@example.test" : parts[2],
                ["hd"] = scenario == "third-party" ? "" : "example.test",
                ["email_verified"] = true, ["amr"] = new[] { "mfa" }
            },
            SigningCredentials = new SigningCredentials(Key, SecurityAlgorithms.RsaSha256)
        });
        if (scenario == "signature")
            token = token[..(token.LastIndexOf('.') + 1)] + Base64UrlEncoder.Encode(new byte[256]);
        if (scenario is "profile" or "wrong-profile")
            return Json(new { id_token = token, access_token = "profile-" +
                Base64UrlEncoder.Encode(scenario == "profile" ? parts[2] : "wrong"), expires_in = 60 });
        if (scenario is "signed-refresh" or "mismatched-refresh")
        {
            var refreshed = new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
            {
                Issuer = issuer, Audience = client,
                Claims = new Dictionary<string, object> { ["sub"] = scenario == "signed-refresh" ? parts[2] : "other" },
                SigningCredentials = new SigningCredentials(Key, SecurityAlgorithms.RsaSha256)
            });
            return Json(new { id_token = token, access_token = "original", expires_in = 600, refresh_token = "signed:" + refreshed });
        }
        if (scenario == "identity-only") return Json(new { id_token = token });
        return Json(new { id_token = token, access_token = client + "-first", expires_in = 60,
            scope = "openid email", refresh_token = scenario == "no-refresh" ? null : client + "-initial" });
    }

    private static HttpResponseMessage Json(object value) => new(HttpStatusCode.OK) { Content = JsonContent.Create(value) };
}
