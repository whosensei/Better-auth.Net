using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography.Xml;
using System.Text;
using System.Text.Json;
using System.Xml;
using Auth.Abstractions;
using Auth.Enterprise;
using Auth.Core.Credentials;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;

namespace Auth.IntegrationTests;

public sealed partial class ModuleTests
{
    private async Task<AuthResult<SignInOutcome>> Login(string email, string scenario = "ok", string provider = "oidc", string slug = "one")
    {
        using var scope = Scope(slug);
        var service = scope.ServiceProvider.GetRequiredService<IEnterpriseService>();
        var url = (await service.BeginAsync(new(provider), Ct)).Value!;
        var query = QueryHelpers.ParseQuery(url.Query);
        var code = $"{query["nonce"]}|{query["code_challenge"]}|{email}|{scenario}";
        var callback = new EnterpriseCallback(provider, query["state"].ToString(), code);
        var result = await service.CompleteAsync(callback, Ct);
        (await service.CompleteAsync(callback, Ct)).IsSuccess.ShouldBeFalse();
        return result;
    }

    [Fact]
    public async Task AdminOnlyFirstLoginUsesExistingAccountAndPinsSubject()
    {
        const string email = "precreated@example.test";
        const string route = "/api/platform/tenants/closed/users";
        Task<AuthResult<SignInOutcome>> Existing(string scenario = "ok") =>
            Login(email, scenario, "existing", "closed");
        (await Existing()).StatusCode.ShouldBe(403);
        using var admin = fixture.Client("admin");
        var login = await admin.PostAsJsonAsync("/api/platform/sign-in/email",
            new { email = "owner@example.test", password = "platform-test-password" }, Ct);
        admin.DefaultRequestHeaders.Add("Cookie", login.Headers.GetValues("Set-Cookie").Single().Split(';')[0]);
        var settings = await admin.PostAsJsonAsync("/api/platform/tenants/closed/settings",
            new { registrationMode = "admin-only", allowPassword = false, googleEnabled = false, microsoftEnabled = false }, Ct);
        settings.EnsureSuccessStatusCode();
        (await settings.Content.ReadFromJsonAsync<TenantSettings>(Ct))!.FirstLoginSsoDomains.ShouldBe(["example.test"]);
        (await admin.PostAsJsonAsync(route, new { email = "bob@outside.test", name = "Bob" }, Ct))
            .StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        var created = await admin.PostAsJsonAsync(route, new { email, name = "Bob" }, Ct);
        created.EnsureSuccessStatusCode();
        var id = (await created.Content.ReadFromJsonAsync<UserResponse>(Ct))!.Id;
        (await Login(email, provider: "oidc", slug: "closed")).StatusCode.ShouldBe(403);
        (await Login(email, provider: "managed", slug: "closed")).StatusCode.ShouldBe(403);
        (await Login(email, provider: "existing")).StatusCode.ShouldBe(403);
        (await Existing("signature")).StatusCode.ShouldBe(401);
        var first = (await Existing()).Value!.User!;
        first.Id.ShouldBe(id);
        first.EmailVerified.ShouldBeTrue();
        (await Existing()).Value!.User!.Id.ShouldBe(id);
        (await Existing("replacement")).StatusCode.ShouldBe(403);
        (await Existing("mismatch")).Value!.User!.Email.ShouldBe(email);
        using var scope = Scope("closed");
        var service = scope.ServiceProvider.GetRequiredService<IEnterpriseService>();
        foreach (var persistent in new[] { false, true })
        {
            var xml = Response(null, "https://closed.example.test/api/auth/sso/saml2/sp/acs/saml", email, persistent);
            var saml = await service.CompleteAsync(new("saml", "", Convert.ToBase64String(Encoding.UTF8.GetBytes(xml)), true), Ct);
            saml.StatusCode.ShouldBe(persistent ? 200 : 403);
            if (persistent) saml.Value!.User!.Id.ShouldBe(id);
        }
        (await admin.PostAsJsonAsync($"{route}/{id}/suspend", new { }, Ct)).EnsureSuccessStatusCode();
        (await Existing()).StatusCode.ShouldBe(403);
    }

    [Fact]
    public async Task FirstLoginDoesNotClaimPublicSignups()
    {
        const string email = "self-created@example.test";
        using var client = fixture.Client("one");
        (await client.PostAsJsonAsync("sign-up/email", new { email, name = "Sam", password = "new-user-password" }, Ct))
            .EnsureSuccessStatusCode();
        (await Login(email, provider: "existing")).StatusCode.ShouldBe(403);
    }

    [Fact]
    public async Task OidcChecksProofAndBinding()
    {
        const string email = "oidc@example.test";
        foreach (var failure in new[] { "signature", "nonce", "expired", "issuer", "audience", "missing", "offline", "multi-missing", "multi-wrong", "wrong-party", "no-iat" })
            (await Login(email, failure)).StatusCode.ShouldBe(401);
        (await Login("user@wrong.test")).StatusCode.ShouldBe(401);
        (await Login(email)).StatusCode.ShouldBe(200);
        (await Login(email)).StatusCode.ShouldBe(200);
        (await Login(email, "multi")).StatusCode.ShouldBe(200);
        (await Login(email, "mismatch")).StatusCode.ShouldBe(403);
        (await Login(email, provider: "managed")).StatusCode.ShouldBe(403);
    }

    [Fact]
    public async Task OidcCachesKeysAndRefreshesAfterRotation()
    {
        const string email = "rotation@example.test";
        var keys = fixture.SigningKeys;
        (await Login(email)).StatusCode.ShouldBe(200);
        var reads = keys.Reads;
        (await Login(email)).StatusCode.ShouldBe(200);
        keys.Rotate("next");
        fixture.Advance(TimeSpan.FromSeconds(31));
        (await Login(email)).StatusCode.ShouldBe(200);
        keys.Reads.ShouldBe(reads + 1);
        keys.Rotate("next");
        (await Login(email)).StatusCode.ShouldBe(401);
        keys.Reads.ShouldBe(reads + 1);
        fixture.Advance(TimeSpan.FromSeconds(31));
        (await Login(email)).StatusCode.ShouldBe(200);
        keys.Reads.ShouldBe(reads + 2);
        fixture.Advance(TimeSpan.FromSeconds(31));
        keys.Offline = true;
        try
        {
            (await Login(email, "signature")).StatusCode.ShouldBe(401);
            keys.Reads.ShouldBe(reads + 3);
            (await Login(email)).StatusCode.ShouldBe(200);
        }
        finally { keys.Offline = false; }
    }

    [Fact]
    public async Task SignedSamlRoundTrip()
    {
        using var scope = Scope();
        var service = scope.ServiceProvider.GetRequiredService<IEnterpriseService>();
        (await service.MetadataAsync("saml", Ct)).Value!.ShouldContain("AssertionConsumerService");
        (await service.BeginAsync(new("missing"), Ct)).StatusCode.ShouldBe(404);
        foreach (var tamper in new[] { true, false })
        {
            var url = (await service.BeginAsync(new("saml"), Ct)).Value!;
            var query = QueryHelpers.ParseQuery(url.Query);
            using var compressed = new MemoryStream(Convert.FromBase64String(query["SAMLRequest"].ToString()));
            using var deflate = new System.IO.Compression.DeflateStream(compressed, System.IO.Compression.CompressionMode.Decompress);
            var doc = new XmlDocument { XmlResolver = null };
            doc.Load(deflate);
            var request = doc.DocumentElement!;
            var response = Response(request.GetAttribute("ID"), request.GetAttribute("AssertionConsumerServiceURL"));
            if (tamper) response = response.Replace("staff@example.test", "other@example.test");
            var result = await service.CompleteAsync(new("saml", query["RelayState"].ToString(),
                Convert.ToBase64String(Encoding.UTF8.GetBytes(response)), true), Ct);
            result.StatusCode.ShouldBe(tamper ? 401 : 200);
        }
    }

    private static string Response(string? id, string acs, string email = "staff@example.test", bool persistent = false, bool mapped = false)
    {
        var format = persistent ? " Format=\"urn:oasis:names:tc:SAML:2.0:nameid-format:persistent\"" : "";
        var now = DateTime.UtcNow;
        var xml = new XmlDocument { PreserveWhitespace = true, XmlResolver = null };
        var referenceId = "_" + Guid.NewGuid().ToString("N");
        var subject = mapped ? "mapped-staff" : "staff";
        var mail = mapped ? "corporateMail" : "email";
        var correlation = id == null ? "" : $"InResponseTo=\"{id}\"";
        xml.LoadXml($"""
            <s:Assertion xmlns:s="urn:oasis:names:tc:SAML:2.0:assertion" ID="{referenceId}" Version="2.0" IssueInstant="{now:O}">
            <s:Issuer>https://id.test</s:Issuer>
            <s:Subject><s:NameID{format}>{subject}</s:NameID><s:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">
            <s:SubjectConfirmationData {correlation} Recipient="{acs}" NotOnOrAfter="{now.AddMinutes(10):O}"/>
            </s:SubjectConfirmation></s:Subject>
            <s:Conditions NotBefore="{now.AddMinutes(-1):O}" NotOnOrAfter="{now.AddMinutes(10):O}">
            <s:AudienceRestriction><s:Audience>https://sp.test</s:Audience></s:AudienceRestriction></s:Conditions>
            <s:AuthnStatement SessionIndex="staff-session" AuthnInstant="{now:O}"><s:AuthnContext>
            <s:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:Password</s:AuthnContextClassRef>
            </s:AuthnContext></s:AuthnStatement>
            <s:AttributeStatement><s:Attribute Name="{mail}"><s:AttributeValue>{email}</s:AttributeValue></s:Attribute>
            <s:Attribute Name="verified"><s:AttributeValue>true</s:AttributeValue></s:Attribute>
            <s:Attribute Name="first"><s:AttributeValue>Ada</s:AttributeValue></s:Attribute>
            <s:Attribute Name="last"><s:AttributeValue>King</s:AttributeValue></s:Attribute></s:AttributeStatement>
            </s:Assertion>
            """);
        var signed = new SignedXml(xml) { SigningKey = SigningKey };
        signed.SignedInfo!.CanonicalizationMethod = SignedXml.XmlDsigExcC14NTransformUrl;
        signed.SignedInfo.SignatureMethod = SignedXml.XmlDsigRSASHA256Url;
        var reference = new Reference("#" + referenceId) { DigestMethod = SignedXml.XmlDsigSHA256Url };
        reference.AddTransform(new XmlDsigEnvelopedSignatureTransform());
        reference.AddTransform(new XmlDsigExcC14NTransform());
        signed.AddReference(reference);
        signed.ComputeSignature();
        xml.DocumentElement!.InsertAfter(xml.ImportNode(signed.GetXml(), true), xml.GetElementsByTagName("s:Issuer")[0]);
        return $"""
            <p:Response xmlns:p="urn:oasis:names:tc:SAML:2.0:protocol" Destination="{acs}" {correlation}>
            <p:Status><p:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></p:Status>
            {xml.OuterXml}</p:Response>
            """;
    }
}
