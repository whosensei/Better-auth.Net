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
    private static string Encrypted(string response)
    {
        var root = System.Xml.Linq.XElement.Parse(response, System.Xml.Linq.LoadOptions.PreserveWhitespace);
        var assertion = root.Elements().Single(e => e.Name.LocalName == "Assertion");
        var plain = Encoding.UTF8.GetBytes(assertion.ToString(System.Xml.Linq.SaveOptions.DisableFormatting));
        var key = RandomNumberGenerator.GetBytes(32);
        var payload = new byte[plain.Length + 28];
        RandomNumberGenerator.Fill(payload.AsSpan(0, 12));
        using var aes = new AesGcm(key, 16);
        aes.Encrypt(payload.AsSpan(0,12), plain, payload.AsSpan(12,plain.Length), payload.AsSpan(12 + plain.Length));
        var wrapped = SigningKey.Encrypt(key, RSAEncryptionPadding.OaepSHA256);
        assertion.ReplaceWith(System.Xml.Linq.XElement.Parse($"""
            <s:EncryptedAssertion xmlns:s="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:x="http://www.w3.org/2001/04/xmlenc#"
              xmlns:v="http://www.w3.org/2009/xmlenc11#" xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
              <x:EncryptedData>
                <x:EncryptionMethod Algorithm="http://www.w3.org/2009/xmlenc11#aes256-gcm"/>
                <ds:KeyInfo><x:EncryptedKey>
                  <x:EncryptionMethod Algorithm="http://www.w3.org/2009/xmlenc11#rsa-oaep">
                    <ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>
                    <v:MGF Algorithm="http://www.w3.org/2009/xmlenc11#mgf1sha256"/>
                  </x:EncryptionMethod>
                  <x:CipherData><x:CipherValue>{Convert.ToBase64String(wrapped)}</x:CipherValue></x:CipherData>
                </x:EncryptedKey></ds:KeyInfo>
                <x:CipherData><x:CipherValue>{Convert.ToBase64String(payload)}</x:CipherValue></x:CipherData>
              </x:EncryptedData>
            </s:EncryptedAssertion>
            """));
        return Convert.ToBase64String(Encoding.UTF8.GetBytes(root.ToString()));
    }

    private string SignedLogout(string? requestId, string? index = null)
    {
        var message = requestId == null ? "LogoutRequest" : "LogoutResponse";
        var id = "_" + Guid.NewGuid().ToString("N");
        var body = requestId == null ? "<s:NameID>staff</s:NameID>" :
            "<p:Status><p:StatusCode Value=\"urn:oasis:names:tc:SAML:2.0:status:Success\"/></p:Status>";
        if (index != null) body += $"<p:SessionIndex>{index}</p:SessionIndex>";
        var reply = requestId == null ? "" : $"InResponseTo=\"{requestId}\"";
        var doc = new XmlDocument { PreserveWhitespace = true, XmlResolver = null };
        doc.LoadXml($"""
            <p:{message} xmlns:p="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:s="urn:oasis:names:tc:SAML:2.0:assertion"
              Destination="https://one.example.test/api/auth/sso/saml2/slo/saml" Version="2.0" ID="{id}" IssueInstant="{fixture.Now.UtcDateTime:O}" {reply}>
              <s:Issuer>https://id.test</s:Issuer>{body}
            </p:{message}>
            """);
        var signed = new SignedXml(doc) { SigningKey = SigningKey };
        signed.SignedInfo!.CanonicalizationMethod = SignedXml.XmlDsigExcC14NTransformUrl;
        signed.SignedInfo.SignatureMethod = SignedXml.XmlDsigRSASHA256Url;
        var reference = new Reference("#" + id) { DigestMethod = SignedXml.XmlDsigSHA256Url };
        reference.AddTransform(new XmlDsigEnvelopedSignatureTransform());
        reference.AddTransform(new XmlDsigExcC14NTransform());
        signed.AddReference(reference);
        signed.ComputeSignature();
        doc.DocumentElement!.AppendChild(doc.ImportNode(signed.GetXml(), true));
        return Convert.ToBase64String(Encoding.UTF8.GetBytes(doc.OuterXml));
    }

    [Fact]
    public async Task UnsolicitedEncryptedAssertionAndBidirectionalLogout()
    {
        using var scope = Scope();
        var login = scope.ServiceProvider.GetRequiredService<IEnterpriseService>();
        var logout = scope.ServiceProvider.GetRequiredService<ISamlLogout>();
        var sessions = scope.ServiceProvider.GetRequiredService<ISessionService>();
        var acs = Providers("one").Single(p => p.Id == "saml").Callback.AbsoluteUri;
        EnterpriseCallback Callback() => new("saml", "", Encrypted(Response(null, acs)), true);
        var input = Callback();
        (await login.CompleteAsync(input, Ct)).StatusCode.ShouldBe(200);
        (await login.CompleteAsync(input, Ct)).StatusCode.ShouldBe(401);
        var outgoing = (await logout.BeginAsync("saml", Ct)).Value!;
        outgoing.Field.ShouldBe("SAMLRequest");
        (await sessions.GetSessionAsync(Ct)).Value.ShouldBeNull();
        var xml = System.Xml.Linq.XElement.Parse(Encoding.UTF8.GetString(Convert.FromBase64String(outgoing.Message)));
        xml.Elements().Single(e => e.Name.LocalName == "SessionIndex").Value.ShouldBe("staff-session");
        var reply = SignedLogout(xml.Attribute("ID")!.Value);
        (await logout.ReceiveAsync("saml", reply, outgoing.RelayState, Ct)).StatusCode.ShouldBe(204);
        (await logout.ReceiveAsync("saml", reply, outgoing.RelayState, Ct)).StatusCode.ShouldBe(401);
        (await login.CompleteAsync(Callback(), Ct)).StatusCode.ShouldBe(200);
        (await logout.ReceiveAsync("saml", SignedLogout(null, "other"), "return", Ct)).StatusCode.ShouldBe(200);
        (await sessions.GetSessionAsync(Ct)).Value.ShouldNotBeNull();
        var request = SignedLogout(null, "staff-session");
        (await logout.ReceiveAsync("saml", request, "return", Ct)).Value!.Field.ShouldBe("SAMLResponse");
        (await sessions.GetSessionAsync(Ct)).Value.ShouldBeNull();
        (await logout.ReceiveAsync("saml", request, "return", Ct)).StatusCode.ShouldBe(401);
        (await login.CompleteAsync(Callback(), Ct)).StatusCode.ShouldBe(200);
        (await logout.ReceiveAsync("saml", SignedLogout(null), "return", Ct)).StatusCode.ShouldBe(200);
        (await sessions.GetSessionAsync(Ct)).Value.ShouldBeNull();

        fixture.RequireFactorForOne = true;
        try
        {
            var challenge = (await login.CompleteAsync(Callback(), Ct)).Value.ShouldNotBeNull();
            challenge.TwoFactorRequired.ShouldBeTrue();
            var code = new OtpNet.Totp(OtpNet.Base32Encoding.ToBytes(challenge.Secret!)).ComputeTotp(fixture.Now.UtcDateTime);
            (await logout.ReceiveAsync("saml", SignedLogout(null, "staff-session"), "return", Ct)).StatusCode.ShouldBe(200);
            var factor = scope.ServiceProvider.GetRequiredService<ITwoFactorService>();
            (await factor.VerifyAsync(new(challenge.Challenge, code), Ct)).StatusCode.ShouldBe(401);
            (await sessions.GetSessionAsync(Ct)).Value.ShouldBeNull();
        }
        finally { fixture.RequireFactorForOne = false; }
    }
}
