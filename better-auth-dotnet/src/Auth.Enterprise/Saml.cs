namespace Auth.Enterprise;

using System.IO.Compression;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Xml;
using System.Xml.Linq;
using Microsoft.IdentityModel.Tokens;
using Microsoft.IdentityModel.Tokens.Saml2;

internal static class Saml
{
    private static readonly XNamespace Protocol = "urn:oasis:names:tc:SAML:2.0:protocol";
    private static readonly XNamespace A = "urn:oasis:names:tc:SAML:2.0:assertion";
    private static readonly XNamespace Ds = "http://www.w3.org/2000/09/xmldsig#";
    private const string Post = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST";

    internal static string Metadata(EnterpriseProvider p, X509Certificate2? certificate)
    {
        XNamespace m = "urn:oasis:names:tc:SAML:2.0:metadata";
        return new XElement(m + "EntityDescriptor", new XAttribute("entityID", p.Audience),
            new XElement(m + "SPSSODescriptor", new XAttribute("protocolSupportEnumeration", Protocol.NamespaceName),
                new XAttribute("WantAssertionsSigned", true),
                certificate == null ? null : new XElement(m + "KeyDescriptor",
                    new XElement(Ds + "KeyInfo", new XElement(Ds + "X509Data",
                        new XElement(Ds + "X509Certificate", Convert.ToBase64String(certificate.RawData))))),
                p.Logout == null ? null : new XElement(m + "SingleLogoutService", new XAttribute("Binding", Post),
                    new XAttribute("Location", SamlLogout.Endpoint(p))), new XElement(m + "AssertionConsumerService",
                    new XAttribute("Binding", Post), new XAttribute("Location", p.Callback.AbsoluteUri),
                    new XAttribute("index", 0)))).ToString();
    }

    internal static Uri Redirect(EnterpriseProvider p, string state, string nonce, DateTimeOffset now)
    {
        var request = new XElement(Protocol + "AuthnRequest", new XAttribute("ID", "_" + nonce),
            new XAttribute("Version", "2.0"), new XAttribute("IssueInstant", now.UtcDateTime),
            new XAttribute("Destination", p.Login.AbsoluteUri), new XAttribute("ProtocolBinding", Post),
            new XAttribute("AssertionConsumerServiceURL", p.Callback.AbsoluteUri), new XElement(A + "Issuer", p.Audience));
        using var output = new MemoryStream();
        using (var stream = new DeflateStream(output, CompressionLevel.Fastest, true))
            stream.Write(Encoding.UTF8.GetBytes(request.ToString(SaveOptions.DisableFormatting)));
        return new($"{p.Login}?SAMLRequest={Uri.EscapeDataString(Convert.ToBase64String(output.ToArray()))}&RelayState={state}");
    }

    private static Identity? Reject(string category)
    {
        System.Diagnostics.Activity.Current?.SetTag("auth.saml.rejection", category);
        return null;
    }

    internal static Identity? Read(EnterpriseProvider p, string encoded, string? nonce, DateTimeOffset now, X509Certificate2? serviceCertificate)
    {
        try
        {
            var bytes = Convert.FromBase64String(encoded);
            var root = SamlEnvelope.Parse(bytes);
            var signedAssertion = SamlEnvelope.Decrypt(root, bytes, serviceCertificate);
            var expected = nonce == null ? null : "_" + nonce;
            if (root.Name != Protocol + "Response" || (string?)root.Attribute("Destination") != p.Callback.AbsoluteUri ||
                (string?)root.Attribute("InResponseTo") != expected ||
                (string?)root.Element(Protocol + "Status")?.Element(Protocol + "StatusCode")?.Attribute("Value") !=
                    "urn:oasis:names:tc:SAML:2.0:status:Success" || root.Descendants(A + "Assertion").Count() != 1 ||
                root.Element(A + "Assertion") is not { } assertion || !assertion.Elements(A + "AuthnStatement").Any()) return Reject("envelope");
            if (assertion.Elements(Ds + "Signature").Single().Element(Ds + "SignedInfo") is not { } signature) return Reject("signature");
            if (assertion.Attribute("ID") is not { Value.Length: > 0 } ||
                assertion.Descendants(Ds + "Signature").Count() != 1) return Reject("structure");
            var reference = signature.Elements(Ds + "Reference").Single();
            if ((string?)reference.Attribute("URI") != "#" + (string?)assertion.Attribute("ID") ||
                (string?)reference.Element(Ds + "DigestMethod")?.Attribute("Algorithm") != "http://www.w3.org/2001/04/xmlenc#sha256" ||
                (string?)signature.Element(Ds + "SignatureMethod")?.Attribute("Algorithm") != SecurityAlgorithms.RsaSha256Signature)
                return Reject("algorithm");
            using var certificate = X509Certificate2.CreateFromPem(p.SigningCertificatePem);
            var handler = new Saml2SecurityTokenHandler();
            handler.ValidateToken(signedAssertion, new TokenValidationParameters
            {
                ValidIssuer = p.Issuer, ValidAudience = p.Audience, IgnoreTrailingSlashWhenValidatingAudience = false,
                IssuerSigningKey = new X509SecurityKey(certificate), ValidateIssuerSigningKey = true,
                ValidAlgorithms = [SecurityAlgorithms.RsaSha256Signature], ClockSkew = TimeSpan.Zero
            }, out var validated);
            var token = ((Saml2SecurityToken)validated).Assertion;
            var confirmation = token.Subject.SubjectConfirmations.Single();
            var data = confirmation.SubjectConfirmationData;
            if (confirmation.Method.OriginalString != "urn:oasis:names:tc:SAML:2.0:cm:bearer" ||
                data == null || data.InResponseTo?.Value != expected || data.Recipient?.OriginalString != p.Callback.AbsoluteUri ||
                data.NotOnOrAfter == null || data.NotOnOrAfter <= now.UtcDateTime || data.NotBefore > now.UtcDateTime ||
                token.Conditions?.AudienceRestrictions.Single().Audiences.Single().ToString() != p.Audience ||
                token.Subject.NameId?.Value is not { } subject) return Reject("confirmation");
            var attributes = token.Statements.OfType<Saml2AttributeStatement>().SelectMany(s => s.Attributes);
            string? Attribute(string key) => attributes.SingleOrDefault(a => a.Name == key)?.Values.SingleOrDefault();
            if (token.Conditions.NotOnOrAfter is not DateTime until || until > now.UtcDateTime.AddHours(12) ||
                until <= now.UtcDateTime || string.IsNullOrWhiteSpace(token.Id.Value)) return Reject("lifetime");
            return new(subject, Attribute("email"), Attribute("displayName"), token.Id.Value,
                new DateTimeOffset(until, TimeSpan.Zero), token.Subject.NameId.Format?.OriginalString);
        }
        catch (Exception ex) when (ex is XmlException or FormatException or InvalidOperationException or
            ArgumentException or CryptographicException or SecurityTokenException or Saml2SecurityTokenException)
        {
            var code = System.Text.RegularExpressions.Regex.Match(ex.Message, @"^IDX[0-9]+").Value;
            return Reject("validation." + ex.GetType().Name + "." + code);
        }
    }
}
