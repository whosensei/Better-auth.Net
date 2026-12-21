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
                new XAttribute("AuthnRequestsSigned", p.SamlOptions?.SignRequests == true),
                certificate == null ? null : new XElement(m + "KeyDescriptor",
                    new XElement(Ds + "KeyInfo", new XElement(Ds + "X509Data",
                        new XElement(Ds + "X509Certificate", Convert.ToBase64String(certificate.RawData))))),
                p.Logout == null ? null : new XElement(m + "SingleLogoutService", new XAttribute("Binding", Post),
                    new XAttribute("Location", SamlLogout.Endpoint(p))),
                p.NameIdFormat == null ? null : new XElement(m + "NameIDFormat", p.NameIdFormat),
                new XElement(m + "AssertionConsumerService",
                    new XAttribute("Binding", Post), new XAttribute("Location", p.Callback.AbsoluteUri),
                    new XAttribute("index", 0)))).ToString();
    }

    internal static Uri? Redirect(EnterpriseProvider p, string state, string nonce, DateTimeOffset now, X509Certificate2? certificate)
    {
        var request = new XElement(Protocol + "AuthnRequest", new XAttribute("ID", "_" + nonce),
            new XAttribute("Version", "2.0"), new XAttribute("IssueInstant", now.UtcDateTime),
            new XAttribute("Destination", p.Login.AbsoluteUri), new XAttribute("ProtocolBinding", Post),
            new XAttribute("AssertionConsumerServiceURL", p.Callback.AbsoluteUri), new XElement(A + "Issuer", p.Audience),
            p.NameIdFormat == null ? null : new XElement(Protocol + "NameIDPolicy",
                new XAttribute("Format", p.NameIdFormat), new XAttribute("AllowCreate", true)));
        using var output = new MemoryStream();
        using (var stream = new DeflateStream(output, CompressionLevel.Fastest, true))
            stream.Write(Encoding.UTF8.GetBytes(request.ToString(SaveOptions.DisableFormatting)));
        var query = $"SAMLRequest={Uri.EscapeDataString(Convert.ToBase64String(output.ToArray()))}&RelayState={state}";
        if (p.SamlOptions?.SignRequests == true)
        {
            try
            {
                using var key = certificate?.GetRSAPrivateKey();
                if (key == null || key.KeySize < 2048) return null;
                query += "&SigAlg=" + Uri.EscapeDataString(SecurityAlgorithms.RsaSha256Signature);
                var signature = key.SignData(Encoding.ASCII.GetBytes(query), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                query += "&Signature=" + Uri.EscapeDataString(Convert.ToBase64String(signature));
            }
            catch (CryptographicException) { return null; }
        }
        return new($"{p.Login}?{query}");
    }

    private static Saml2Assertion ValidateAssertion(EnterpriseProvider p, string assertion)
    {
        var certificates = new List<X509Certificate2>();
        try
        {
            foreach (var pem in p.Certificates) certificates.Add(X509Certificate2.CreateFromPem(pem));
            new Saml2SecurityTokenHandler().ValidateToken(assertion, new TokenValidationParameters
            {
                ValidIssuer = p.Issuer, ValidAudience = p.Audience, IgnoreTrailingSlashWhenValidatingAudience = false,
                IssuerSigningKeys = certificates.Select(c => new X509SecurityKey(c)), ValidateIssuerSigningKey = true,
                ValidAlgorithms = [SecurityAlgorithms.RsaSha256Signature], ClockSkew = p.Skew
            }, out var validated);
            return ((Saml2SecurityToken)validated).Assertion;
        }
        finally
        {
            foreach (var certificate in certificates) certificate.Dispose();
        }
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
            var token = ValidateAssertion(p, signedAssertion);
            var confirmation = token.Subject.SubjectConfirmations.Single();
            var data = confirmation.SubjectConfirmationData;
            if (confirmation.Method.OriginalString != "urn:oasis:names:tc:SAML:2.0:cm:bearer" ||
                data == null || data.InResponseTo?.Value != expected || data.Recipient?.OriginalString != p.Callback.AbsoluteUri ||
                data.NotOnOrAfter == null || data.NotOnOrAfter <= now.UtcDateTime - p.Skew ||
                data.NotBefore > now.UtcDateTime + p.Skew ||
                token.Conditions?.AudienceRestrictions.Single().Audiences.Single().ToString() != p.Audience ||
                token.Subject.NameId?.Value is not { } subject) return Reject("confirmation");
            var attributes = token.Statements.OfType<Saml2AttributeStatement>().SelectMany(s => s.Attributes);
            string? Attribute(string key) => attributes.SingleOrDefault(a => a.Name == key)?.Values.SingleOrDefault();
            if (token.Conditions.NotOnOrAfter is not DateTime until || until > now.UtcDateTime.AddHours(12) ||
                until <= now.UtcDateTime - p.Skew || string.IsNullOrWhiteSpace(token.Id.Value)) return Reject("lifetime");
            var format = token.Subject.NameId.Format?.OriginalString;
            if (p.NameIdFormat != null && p.NameIdFormat != format ||
                p.Mapping?.EmailVerified is { } key && !string.Equals(Attribute(key), "true", StringComparison.OrdinalIgnoreCase))
                return Reject("profile");
            var index = assertion.Elements(A + "AuthnStatement").Select(x => (string?)x.Attribute("SessionIndex"))
                .FirstOrDefault(x => !string.IsNullOrWhiteSpace(x));
            if (index?.Length > 256) return Reject("session-index");
            var identity = ProfileMapping.Read(p, subject, Attribute);
            return identity == null ? null : identity with { AssertionId = token.Id.Value,
                ValidUntil = new DateTimeOffset(until, TimeSpan.Zero) + p.Skew, NameFormat = format, SessionIndex = index };
        }
        catch (Exception ex) when (ex is XmlException or FormatException or InvalidOperationException or
            ArgumentException or CryptographicException or SecurityTokenException or Saml2SecurityTokenException)
        {
            var code = System.Text.RegularExpressions.Regex.Match(ex.Message, @"^IDX[0-9]+").Value;
            return Reject("validation." + ex.GetType().Name + "." + code);
        }
    }
}
