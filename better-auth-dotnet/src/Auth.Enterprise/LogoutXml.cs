namespace Auth.Enterprise;

using System.Security.Cryptography;
using System.Security.Cryptography.Xml;
using System.Security.Cryptography.X509Certificates;
using System.Xml;
using System.Xml.Linq;
using System.Text;

internal static class LogoutXml
{
    internal static readonly XNamespace Protocol = "urn:oasis:names:tc:SAML:2.0:protocol";
    internal static readonly XNamespace Assertion = "urn:oasis:names:tc:SAML:2.0:assertion";
    internal const string Success = "urn:oasis:names:tc:SAML:2.0:status:Success";

    private static XmlDocument Document(XElement root)
    {
        var doc = new XmlDocument { PreserveWhitespace = true, XmlResolver = null };
        using var reader = root.CreateReader();
        doc.Load(reader);
        return doc;
    }

    internal static SamlPost Sign(EnterpriseProvider p, X509Certificate2 certificate, string relay, DateTimeOffset now,
        string id, XElement? name, string? reply = null, string? index = null)
    {
        var root = new XElement(Protocol + (reply == null ? "LogoutRequest" : "LogoutResponse"),
            new XAttribute("ID", id), new XAttribute("Destination", p.Logout!.AbsoluteUri),
            new XAttribute("IssueInstant", now.UtcDateTime), new XAttribute("Version", "2.0"),
            reply == null ? null : new XAttribute("InResponseTo", reply),
            new XElement(Assertion + "Issuer", p.Audience),
            name ?? new XElement(Protocol + "Status", new XElement(Protocol + "StatusCode", new XAttribute("Value", Success))),
            index == null ? null : new XElement(Protocol + "SessionIndex", index));
        var doc = Document(root);
        using var key = certificate.GetRSAPrivateKey() ?? throw new CryptographicException();
        var signed = new SignedXml(doc) { SigningKey = key };
        signed.SignedInfo!.CanonicalizationMethod = SignedXml.XmlDsigExcC14NTransformUrl;
        signed.SignedInfo.SignatureMethod = SignedXml.XmlDsigRSASHA256Url;
        var reference = new Reference("#" + id) { DigestMethod = SignedXml.XmlDsigSHA256Url };
        reference.AddTransform(new XmlDsigEnvelopedSignatureTransform());
        reference.AddTransform(new XmlDsigExcC14NTransform());
        signed.AddReference(reference);
        signed.ComputeSignature();
        doc.DocumentElement!.InsertAfter(doc.ImportNode(signed.GetXml(), true), doc.DocumentElement.FirstChild);
        return new(p.Logout, reply == null ? "SAMLRequest" : "SAMLResponse",
            Convert.ToBase64String(Encoding.UTF8.GetBytes(doc.OuterXml)), relay);
    }

    internal static XElement? Verify(EnterpriseProvider p, string message, DateTimeOffset now)
    {
        XNamespace ds = SignedXml.XmlDsigNamespaceUrl;
        var root = SamlEnvelope.Parse(Convert.FromBase64String(message));
        var id = (string?)root.Attribute("ID");
        if (string.IsNullOrWhiteSpace(id) || root.Descendants().Attributes().Any(a => a.Name.LocalName.Equals("id", StringComparison.OrdinalIgnoreCase)) ||
            root.Name != Protocol + "LogoutRequest" && root.Name != Protocol + "LogoutResponse" ||
            root.Elements(Assertion + "Issuer").Single().Value != p.Issuer ||
            (string?)root.Attribute("Version") != "2.0" || (string?)root.Attribute("Destination") != SamlLogout.Endpoint(p) ||
            (DateTimeOffset?)root.Attribute("IssueInstant") is not { } issued || issued < now - p.Lifetime - p.Skew ||
            issued > now + (p.SamlOptions?.ClockSkew ?? TimeSpan.FromSeconds(30)) ||
            (DateTimeOffset?)root.Attribute("NotOnOrAfter") <= now - p.Skew) return null;
        var info = root.Elements(ds + "Signature").Single().Elements(ds + "SignedInfo").Single();
        var reference = info.Elements(ds + "Reference").Single();
        if ((string?)reference.Attribute("URI") != "#" + id ||
            (string?)reference.Element(ds + "DigestMethod")?.Attribute("Algorithm") != SignedXml.XmlDsigSHA256Url ||
            (string?)info.Element(ds + "SignatureMethod")?.Attribute("Algorithm") != SignedXml.XmlDsigRSASHA256Url ||
            (string?)info.Element(ds + "CanonicalizationMethod")?.Attribute("Algorithm") != SignedXml.XmlDsigExcC14NTransformUrl ||
            !reference.Elements(ds + "Transforms").Single().Elements(ds + "Transform").Select(t => (string?)t.Attribute("Algorithm"))
                .SequenceEqual([SignedXml.XmlDsigEnvelopedSignatureTransformUrl, SignedXml.XmlDsigExcC14NTransformUrl])) return null;
        var doc = Document(root);
        var signed = new SignedXml(doc);
        signed.LoadXml((XmlElement)doc.GetElementsByTagName("Signature", ds.NamespaceName)[0]!);
        foreach (var pem in p.Certificates)
        {
            using var certificate = X509Certificate2.CreateFromPem(pem);
            if (certificate.NotBefore.ToUniversalTime() <= now.UtcDateTime &&
                certificate.NotAfter.ToUniversalTime() >= now.UtcDateTime && signed.CheckSignature(certificate, true))
                return root;
        }
        return null;
    }
}
