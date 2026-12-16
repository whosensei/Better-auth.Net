namespace Auth.Enterprise;

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Xml;
using System.Xml.Linq;

internal static class SamlEnvelope
{
    private static readonly XNamespace Enc = "http://www.w3.org/2001/04/xmlenc#";
    private static readonly XNamespace Ds = "http://www.w3.org/2000/09/xmldsig#";
    private static readonly XNamespace A = "urn:oasis:names:tc:SAML:2.0:assertion";
    private static readonly XNamespace V11 = "http://www.w3.org/2009/xmlenc11#";

    internal static XElement Parse(byte[] bytes)
    {
        using var input = new MemoryStream(bytes);
        using var reader = XmlReader.Create(input, new XmlReaderSettings
        {
            DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null, MaxCharactersInDocument = 196608
        });
        var root = XElement.Load(reader, LoadOptions.PreserveWhitespace);
        if (root.Descendants().Take(1025).Count() > 1024 ||
            root.Descendants().Any(node => node.Ancestors().Take(32).Count() == 32)) throw new FormatException();
        return root;
    }

    // Preserve original namespace prefixes and whitespace for XML canonicalization.
    internal static string SignedAssertion(byte[] bytes)
    {
        using var stream = new MemoryStream(bytes);
        using var reader = XmlReader.Create(stream, new XmlReaderSettings
        {
            DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null, MaxCharactersInDocument = 196608
        });
        var xml = new XmlDocument { PreserveWhitespace = true, XmlResolver = null };
        xml.Load(reader);
        var assertions = xml.GetElementsByTagName("Assertion", A.NamespaceName);
        if (assertions.Count != 1) throw new FormatException();
        return assertions[0]!.OuterXml;
    }

    internal static string Decrypt(XElement root, byte[] bytes, X509Certificate2? certificate)
    {
        if (!root.Descendants(A + "EncryptedAssertion").Any()) return SignedAssertion(bytes);
        if (root.Descendants(A + "Assertion").Any() || certificate == null) throw new FormatException();
        var container = root.Elements(A + "EncryptedAssertion").Single();
        var data = container.Elements(Enc + "EncryptedData").Single();
        var method = data.Elements(Enc + "EncryptionMethod").Single();
        var encryptedKey = data.Elements(Ds + "KeyInfo").Single().Elements(Enc + "EncryptedKey").Single();
        var keyMethod = encryptedKey.Elements(Enc + "EncryptionMethod").Single();
        if ((string?)method.Attribute("Algorithm") != V11.NamespaceName + "aes256-gcm" ||
            (string?)keyMethod.Attribute("Algorithm") != V11.NamespaceName + "rsa-oaep" ||
            (string?)keyMethod.Element(Ds + "DigestMethod")?.Attribute("Algorithm") != Enc.NamespaceName + "sha256" ||
            (string?)keyMethod.Element(V11 + "MGF")?.Attribute("Algorithm") != V11.NamespaceName + "mgf1sha256")
            throw new FormatException();
        static byte[] Cipher(XElement node) => Convert.FromBase64String(node.Elements(Enc + "CipherData").Single()
            .Elements(Enc + "CipherValue").Single().Value);
        var payload = Cipher(data);
        if (payload.Length <= 28) throw new FormatException();
        using var rsa = certificate.GetRSAPrivateKey() ?? throw new CryptographicException();
        var key = rsa.Decrypt(Cipher(encryptedKey), RSAEncryptionPadding.OaepSHA256);
        var plain = new byte[payload.Length - 28];
        try
        {
            if (key.Length != 32) throw new CryptographicException();
            using var aes = new AesGcm(key, 16);
            aes.Decrypt(payload.AsSpan(0,12), payload.AsSpan(12,plain.Length), payload.AsSpan(payload.Length - 16), plain);
            var assertion = Parse(plain);
            if (assertion.Name != A + "Assertion") throw new FormatException();
            container.ReplaceWith(assertion);
            return SignedAssertion(plain);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(plain);
        }
    }
}
