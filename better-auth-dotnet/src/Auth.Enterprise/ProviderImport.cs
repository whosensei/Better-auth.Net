namespace Auth.Enterprise;

using System.Text;
using System.Text.Json;
using System.Xml.Linq;

internal static class ProviderImport
{
    internal static async Task<ProviderRegistration> DiscoverAsync(ProviderRegistration input, Uri issuer,
        IHttpClientFactory clients, CancellationToken ct)
    {
        using var http = clients.CreateClient(EnterpriseExtensions.HttpClientName);
        var url = issuer.AbsoluteUri.TrimEnd('/') + "/.well-known/openid-configuration";
        using var document = JsonDocument.Parse(await http.GetByteArrayAsync(url, ct));
        var root = document.RootElement;
        if (root.ValueKind != JsonValueKind.Object || root.EnumerateObject().GroupBy(x => x.Name).Any(g => g.Count() > 1) ||
            Read("issuer") != input.Issuer) throw new FormatException();
        return input with
        {
            Login = new Uri(Read("authorization_endpoint"), UriKind.Absolute),
            Token = new Uri(Read("token_endpoint"), UriKind.Absolute),
            Keys = new Uri(Read("jwks_uri"), UriKind.Absolute),
            DiscoverOidc = false
        };

        string Read(string name) => root.TryGetProperty(name, out var field) && field.ValueKind == JsonValueKind.String
            ? field.GetString()! : throw new FormatException();
    }

    internal static ProviderRegistration Metadata(ProviderRegistration input, string xml, DateTimeOffset now)
    {
        XNamespace m = "urn:oasis:names:tc:SAML:2.0:metadata";
        XNamespace ds = "http://www.w3.org/2000/09/xmldsig#";
        const string binding = "urn:oasis:names:tc:SAML:2.0:bindings:";
        if (xml.Length > 196608 || input.DiscoverOidc) throw new FormatException();
        var entity = SamlEnvelope.Parse(Encoding.UTF8.GetBytes(xml));
        if (entity.Name != m + "EntityDescriptor" || (string?)entity.Attribute("entityID") != input.Issuer ||
            (DateTimeOffset?)entity.Attribute("validUntil") <= now) throw new FormatException();
        var idp = entity.Elements(m + "IDPSSODescriptor").Single();
        if ((DateTimeOffset?)idp.Attribute("validUntil") <= now ||
            ((string?)idp.Attribute("protocolSupportEnumeration"))?.Split((char[]?)null)
                .Contains(LogoutXml.Protocol.NamespaceName) != true) throw new FormatException();
        var certificates = idp.Elements(m + "KeyDescriptor")
            .Where(k => (string?)k.Attribute("use") is null or "signing")
            .Elements(ds + "KeyInfo").Elements(ds + "X509Data").Elements(ds + "X509Certificate")
            .Select(c => System.Security.Cryptography.PemEncoding.WriteString("CERTIFICATE", Convert.FromBase64String(c.Value)))
            .Distinct().ToArray();
        if (certificates.Length is 0 or > 16) throw new FormatException();
        var options = input.SamlOptions ?? new();
        return input with
        {
            Login = Endpoint("SingleSignOnService", "HTTP-Redirect") ?? throw new FormatException(),
            Logout = Endpoint("SingleLogoutService", "HTTP-POST"),
            SigningCertificatePem = certificates[0], SamlMetadataXml = null,
            SamlOptions = options with { AdditionalSigningCertificatesPem = certificates[1..],
                SignRequests = options.SignRequests || (bool?)idp.Attribute("WantAuthnRequestsSigned") == true }
        };

        Uri? Endpoint(string name, string method)
        {
            var element = idp.Elements(m + name).FirstOrDefault(e => (string?)e.Attribute("Binding") == binding + method);
            return element == null ? null : new Uri((string?)element.Attribute("Location") ?? throw new FormatException(), UriKind.Absolute);
        }
    }
}
