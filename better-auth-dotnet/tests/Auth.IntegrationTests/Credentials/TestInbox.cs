using Auth.Core.Credentials;

namespace Auth.IntegrationTests;

public sealed class TestInbox
{
    internal List<CredentialEmail> Messages { get; } = [];
    internal bool FailDelivery { get; set; }

    internal string Latest(string tenant, string recipient, CredentialPurpose purpose) =>
        Messages.Last(message => message.TenantSlug == tenant && message.Recipient == recipient
            && message.Purpose == purpose).Token;
}
