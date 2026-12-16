using Auth.Core.Credentials;

namespace Auth.IntegrationTests;

internal sealed class TestEmailSender(TestInbox inbox) : ICredentialEmailSender
{
    public Task SendAsync(CredentialEmail message, CancellationToken cancellationToken)
    {
        inbox.Messages.Add(message);
        if (inbox.FailDelivery)
            throw new InvalidOperationException("Test delivery failed.");
        return Task.CompletedTask;
    }
}
