namespace Auth.Core.Credentials;

/// <summary>Host-owned delivery transport. Complete once the message has been accepted.</summary>
public interface ICredentialEmailSender
{
    /// <summary>Deliver or enqueue the credential message for its tenant.</summary>
    Task SendAsync(CredentialEmail message, CancellationToken cancellationToken);
}
