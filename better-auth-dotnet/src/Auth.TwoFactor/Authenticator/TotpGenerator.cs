namespace Auth.TwoFactor;

internal sealed class TotpGenerator(TenantFactorSettings settings, TimeProvider clock)
{
    internal AuthResult<TotpCode> Generate(TotpSecret input)
    {
        if (!settings.Policy.AllowTotp) return new(403, null);
        if (input.Secret is not { Length: >= 16 and <= 256 } text) return new(400, null);
        var secret = text.TrimEnd('=').ToUpperInvariant();
        if (secret.Length < 16 || secret.Length % 8 is 1 or 3 or 6 ||
            secret.Any(c => c is not (>= 'A' and <= 'Z' or >= '2' and <= '7'))) return new(400, null);
        return new(200, new(AuthenticatorCodes.Generate(secret, clock.GetUtcNow(), settings.Policy)));
    }
}
