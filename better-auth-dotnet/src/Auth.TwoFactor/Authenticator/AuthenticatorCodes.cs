using System.Security.Cryptography;
using System.Text;
using OtpNet;
using QRCoder;

namespace Auth.TwoFactor;

internal static class AuthenticatorCodes
{
    internal static string GenerateSecret() => Base32Encoding.ToString(RandomNumberGenerator.GetBytes(20));

    internal static string ProvisioningUri(string issuer, string email, string secret, TwoFactorPolicy policy)
    {
        var name = Uri.EscapeDataString(issuer);
        var account = Uri.EscapeDataString(email);
        return $"otpauth://totp/{name}:{account}?secret={secret}&issuer={name}&digits={policy.TotpDigits}&period={policy.TotpPeriod}&algorithm={policy.TotpAlgorithm}";
    }

    internal static string QrImage(string uri)
    {
        var bytes = PngByteQRCodeHelper.GetQRCode(uri, QRCodeGenerator.ECCLevel.M, 5);
        return "data:image/png;base64," + Convert.ToBase64String(bytes);
    }

    private static Totp Create(string secret, TwoFactorPolicy policy) =>
        new(Base32Encoding.ToBytes(secret), policy.TotpPeriod, policy.TotpAlgorithm switch
        {
            "SHA256" => OtpHashMode.Sha256,
            "SHA512" => OtpHashMode.Sha512,
            _ => OtpHashMode.Sha1
        }, policy.TotpDigits);

    internal static string Generate(string secret, DateTimeOffset now, TwoFactorPolicy policy) =>
        Create(secret, policy).ComputeTotp(now.UtcDateTime);

    internal static long? Verify(string secret, string code, DateTimeOffset now, long lastStep, TwoFactorPolicy policy)
    {
        if (code.Length != policy.TotpDigits || !code.All(char.IsAsciiDigit))
            return null;
        var totp = Create(secret, policy);
        // Adjacent time steps can produce the same digits. Spend every match in the window.
        var presented = Encoding.ASCII.GetBytes(code);
        long? newest = null;
        var reused = false;
        var current = now.ToUnixTimeSeconds() / policy.TotpPeriod;
        for (var step = Math.Max(0, current - 1); step <= current + 1; step++)
        {
            var time = DateTimeOffset.FromUnixTimeSeconds(step * policy.TotpPeriod);
            var expected = Encoding.ASCII.GetBytes(totp.ComputeTotp(time.UtcDateTime));
            if (!CryptographicOperations.FixedTimeEquals(presented, expected)) continue;
            reused |= step <= lastStep;
            newest = step;
        }
        return reused ? null : newest;
    }
}
