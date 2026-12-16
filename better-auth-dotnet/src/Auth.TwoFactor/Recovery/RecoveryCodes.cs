using System.Security.Cryptography;

namespace Auth.TwoFactor;

internal sealed class RecoveryCodes(FactorProtection protection)
{
    internal string[] Replace(FactorState state, int count)
    {
        var codes = Enumerable.Range(0, count)
            .Select(_ => Convert.ToHexString(RandomNumberGenerator.GetBytes(16))).ToArray();
        state.RecoveryHashes = codes.Select(OpaqueToken.Hash).ToArray();
        state.ProtectedRecoveryCodes = codes.Select((code, index) =>
            protection.Seal(state.User, "recovery:" + state.RecoveryHashes[index], code)).ToArray();
        return codes;
    }

    internal string[]? Read(FactorState state)
    {
        if (state.RecoveryHashes.Length != state.ProtectedRecoveryCodes.Length) return null;
        var codes = new string[state.RecoveryHashes.Length];
        for (var i = 0; i < codes.Length; i++)
        {
            var hash = state.RecoveryHashes[i];
            var code = protection.Open(state.User, "recovery:" + hash, state.ProtectedRecoveryCodes[i]);
            if (code == null || OpaqueToken.Hash(code) != hash) return null;
            codes[i] = code;
        }
        return codes;
    }

    internal static bool Consume(FactorState state, string code)
    {
        if (code.Length != 32) return false;
        var index = Array.IndexOf(state.RecoveryHashes, OpaqueToken.Hash(code.ToUpperInvariant()));
        if (index < 0) return false;
        state.RecoveryHashes = state.RecoveryHashes.Where((_, i) => i != index).ToArray();
        state.ProtectedRecoveryCodes = state.ProtectedRecoveryCodes.Where((_, i) => i != index).ToArray();
        return true;
    }
}
