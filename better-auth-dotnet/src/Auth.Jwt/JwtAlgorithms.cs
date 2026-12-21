using System.Security.Cryptography;
using Auth.Abstractions;
using Microsoft.IdentityModel.Tokens;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Security;

namespace Auth.Jwt;

internal static class JwtAlgorithms
{
    internal static bool Supported(string algorithm) => algorithm is
        "ES256" or "ES384" or "ES512" or "RS256" or "PS256" or "EdDSA" or "Ed25519"
        or "ML-DSA-44" or "ML-DSA-65" or "ML-DSA-87";

    private static (ECCurve Curve, string Name, HashAlgorithmName Hash) Ec(string algorithm) => algorithm switch
    {
        "ES256" => (ECCurve.NamedCurves.nistP256, "P-256", HashAlgorithmName.SHA256),
        "ES384" => (ECCurve.NamedCurves.nistP384, "P-384", HashAlgorithmName.SHA384),
        "ES512" => (ECCurve.NamedCurves.nistP521, "P-521", HashAlgorithmName.SHA512),
        _ => throw new CryptographicException()
    };

    private static MLDsaParameters Ml(string algorithm) => algorithm switch
    {
        "ML-DSA-44" => MLDsaParameters.ml_dsa_44,
        "ML-DSA-65" => MLDsaParameters.ml_dsa_65,
        "ML-DSA-87" => MLDsaParameters.ml_dsa_87,
        _ => throw new CryptographicException()
    };

    private static RSASignaturePadding Padding(string algorithm) =>
        algorithm == "PS256" ? RSASignaturePadding.Pss : RSASignaturePadding.Pkcs1;

    internal static (JwtPublicKey Key, byte[] Private) Generate(string algorithm)
    {
        var id = Guid.NewGuid().ToString("N");
        if (algorithm is "RS256" or "PS256")
        {
            using var rsa = RSA.Create(3072);
            var p = rsa.ExportParameters(false);
            return (new(id, algorithm, "RSA", N: Base64UrlEncoder.Encode(p.Modulus!),
                E: Base64UrlEncoder.Encode(p.Exponent!)), rsa.ExportPkcs8PrivateKey());
        }
        if (algorithm.StartsWith("ES", StringComparison.Ordinal))
        {
            var (curve, name, _) = Ec(algorithm);
            using var ec = ECDsa.Create(curve);
            var q = ec.ExportParameters(false).Q;
            return (new(id, algorithm, "EC", name, Base64UrlEncoder.Encode(q.X!),
                Base64UrlEncoder.Encode(q.Y!)), ec.ExportPkcs8PrivateKey());
        }
        if (algorithm is "EdDSA" or "Ed25519")
        {
            var key = new Ed25519PrivateKeyParameters(new SecureRandom());
            return (new(id, algorithm, "OKP", "Ed25519", Base64UrlEncoder.Encode(key.GeneratePublicKey().GetEncoded())),
                key.GetEncoded());
        }
        var seed = RandomNumberGenerator.GetBytes(32);
        var ml = MLDsaPrivateKeyParameters.FromSeed(Ml(algorithm), seed);
        return (new(id, algorithm, "AKP", Pub: Base64UrlEncoder.Encode(ml.GetPublicKey().GetEncoded())), seed);
    }

    internal static byte[] Sign(string algorithm, byte[] secret, byte[] data)
    {
        if (algorithm is "RS256" or "PS256")
        {
            using var rsa = RSA.Create();
            rsa.ImportPkcs8PrivateKey(secret, out _);
            return rsa.SignData(data, HashAlgorithmName.SHA256, Padding(algorithm));
        }
        if (algorithm.StartsWith("ES", StringComparison.Ordinal))
        {
            using var ec = ECDsa.Create();
            ec.ImportPkcs8PrivateKey(secret, out _);
            return ec.SignData(data, Ec(algorithm).Hash, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        }
        ISigner signer;
        if (algorithm is "EdDSA" or "Ed25519")
        {
            signer = new Ed25519Signer();
            signer.Init(true, new Ed25519PrivateKeyParameters(secret, 0));
        }
        else
        {
            signer = new MLDsaSigner(Ml(algorithm), false);
            signer.Init(true, MLDsaPrivateKeyParameters.FromSeed(Ml(algorithm), secret));
        }
        signer.BlockUpdate(data, 0, data.Length);
        return signer.GenerateSignature();
    }

    internal static bool Verify(JwtPublicKey key, byte[] data, byte[] signature)
    {
        if (key.Alg is "RS256" or "PS256" && key.Kty == "RSA")
        {
            using var rsa = RSA.Create(new RSAParameters
            {
                Modulus = Base64UrlEncoder.DecodeBytes(key.N!), Exponent = Base64UrlEncoder.DecodeBytes(key.E!)
            });
            return rsa.KeySize >= 2048 && rsa.VerifyData(data, signature, HashAlgorithmName.SHA256, Padding(key.Alg));
        }
        if (key.Alg.StartsWith("ES", StringComparison.Ordinal) && key.Kty == "EC")
        {
            var (curve, name, hash) = Ec(key.Alg);
            if (key.Crv != name) return false;
            using var ec = ECDsa.Create(new ECParameters
            {
                Curve = curve, Q = new ECPoint { X = Base64UrlEncoder.DecodeBytes(key.X!), Y = Base64UrlEncoder.DecodeBytes(key.Y!) }
            });
            return ec.VerifyData(data, signature, hash, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        }
        ISigner signer;
        if (key.Alg is "EdDSA" or "Ed25519" && key.Kty == "OKP" && key.Crv == "Ed25519")
        {
            signer = new Ed25519Signer();
            signer.Init(false, new Ed25519PublicKeyParameters(Base64UrlEncoder.DecodeBytes(key.X!), 0));
        }
        else if (key.Kty == "AKP" && key.Alg.StartsWith("ML-DSA-", StringComparison.Ordinal))
        {
            signer = new MLDsaSigner(Ml(key.Alg), false);
            signer.Init(false, MLDsaPublicKeyParameters.FromEncoding(Ml(key.Alg), Base64UrlEncoder.DecodeBytes(key.Pub!)));
        }
        else return false;
        signer.BlockUpdate(data, 0, data.Length);
        return signer.VerifySignature(signature);
    }
}
