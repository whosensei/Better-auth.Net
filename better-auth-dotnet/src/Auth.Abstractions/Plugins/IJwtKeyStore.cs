namespace Auth.Abstractions.Plugins;

/// <summary>Protected tenant key material and its signing and publication deadlines.</summary>
public sealed record StoredJwtKey(JwtPublicKey PublicKey, DateTimeOffset CreatedAt, DateTimeOffset RotateAt,
    DateTimeOffset RetireAt, [property: System.Text.Json.Serialization.JsonIgnore] string ProtectedPrivateKey)
{
    /// <inheritdoc/>
    public override string ToString() => nameof(StoredJwtKey);
}

/// <summary>Storage adapter scoped to the current authorized tenant.</summary>
public interface IJwtKeyStore
{
    /// <summary>Atomically reuse or create a signing key for one algorithm.</summary>
    Task<StoredJwtKey> GetOrCreateAsync(string algorithm, DateTimeOffset now, Func<StoredJwtKey> create,
        CancellationToken cancellation);

    /// <summary>Look up a single unretired key without creating one.</summary>
    Task<StoredJwtKey?> FindAsync(string id, DateTimeOffset now, CancellationToken cancellation);

    /// <summary>Read the public keys that have not retired.</summary>
    Task<IReadOnlyList<JwtPublicKey>> ListAsync(DateTimeOffset now, CancellationToken cancellation);
}
