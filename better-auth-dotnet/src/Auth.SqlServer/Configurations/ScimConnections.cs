using Microsoft.EntityFrameworkCore;

namespace Auth.SqlServer;

internal sealed class ScimConnectionRow : ITenantRow
{
    public Guid TenantId { get; init; }
    public required string Id { get; init; }
    public Guid RequestId { get; init; }
    public required string Name { get; set; }
    public required string Domain { get; init; }
    public DateTimeOffset Created { get; init; }
    public DateTimeOffset? Disabled { get; set; }
    public DateTimeOffset? Completed { get; set; }
}

internal sealed class ScimCredentialRow : ITenantRow
{
    public Guid TenantId { get; init; }
    public Guid Id { get; init; }
    public required string Directory { get; init; }
    public required string Digest { get; init; }
    public required string Scopes { get; init; }
    public DateTimeOffset Created { get; init; }
    public DateTimeOffset Expires { get; init; }
    public DateTimeOffset? Revoked { get; set; }
    public DateTimeOffset? LastUsed { get; set; }
}

internal sealed class ScimEventRow : ITenantRow
{
    public Guid TenantId { get; init; }
    public long Sequence { get; set; }
    public required string Directory { get; init; }
    public Guid Actor { get; init; }
    public Guid? Credential { get; init; }
    public required string Action { get; init; }
    public DateTimeOffset Created { get; init; }
}

public sealed partial class AuthDb
{
    // A failed reconciliation must not leave access through a disabled directory.
    internal IQueryable<DirectoryUser> ActiveAssignments => Set<DirectoryUser>().Where(u => u.Active &&
        !Set<ScimConnectionRow>().Any(c => c.Id == u.Directory && c.Disabled != null));

    private void ConfigureScimConnections(ModelBuilder model)
    {
        const string ordinal = "Latin1_General_100_BIN2";
        var connection = model.Entity<ScimConnectionRow>();
        connection.ToTable("ScimConnections", t => t.HasCheckConstraint("CK_ScimConnections_Complete",
            "[Completed] IS NULL OR [Disabled] IS NOT NULL")).HasKey(c => new { c.TenantId, c.Id });
        connection.HasQueryFilter(c => c.TenantId == TenantId);
        connection.HasOne<Tenant>().WithMany().HasForeignKey(c => c.TenantId).OnDelete(DeleteBehavior.Restrict);
        connection.Property(c => c.Id).HasMaxLength(64).UseCollation(ordinal);
        connection.Property(c => c.Domain).HasMaxLength(253);
        connection.Property(c => c.Name).HasMaxLength(128);
        connection.HasIndex(c => new { c.TenantId, c.RequestId }).IsUnique();

        var credential = model.Entity<ScimCredentialRow>();
        credential.ToTable("ScimCredentials", t => t.HasCheckConstraint("CK_ScimCredentials_Expiry",
            "[Expires] > [Created]")).HasKey(c => new { c.TenantId, c.Id });
        credential.HasQueryFilter(c => c.TenantId == TenantId);
        credential.Property(c => c.Directory).HasMaxLength(64).UseCollation(ordinal);
        credential.HasOne<ScimConnectionRow>().WithMany().HasForeignKey(c => new { c.TenantId, c.Directory })
            .OnDelete(DeleteBehavior.Restrict);
        credential.Property(c => c.Digest).HasMaxLength(64).IsUnicode(false).UseCollation(ordinal);
        credential.Property(c => c.Scopes).HasMaxLength(128).IsUnicode(false);
        credential.HasIndex(c => new { c.TenantId, c.Digest }).IsUnique();
        credential.HasIndex(c => new { c.TenantId, c.Directory, c.Expires });

        var events = model.Entity<ScimEventRow>();
        events.ToTable("ScimConnectionEvents").HasKey(e => new { e.TenantId, e.Sequence });
        events.HasQueryFilter(e => e.TenantId == TenantId);
        events.Property(e => e.Sequence).UseIdentityColumn();
        events.Property(e => e.Action).HasMaxLength(32);
        events.Property(e => e.Directory).HasMaxLength(64).UseCollation(ordinal);
        events.HasOne<ScimConnectionRow>().WithMany().HasForeignKey(e => new { e.TenantId, e.Directory })
            .OnDelete(DeleteBehavior.Restrict);
        events.HasIndex(e => new { e.TenantId, e.Directory, e.Sequence });
    }
}
