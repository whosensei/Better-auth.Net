using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Auth.SqlServer;

internal sealed class TwoFactorStateConfiguration : IEntityTypeConfiguration<TwoFactorState>
{
    public void Configure(EntityTypeBuilder<TwoFactorState> builder)
    {
        builder.HasKey(state => new { state.TenantId, state.UserId });
        builder.HasOne(state => state.User).WithOne()
            .HasForeignKey<TwoFactorState>(state => new { state.TenantId, state.UserId });
        builder.Property(state => state.Version).IsRowVersion();
        builder.Property(x => x.SamlIndexHash).HasMaxLength(64);
        builder.Property(state => state.UsernameCallback).HasMaxLength(2048);
        builder.Property(state => state.SocialProvider).HasMaxLength(64);
        builder.Property(state => state.Operation).HasMaxLength(32);
        builder.Property(state => state.ChallengeHash).HasMaxLength(64).IsUnicode(false);
        builder.HasIndex(state => new { state.TenantId, state.ChallengeHash })
            .IsUnique().HasFilter("[ChallengeHash] IS NOT NULL");
    }
}
