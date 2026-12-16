using Auth.Core.Users;
using Auth.Permissions;
using Shouldly;

namespace Auth.UnitTests;

public class PermissionEvaluatorTests
{
    private sealed class AppProvider : IPermissionProvider
    {
        public ValueTask<IReadOnlyCollection<PermissionGrants>> GetGrantsAsync(TenantUser subject,
            CancellationToken cancellationToken) =>
            ValueTask.FromResult<IReadOnlyCollection<PermissionGrants>>([
                new PermissionGrants(new Dictionary<string, int[]> { ["Invoices"] = [3] }, ["alpha"]),
                new PermissionGrants(new Dictionary<string, int[]> { ["Invoices"] = [1] }, ["beta"])
            ]);
    }

    private readonly PermissionEvaluator evaluator = new(new AppProvider());
    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;
    private readonly Guid tenant = Guid.NewGuid();

    private TenantUser User(string? subtype) => new(tenant, Guid.NewGuid(),
        UserClassification.Resolve(subtype != null, subtype, ["supplier", "invited"])!);

    [Fact]
    public async Task OrganizationGrantsAreExactAndTenantBound()
    {
        var user = User(null);
        (await evaluator.AllowsAsync(user, "Invoices", PermissionAction.Edit,
            cancellationToken: Cancellation)).ShouldBeTrue();
        (await evaluator.AllowsAsync(user, "Invoices", PermissionAction.Create,
            cancellationToken: Cancellation)).ShouldBeFalse();
        (await evaluator.AllowsAsync(user, "Unknown", PermissionAction.View,
            cancellationToken: Cancellation)).ShouldBeFalse();
        (await evaluator.AllowsAsync(user, "Invoices", PermissionAction.Edit, new ResourceScope(Guid.NewGuid()),
            cancellationToken: Cancellation)).ShouldBeFalse();
    }

    [Fact]
    public async Task CannotCombineOneGroupsActionWithAnothersOwner()
    {
        var alpha = new ResourceScope(tenant, "supplier", "alpha");
        var supplier = User("supplier");
        (await evaluator.AllowsAsync(supplier, "Invoices", PermissionAction.Edit, alpha,
            cancellationToken: Cancellation)).ShouldBeTrue();
        (await evaluator.AllowsAsync(supplier, "Invoices", PermissionAction.View, alpha,
            cancellationToken: Cancellation)).ShouldBeFalse();
        (await evaluator.AllowsAsync(supplier, "Invoices", PermissionAction.Edit,
            cancellationToken: Cancellation)).ShouldBeFalse();
        (await evaluator.AllowsAsync(User("invited"), "Invoices", PermissionAction.Edit, alpha,
            cancellationToken: Cancellation)).ShouldBeFalse();
        var invitation = new ResourceScope(tenant, "invited", "alpha");
        (await evaluator.AllowsAsync(User("invited"), "Invoices", PermissionAction.Edit, invitation,
            cancellationToken: Cancellation)).ShouldBeTrue();
    }
}
