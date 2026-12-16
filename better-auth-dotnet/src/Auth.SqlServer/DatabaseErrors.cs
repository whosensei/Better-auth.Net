using Microsoft.Data.SqlClient;
using Microsoft.EntityFrameworkCore;

namespace Auth.SqlServer;

internal static class DatabaseErrors
{
    internal static bool IsUniqueConflict(this DbUpdateException error) =>
        error.InnerException is SqlException { Number: 2601 or 2627 };
}
