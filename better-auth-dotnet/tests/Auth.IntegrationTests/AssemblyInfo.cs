// Each fixture starts an isolated SQL Server. Avoid competing container startups on developer machines.
[assembly: CollectionBehavior(DisableTestParallelization = true)]
