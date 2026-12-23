# Auth flow benchmark · 22 December 2026 UTC

[All results as CSV](auth-benchmarks.csv) · [Benchmark source](../better-auth-dotnet/tests/Auth.IntegrationTests/Benchmarks/AuthFlowBenchmark.cs) · [Redis behavior](../better-auth-dotnet/docs/security.md#optional-redis-read-caches)

## Production recommendation

**Use Redis counters plus tenant caching when reducing SQL load is the priority and Redis can be a required dependency.** Counters produced most of the latency improvement. Adding the tenant cache removed 51 more SELECTs per suite and had a small effect on timing. Counters alone had the lowest suite p95. If Redis outages must leave authentication available, keep counters in SQL. Tenant caching alone still reduced lookups, with little change in suite latency.

Each suite includes one of each of the 42 sequential operations, including rejected attempts. Times sum the measured operations within each round. Counts are means across 40 rounds. This comparison gives equal weight to each operation, so a service dominated by cookie reads should focus on that row below.

| Configuration | SELECTs | Mixed SQL | Writes / other | Total SQL | Redis operations | Median ms | p95 ms |
|---|---:|---:|---:|---:|---:|---:|---:|
| SQL only | 170 | 71 | 81.45 | 322.45 | 0 | 560.66 | 703.82 |
| Tenant cache only | 119 | 71 | 81.35 | 271.35 | 51 | 562.21 | 705.73 |
| Redis counters only | 170 | 0 | 73 | 243 | 76 | 487.15 | 542.64 |
| Redis counters + tenants | 119 | 0 | 73 | 192 | 127 | 482.23 | 554.98 |
| All Redis options | 120 | 0 | 73 | 193 | 155 | 490.63 | 562.20 |

### Settings for the demo host

Supply the Redis connection through the host’s secret configuration. These are the proposed [host settings](../auth-demo/api/Program.cs) for a deployment with highly available Redis. Leaving the connection unset keeps SQL behavior.

```ini
Redis__UseCounters=true
Redis__CacheTenants=true
Redis__CacheSessions=false
Redis__CacheApiKeys=false
Redis__CachePermissions=false
Redis__CacheTemporaryState=false
```

- **Counters** reduced the median for password login by 4.31 ms and concurrent profile reads by 4.17 ms per request. The tradeoff is availability. Failed counter operations can return 503 or deny guest access. Use persistent Redis with no eviction. Coordinate a switch across replicas because existing lockout and rate-limit budgets do not transfer automatically. Set `Redis__UseCounters=false` for SQL counters with read-cache fallback.
- **Tenants** saved one SELECT per binding here. SQL still checks tenant status and version. Tenants with stored SSO providers still load them from SQL. Check that mix and Redis network latency before rollout. Plain cookie reads went from 1.59 to 1.73 ms with counters plus tenants, even though they used one fewer lookup.
- **Sessions** retained the SQL validation query and saved no warm commands. A first profile with all caches took four commands versus three with counters and tenants. The additional profile lookup on a miss matters for short sessions.
- **API keys and permissions** retained the live key or revision lookup. On top of counters, caching raised the median verification time from 4.65 to 5.62 ms. Neither grant provider saved a command. Revisit these options for large permissions payloads or expensive multi-query providers. Keep the authoritative revision coupled to every grant change.
- **Temporary state** saved a callback SELECT, but the combined median increased for both OAuth and OIDC in isolation. SQL still consumes the challenge once.
- **Activity** is independent of Redis. If a five-minute delay in displayed device activity is acceptable, set `Session__LastSeenMinutes=5`. Over 20 one-minute visits, writes fell from 20 to four and total commands from 80 to 64. Otherwise keep the one-minute default.

Before deploying, verify the existing [SQL migration and Redis prerequisites](../better-auth-dotnet/docs/security.md#optional-redis-read-caches), use a shared Data Protection key ring across replicas and isolate Redis prefixes by environment. Validate p95, SQL command rate, Redis errors and hit counts against the production traffic mix during rollout.

## Results by flow

Each cell shows **SELECTs / total SQL commands · median / p95 ms**. All values are per operation. The tenant column includes Redis counters. Combined MFA, OAuth and OIDC rows include both requests. The CSV includes the individual legs, Redis operations and additional configurations.

| Flow | sql | counters | tenant | all |
|---|---:|---:|---:|---:|
| sign-up | 4 / 8.03 · 45.80 / 52.98 | 4 / 6 · 39.85 / 45.32 | 3 / 5 · 39.68 / 43.12 | 3 / 5 · 39.81 / 44.42 |
| email-send | 4 / 9.05 · 7.82 / 11.59 | 4 / 6 · 4.59 / 8.68 | 3 / 5 · 4.40 / 6.92 | 3 / 5 · 4.35 / 7.50 |
| email-confirm | 3 / 7.12 · 6.78 / 9.95 | 3 / 5 · 4.63 / 9.52 | 2 / 4 · 4.50 / 5.96 | 2 / 4 · 4.64 / 7.22 |
| sign-in | 4 / 10.05 · 44.10 / 52.86 | 4 / 6 · 39.79 / 45.15 | 3 / 5 · 39.78 / 44.01 | 3 / 5 · 40.46 / 46.34 |
| wrong-password | 3 / 7.08 · 40.30 / 47.43 | 3 / 4 · 37.69 / 40.77 | 2 / 3 · 37.14 / 39.06 | 2 / 3 · 37.40 / 41.92 |
| admin-login | 1 / 7.08 · 43.06 / 48.19 | 1 / 3 · 41.39 / 44.33 | 1 / 3 · 41.33 / 46.81 | 1 / 3 · 41.78 / 44.82 |
| mfa-total | 9 / 20.15 · 54.23 / 66.08 | 9 / 14 · 47.44 / 53.19 | 7 / 12 · 47.50 / 59.59 | 7 / 12 · 47.56 / 57.55 |
| otp-send | 4 / 10.12 · 8.80 / 11.49 | 4 / 7 · 5.26 / 7.23 | 3 / 6 · 5.29 / 8.55 | 3 / 6 · 5.30 / 7.80 |
| otp-login | 5 / 10.1 · 8.48 / 11.37 | 5 / 8 · 6.01 / 8.58 | 4 / 7 · 6.26 / 9.51 | 4 / 7 · 6.22 / 10.64 |
| link-send | 4 / 10.07 · 8.83 / 11.86 | 4 / 7 · 5.47 / 7.46 | 3 / 6 · 5.39 / 6.22 | 3 / 6 · 5.21 / 9.13 |
| link-login | 5 / 10 · 8.22 / 13.04 | 5 / 8 · 6.00 / 8.80 | 4 / 7 · 6.12 / 8.71 | 4 / 7 · 6.25 / 9.16 |
| oauth-total | 7 / 17.1 · 16.34 / 21.74 | 7 / 13 · 11.54 / 14.26 | 5 / 11 · 11.24 / 13.01 | 4 / 10 · 11.35 / 15.83 |
| oidc-total | 8 / 17.05 · 14.04 / 19.16 | 8 / 14 · 10.56 / 14.48 | 6 / 12 · 10.39 / 13.45 | 5 / 11 · 10.49 / 15.02 |
| options | 2 / 3.12 · 2.44 / 3.94 | 2 / 2 · 1.22 / 2.06 | 1 / 1 · 1.12 / 2.02 | 1 / 1 · 1.10 / 1.85 |
| anonymous | 2 / 4.05 · 3.43 / 4.32 | 2 / 3 · 2.17 / 3.54 | 1 / 2 · 2.04 / 3.18 | 1 / 2 · 1.97 / 3.28 |
| guest-start | 2 / 6 · 4.08 / 5.80 | 2 / 4 · 2.30 / 4.69 | 1 / 3 · 2.27 / 2.77 | 1 / 3 · 2.25 / 4.07 |
| guest-read | 3 / 4 · 2.70 / 3.66 | 3 / 3 · 1.40 / 2.86 | 2 / 2 · 1.32 / 1.72 | 2 / 2 · 1.28 / 2.38 |
| guest-end | 2 / 4 · 3.04 / 4.00 | 2 / 3 · 1.83 / 2.93 | 1 / 2 · 1.79 / 2.91 | 1 / 2 · 1.75 / 2.78 |
| cookie | 3 / 3 · 1.59 / 3.23 | 3 / 3 · 1.55 / 3.04 | 2 / 2 · 1.73 / 3.52 | 2 / 2 · 1.63 / 3.97 |
| first-profile | 3 / 5.2 · 4.61 / 6.53 | 3 / 4 · 3.39 / 4.38 | 2 / 3 · 3.36 / 3.94 | 3 / 4 · 4.30 / 7.18 |
| profile | 3 / 5.15 · 4.67 / 9.48 | 3 / 4 · 3.23 / 4.90 | 2 / 3 · 3.21 / 5.76 | 2 / 3 · 3.26 / 5.66 |
| get-session | 6 / 8.07 · 5.93 / 14.27 | 6 / 7 · 4.44 / 6.34 | 4 / 5 · 4.18 / 8.49 | 4 / 5 · 4.66 / 8.83 |
| sessions | 7 / 9.05 · 6.96 / 30.05 | 7 / 8 · 5.16 / 28.23 | 5 / 6 · 5.31 / 13.33 | 5 / 6 · 5.22 / 7.17 |
| renew | 6 / 10.05 · 8.60 / 13.25 | 6 / 8 · 5.74 / 7.62 | 4 / 6 · 5.91 / 7.44 | 4 / 6 · 5.55 / 7.28 |
| jwt | 3 / 3 · 1.84 / 4.35 | 3 / 3 · 1.69 / 3.05 | 2 / 2 · 1.59 / 2.78 | 2 / 2 · 1.78 / 3.15 |
| exchange | 6 / 10.03 · 8.12 / 11.54 | 6 / 8 · 5.42 / 8.70 | 4 / 6 · 5.45 / 7.24 | 4 / 6 · 5.72 / 7.22 |
| rotate | 3 / 7.05 · 7.05 / 23.61 | 3 / 5 · 4.50 / 20.41 | 2 / 4 · 4.25 / 7.59 | 2 / 4 · 4.09 / 25.09 |
| permission-local | 3 / 3 · 1.84 / 3.69 | 3 / 3 · 1.69 / 2.46 | 2 / 2 · 1.63 / 2.42 | 2 / 2 · 1.96 / 2.70 |
| permission-sql | 4 / 4 · 1.97 / 3.13 | 4 / 4 · 1.86 / 2.67 | 3 / 3 · 1.77 / 2.81 | 3 / 3 · 2.02 / 3.04 |
| api-key | 3 / 6.08 · 5.91 / 8.52 | 3 / 5 · 4.65 / 5.39 | 2 / 4 · 4.88 / 6.08 | 2 / 4 · 4.94 / 6.53 |
| key-create | 6 / 10.22 · 8.75 / 12.38 | 6 / 8 · 6.08 / 8.21 | 4 / 6 · 5.65 / 7.51 | 4 / 6 · 6.04 / 10.17 |
| key-list | 7 / 9.03 · 6.48 / 9.14 | 7 / 8 · 4.92 / 9.34 | 5 / 6 · 4.66 / 7.17 | 5 / 6 · 5.12 / 7.53 |
| key-delete | 6 / 10.03 · 8.05 / 13.08 | 6 / 8 · 5.73 / 9.08 | 4 / 6 · 5.23 / 6.67 | 4 / 6 · 5.54 / 9.28 |
| change-password | 7 / 14.03 · 81.79 / 91.29 | 7 / 10 · 82.64 / 90.28 | 5 / 8 · 84.36 / 90.80 | 6 / 9 · 84.06 / 90.48 |
| reset-request | 4 / 9.05 · 7.99 / 10.21 | 4 / 6 · 6.26 / 11.20 | 3 / 5 · 7.32 / 11.33 | 3 / 5 · 5.41 / 10.26 |
| reset-complete | 3 / 9.05 · 43.02 / 47.90 | 3 / 6 · 43.73 / 46.14 | 2 / 5 · 44.47 / 50.68 | 2 / 5 · 44.13 / 47.97 |
| revoke | 6 / 10.07 · 8.15 / 11.78 | 6 / 8 · 5.99 / 9.76 | 4 / 6 · 5.68 / 7.95 | 5 / 7 · 6.55 / 10.12 |
| revoked-cookie | 3 / 3 · 1.57 / 2.59 | 3 / 3 · 1.57 / 2.83 | 2 / 2 · 1.40 / 1.78 | 2 / 2 · 1.45 / 3.57 |
| sign-out | 6 / 10.12 · 7.67 / 11.28 | 6 / 8 · 5.29 / 8.62 | 4 / 6 · 5.00 / 6.62 | 4 / 6 · 5.41 / 7.92 |
| cookie-x8 | 3 / 3 · 3.87 / 5.91 | 3 / 3 · 4.19 / 7.48 | 2 / 2 · 3.60 / 5.18 | 2 / 2 · 3.95 / 5.90 |
| profile-x8 | 3 / 5.06 · 11.12 / 15.13 | 3 / 4 · 6.95 / 10.04 | 2 / 3 · 6.70 / 8.69 | 2 / 3 · 6.53 / 8.72 |

## Isolating each option

Tenant-only keeps counter work in SQL. Compare it to SQL to estimate the benefit when Redis is optional at runtime.

| Flow | sql | tenant-only | tenant |
|---|---:|---:|---:|
| cookie | 3 / 3 · 1.59 / 3.23 | 2 / 2 · 1.51 / 3.19 | 2 / 2 · 1.73 / 3.52 |
| profile | 3 / 5.15 · 4.67 / 9.48 | 2 / 4.12 · 4.64 / 8.90 | 2 / 3 · 3.21 / 5.76 |
| get-session | 6 / 8.07 · 5.93 / 14.27 | 4 / 6.05 · 6.06 / 9.17 | 4 / 5 · 4.18 / 8.49 |
| sign-in | 4 / 10.05 · 44.10 / 52.86 | 3 / 9.07 · 43.90 / 49.82 | 3 / 5 · 39.78 / 44.01 |
| api-key | 3 / 6.08 · 5.91 / 8.52 | 2 / 5.05 · 5.82 / 10.40 | 2 / 4 · 4.88 / 6.08 |
| guest-read | 3 / 4 · 2.70 / 3.66 | 2 / 3 · 2.76 / 4.08 | 2 / 2 · 1.32 / 1.72 |
| profile-x8 | 3 / 5.06 · 11.12 / 15.13 | 2 / 4.04 · 10.86 / 15.74 | 2 / 3 · 6.70 / 8.69 |

The following comparisons start with Redis counters enabled and add one read cache. Both columns use the same units as above.

| Added cache | Flow | Counters | Counters + cache |
|---|---|---:|---:|
| session | cookie | 3 / 3 · 1.55 / 3.04 | 3 / 3 · 1.75 / 3.56 |
| session | profile | 3 / 4 · 3.23 / 4.90 | 3 / 4 · 3.37 / 4.91 |
| session | get-session | 6 / 7 · 4.44 / 6.34 | 6 / 7 · 5.23 / 9.10 |
| session | profile-x8 | 3 / 4 · 6.95 / 10.04 | 3 / 4 · 7.52 / 9.93 |
| keys | api-key | 3 / 5 · 4.65 / 5.39 | 3 / 5 · 5.62 / 11.41 |
| grants | permission-local | 3 / 3 · 1.69 / 2.46 | 3 / 3 · 1.95 / 3.78 |
| grants | permission-sql | 4 / 4 · 1.86 / 2.67 | 4 / 4 · 2.06 / 4.57 |
| state | oauth-total | 7 / 13 · 11.54 / 14.26 | 6 / 12 · 12.97 / 18.93 |
| state | oidc-total | 8 / 14 · 10.56 / 14.48 | 7 / 13 · 11.09 / 16.80 |

## Method and limits

- Release build, .NET 10, local ARM64 Mac with disposable SQL Server 2022 and Redis 7 containers. Each configuration used a separate in-process ASP.NET Core test host, distinct users and Redis namespace, and the same database and tenant. The SQL Server container runs under emulation. Treat the sizes of the differences as local estimates. Cross-zone traffic, a larger database or different hardware can change the ranking.
- Three warm-up rounds followed by 40 measured rounds. Configuration order was shuffled each round with a fixed seed. Each flow ran sequentially except the x8 tests, which used 21 waves of eight concurrent requests for the same session per configuration. The application clock advanced 31 seconds per round for TOTP. Activity tests used simulated one-minute visits. Timings used a real monotonic clock.
- HTTP timings include middleware through buffered response, excluding client setup, browser and network transit to the app. API key verification times the native service with a single required permission. The inbox and external identity providers are test doubles. Request budgets were raised to exercise counter work without exhausting quotas. Wrong passwords and revoked cookies had to return 401. Other measured requests had to succeed.
- The CSV reports median and nearest-rank p95 in milliseconds. Paired totals add each round’s two request times before computing percentiles. Counts are averages per request or per pair for totals. An EF interceptor counts asynchronous command attempts by SQL prefix. SELECT is a lookup, DECLARE is classified as mixed (including rate-limit reservations), and remaining commands are grouped as writes/other. SQL totals sum all three. Transactions, individual statements inside a batch, physical reads and bytes are outside these counts. Redis operation and hit counts come from the library meter. A decoded hit can still be rejected by SQL.
- The SQL profile uses no Redis. The counters profile moves rate limits and lockouts to Redis. Tenant, session, keys, grants and state each add just the named read cache to counters. All enables counters and all five read caches. The five broad profiles are SQL, counters, tenant-only (tenant reads with SQL counters), tenant and all. Other profiles target the affected operations. Activity5 changes only the SQL activity interval.
- Cookie and JWT use a protected account route. Profile uses the request session snapshot, as in the demo’s profile endpoint. First profile uses a newly issued cookie. Warm reads follow an untimed account request. Get-session exercises the library endpoint. The tenant has no database-backed SSO provider rows. The permission route uses either a fixed local grant or 100 synthetic SQL grants with a single revision query on cache access. Grants stay fixed during timing. The SQL fixture uses a profile version as a stand-in for a real grant revision.
- The report uses the final local run of 11,056 timed operations, excluding warm-ups and setup. The 40-sample p95 is sensitive to a few slow requests. No production traffic weighting, saturation test, Redis failover, live email, external IdP, browser, passkey ceremony or SAML exchange was measured.

## Reproduce

Run from `better-auth-dotnet` with Docker, .NET 10 and Python 3. The benchmark is excluded from ordinary builds. Run it alone because the Redis meter is process-wide.

```sh
mkdir -p artifacts
AUTH_BENCHMARK_OUTPUT="$PWD/artifacts/bench-main.json" AUTH_BENCHMARK_ROUNDS=40 \
  dotnet test tests/Auth.IntegrationTests -c Release -p:AuthBenchmarks=true \
  --filter FullyQualifiedName~AuthFlowBenchmark.Compare
python3 tests/Auth.IntegrationTests/Benchmarks/report.py artifacts/bench-main.json > artifacts/bench-main.csv
```
