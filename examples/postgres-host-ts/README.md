# postgres-host-ts

Two concurrent withdrawals from one account on PostgreSQL through Drizzle (`drizzle-orm/node-postgres`) and `pg`, with tear's PostgreSQL wire proxy scheduling statement interleavings on the `db` stream.

## Run with an owned local `postgres` (PostgreSQL 13+)

```sh
TEAR_POSTGRES=/path/to/postgres tear test examples/postgres-host-ts/bank.tear.ts --plant-bug --schedule random --runs 100
TEAR_POSTGRES=/path/to/postgres tear test examples/postgres-host-ts/bank.tear.ts --fixed --schedule random --runs 100
```

## Run against an existing PostgreSQL (for example Docker)

```sh
docker run --rm -d --name tear-pg -e POSTGRES_PASSWORD=tear -p 5432:5432 postgres:17-alpine -c deadlock_timeout=10ms
TEAR_POSTGRES_URL=postgres://postgres:tear@127.0.0.1:5432/postgres \
  tear test examples/postgres-host-ts/bank.tear.ts --plant-bug --schedule random --runs 100
```
