# Auth service

A secure, strictly-typed gRPC authentication service tailored for platform identity management.

[![Go Version](https://img.shields.io/badge/Go-%3E%3D1.27.4-00ADD8?style=flat-square&logo=go)](https://go.dev)
[![gRPC](https://img.shields.io/badge/gRPC-API-244c5a?style=flat-square&logo=grpc)](https://grpc.io)
[![PostgreSQL](https://img.shields.io/badge/Database-PostgreSQL-336791?style=flat-square&logo=postgresql)](https://www.postgresql.org/)

## Overview

The auth service acts as the identity provider for the platform. It provides the mechanism to securely log into the admin console and manages the lifecycle of long-lived API keys used by external applications. Accounts are multi-user with role-based access: one administrator and any number of tenants.



## Architecture

This section explains the technologies and physical layout of the service.

- **Framework**: Standard library `net` with `google.golang.org/grpc` for the RPC server
- **Database driver**: `github.com/jackc/pgx/v5/pgxpool` for PostgreSQL connection pooling
- **Validation**: Payload validation at the gRPC interceptor level using `buf.build/go/protovalidate`
- **Logging**: Idiomatic structured logging via `log/slog`

### Project structure

- `controller/`: gRPC server implementation and business logic
- `db/`: PostgreSQL connection management and pool setup
- `internal/password/`: argon2id hashing (PHC format, upgrades legacy hashes on login)
- `internal/secret/`: API key and recovery code generation and hashing
- `sql/`: Schema definitions, stored procedures, and role grants
- `main.go`: Application entrypoint and dependency wiring
- `go.mod`: Dependency management

## Features

This section outlines the capabilities of the auth service.

- **Role-based identity**: One administrator and any number of tenants, each with per-project access.
- **API key management**: Validate, securely rotate, and revoke prefixed API keys, and read back their hint and allowed origins.
- **Payload validation**: Rejects malformed requests before they hit the controller.
- **Secure hash algorithms**: Uses `golang.org/x/crypto` for secure password hashing and comparison.

## Database security

The auth service leverages PostgreSQL with a strict focus on the principle of least privilege:

- Operates under the isolated `account` schema of the shared `infra` database, managing the `creds`, `recovery_code`, `project`, `project_access`, `permission`, and `user_permission` tables
- Generates secure, prefixed API keys in the service (`internal/secret`, using `crypto/rand`); the database stores only their SHA-256 hash and a short hint
- The `auth_service` database role does **not** have direct `INSERT`, `UPDATE`, or `DELETE` permissions on tables
- All database mutations execute through securely defined stored functions

## Getting started

This section explains how to run the auth service locally.

### Prerequisites

- Go 1.27.4 or higher
- PostgreSQL 18+ database instance
- Protocol buffer compilation tools if modifying definitions

### Configuration

Export these variables directly in your shell environment (see `.env.sample`; production passes the same keys with `--env-file`):

| Variable | Description | Required |
| :--- | :--- | :---: |
| `POSTGRES_URL` | Connection string for the PostgreSQL database | **Yes** |
| `PORT` | The port on which the gRPC server will listen (Default: `7295`) | No |
| `INTERNAL_BIND_IP` | Private IP to listen on (the address the gateway dials). No default | **Yes** |
| `INTERNAL_AUTH_TOKEN` | Shared secret (32+ chars) the gateway must send as `authorization: Bearer <token>`. Same value on every service and the gateway | **Yes** |
| `INTERNAL_TLS_CERT` / `INTERNAL_TLS_KEY` | PEM certificate and key; enables TLS on the gRPC listener when both are set | No |
| `RPC_TIMEOUT_MS` | Upper bound per RPC (default `5000`). A shorter deadline sent by the gateway wins | No |
| `METRICS_ADDR` | `host:port` of the plain-HTTP Prometheus `/metrics` listener (gRPC counts and latency by service, method and code, plus Go runtime and process metrics), scraped by the local Alloy. Default `127.0.0.1:9295`; keep it on loopback, it has no authentication | No |
| `AUTH_ALLOW_BOOTSTRAP` | `true` lets a login with an unknown email create the administrator when no administrator exists. Leave unset in normal operation | No |

### Running locally

Run the service using the Go CLI:

```bash
go run main.go
```

To watch for file changes and automatically rebuild and restart the server, use [air](https://github.com/air-verse/air):

```bash
go install github.com/air-verse/air@latest
air
```

## Users, roles and projects

- **Roles.** One administrator (role 1) and any number of tenants (role 2). The administrator can open every project and manage users and projects from the Console. Tenants can open only the projects granted to them that are active.
- **Projects.** `account.project` holds every app shown in the Console (slug, name, URL, icon, status). Status is active, maintenance (visible, but only the administrator can use it) or hidden. The gateway guards the `manager`, `wallet` and `tools` APIs by project slug, so these three built-in projects cannot be deleted and their slug cannot be changed (name, URL, icon and status can).
- **Permissions.** A project can define permissions (`account.permission`), granted per user (`account.user_permission`). The built-in `tools` project has `folio`, `folio-publish` and `stencil`. The identity lists them as `<project>.<permission>` (for example `tools.folio`) for active projects the user can open; the administrator has every permission of every active project. Grants must belong to one of the user's granted projects, so revoking a project drops its grants, and deleting a project or user deletes the grants too.
- **Creating users.** The administrator adds a user by email and picks their projects and permissions. Emails are stored in lower case and are unique regardless of case. The service returns a temporary password, shown once and valid for 7 days. At first login the user must choose a new password that differs from the temporary one, and receives 10 backup codes. Once the temporary password has expired, first login cannot be completed; the administrator issues a new one.
- **Administrator actions.** Reset a user's password (issues a new temporary password and signs them out everywhere), disable or enable them, change their projects and permissions, or delete them. Deleting goes through the gateway (`POST /admin/users/delete`): it disables the account, purges the user's data in Manager, Wallet and Tools, and deletes the Auth account only after all three succeed, so a failed delete leaves the user disabled and can be retried. The administrator account itself cannot be disabled, deleted or re-scoped.
- **API key.** One per user, available to the administrator and to users with active Manager access (Console > API Key). A portfolio uses it to read that user's Manager content and post contact messages. Stored as a SHA-256 hash and shown once when created or rotated; it can be revoked. Its "updated at" time (`key_updated_at`) changes only when the key is rotated. `key_origins` lists up to 10 portfolio origins allowed to use the key from a browser. Losing Manager access (revoked, disabled, or Manager in maintenance) disables the key at once.

## Account recovery

There is no email or SMS reset:

- **Backup codes.** Ten one-time codes are issued at first login and can be regenerated or destroyed from the Console's Security page (both need the current password). "Forgot password?" on the login page takes an email, one code and a new password. A reset signs the account out everywhere.
- **Tenants without codes.** The administrator resets their password from Console > Users.
- **Administrator without codes (last resort, needs server access).** As the schema owner, delete the administrator and its child rows in one transaction (`begin; delete from account.recovery_code where userId = <id>; delete from account.user_permission where userId = <id>; delete from account.project_access where userId = <id>; delete from account.creds where id = <id>; commit;`), set `AUTH_ALLOW_BOOTSTRAP=true`, restart, log in (this recreates the administrator with that email and password), then unset the variable and restart again. Tenants keep working meanwhile. Only an email with no account can claim the empty administrator role, and only while the variable is set.

## Database schema

`sql/script.sql` is the idempotent schema, with tables, functions and role grants. Existing databases are upgraded with one-off scripts at the workspace root (see `DEPLOYMENT.md`). The current one, `prod-oneoff-folio.sql`, reloads this script, which adds the `folio-publish` permission, before upgrading the Tools schema.

## Testing

`go test ./...` runs the unit tests. The stored procedures have integration tests behind the `integration` build tag. They need a disposable PostgreSQL database named `infra` and a superuser connection string, and they drop and re-create the `account` schema:

```bash
AUTH_TEST_POSTGRES_URL="postgres://postgres:<password>@127.0.0.1:5432/infra?sslmode=disable" go test -tags integration ./...
```

## Deployment

The service is containerized and leverages a manually triggered GitHub Actions workflow (`.github/workflows/main.yml`, `workflow_dispatch`) for builds and deployment to a remote VM using Podman. The SSH deploy step verifies the VM host key against the `VM_SSH_FINGERPRINT` secret (the SHA256 fingerprint of the VM host key the deploy action receives; see `DEPLOYMENT.md` step 0), together with `VM_IP`, `VM_USER`, `VM_KEY` and `PAT_TOKEN`. The container runs with `--restart always`, so the rootless `podman-restart` user service (with linger enabled, see `DEPLOYMENT.md`) brings it back after a reboot.
