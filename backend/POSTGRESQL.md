# Run CloudVault with PostgreSQL

Use a dedicated database and login role for CloudVault. In pgAdmin, use **Login/Group Roles** to create an application role with a password and **Databases** to create a database owned by that role. The application role needs permission to create its tables in the selected schema on first startup. It can run without PostgreSQL superuser rights. The default schema is `public`.

Use the PostgreSQL host and port from the pgAdmin server connection, the database name, and the application role credentials. The pgAdmin master password only unlocks pgAdmin itself.

From the CloudVault project root in PowerShell 7, set the profile and connection settings for the backend process.

```powershell
$env:SPRING_PROFILES_ACTIVE = 'postgres'
$env:CLOUDVAULT_DB_URL = 'jdbc:postgresql://127.0.0.1:5432/cloudvault'
$env:CLOUDVAULT_DB_USERNAME = 'cloudvault_app'
$env:CLOUDVAULT_DB_PASSWORD = Read-Host 'CloudVault PostgreSQL role password' -MaskInput
mvn -f backend/pom.xml spring-boot:run
```

For IntelliJ, configure the same variables in the backend run configuration. Keep passwords in local environment settings or a secret manager. For PostgreSQL on another machine, configure the trusted server CA and use the PostgreSQL driver's `sslmode=verify-full`.

Spring creates or updates the application tables after it connects. The `users` table stores account records and salted password hashes. File metadata, Merkle manifests, permissions, and audit events are stored in the same database. File ciphertext and the legacy server keystore use the configured disk locations. Browser private keys stay in the browser. The independent witness continues to use its own database.

Changing the profile opens a different database. Copying existing H2 accounts and file metadata into PostgreSQL requires a data migration that preserves primary keys. Keep the existing encrypted file directories, legacy key directory, and witness database when migrating. Starting without the `postgres` profile still opens the existing H2 database.

The legacy Merkle integrity, server download and audit, and browser-encrypted API integration suites can also run against a disposable PostgreSQL database. Each suite creates an isolated schema. Set the following variables in a test shell, using a dedicated test database and test role, then run the three suites.

```powershell
$env:CLOUDVAULT_TEST_POSTGRES_URL = 'jdbc:postgresql://127.0.0.1:5432/cloudvault_test'
$env:CLOUDVAULT_TEST_POSTGRES_USERNAME = 'cloudvault_test'
$env:CLOUDVAULT_TEST_POSTGRES_PASSWORD = Read-Host 'PostgreSQL test role password' -MaskInput
mvn -f backend/pom.xml test '-Dtest=FileIntegrityIntegrationTest,ServerDownloadAuditIntegrationTest,ClientEncryptedFileIntegrationTest'
```

On PostgreSQL 17, all 31 tests in these suites passed. A separate HTTP run with the `postgres` profile verified that registration persisted in `public.users`, the authenticated client-encrypted list returned HTTP 200, and a server-encrypted attachment downloaded with a verified Merkle status and matching bytes.
