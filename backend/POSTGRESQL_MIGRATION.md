# Move existing CloudVault metadata from H2 to PostgreSQL

Use this process if the existing local application already has accounts, files, or shares. The migration preserves account IDs, BCrypt hashes, file IDs, grants, audit events, and client-encrypted version metadata. Start with a fresh PostgreSQL database. For a fresh CloudVault installation, starting the PostgreSQL profile creates the tables directly.

## Prepare the source and destination

1. Stop the Spring instance that uses H2. Copy its `.mv.db` file to a private backup location after it stops. Work from that copy. Verify which workspace the running instance used before you take the snapshot.
2. Keep the existing encrypted-blob directory, server keystore directory (including signed Merkle receipts), and independent witness database together with their application version. The migration does not copy or regenerate any of these files. Keep the witness outside the application database and its backup boundary.
3. Create a PostgreSQL database for CloudVault and give the backend account ownership of the CloudVault tables. Start the backend once with the PostgreSQL profile and watch for successful schema creation. Stop the backend before applying the migration. Use the same storage and witness locations when you subsequently start PostgreSQL-backed CloudVault.

## Dry run and apply

From the `backend` directory on Windows with PowerShell 7 and Java 17 or newer:

```powershell
mvn dependency:build-classpath "-DincludeArtifactIds=h2,postgresql" "-Dmdep.outputFile=target/migration-classpath.txt"
$cloudVaultJdbc = (Get-Content -LiteralPath 'target/migration-classpath.txt' -Raw).Trim()

$env:CLOUDVAULT_MIGRATE_H2_URL = 'jdbc:h2:file:C:/private-backups/cloudvault/cloudsecurity'
$env:CLOUDVAULT_MIGRATE_H2_USER = 'existing-h2-user'
$env:CLOUDVAULT_MIGRATE_H2_PASSWORD = Read-Host 'H2 password' -MaskInput
$env:CLOUDVAULT_MIGRATE_PG_URL = 'jdbc:postgresql://127.0.0.1:5432/cloudvault'
$env:CLOUDVAULT_MIGRATE_PG_USER = 'cloudvault-app-user'
$env:CLOUDVAULT_MIGRATE_PG_PASSWORD = Read-Host 'PostgreSQL password' -MaskInput

java --class-path $cloudVaultJdbc tools/MigrateCloudVault.java
# After the dry run has reported the expected source counts, apply the copy.
java --class-path $cloudVaultJdbc tools/MigrateCloudVault.java --apply

Remove-Item -LiteralPath Env:CLOUDVAULT_MIGRATE_H2_PASSWORD
Remove-Item -LiteralPath Env:CLOUDVAULT_MIGRATE_PG_PASSWORD
```

Use the H2 backup path without the `.mv.db` suffix or extra JDBC options. The tool opens the copied database in read-only mode. Dry run checks the current application tables and source row counts. Apply locks the destination tables, rejects any nonempty CloudVault table, verifies the copied data before commit, and advances generated IDs without reusing IDs previously issued by H2. Failed copies roll back. The source snapshot is available if the operation needs to be retried.

After migration, start PostgreSQL-backed CloudVault and sign in to an existing account. Confirm that previously owned and shared files are listed and that their downloads and integrity checks behave as before. Retain the H2 backup until this verification is complete.

## Integration exercise

The migration smoke test builds temporary H2 metadata, checks a clean PostgreSQL target, and exercises dry run, atomic rollback, all seven table copies, and identity allocation. Point it at a newly created disposable PostgreSQL database literally named `cv_migration_test_db` on a loopback address. Supply its JDBC URL and credentials in `CLOUDVAULT_MIGRATE_TEST_PG_URL`, `CLOUDVAULT_MIGRATE_TEST_PG_USER`, and `CLOUDVAULT_MIGRATE_TEST_PG_PASSWORD`.

```powershell
$cloudVaultTestClasses = Join-Path $env:TEMP ('cloudvault-migration-test-' + [guid]::NewGuid())
New-Item -ItemType Directory -Path $cloudVaultTestClasses | Out-Null
javac -encoding UTF-8 -d $cloudVaultTestClasses tools/MigrateCloudVault.java tools/MigrateCloudVaultTest.java
java --class-path "$cloudVaultTestClasses;$cloudVaultJdbc" MigrateCloudVaultTest
```
