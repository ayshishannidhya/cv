import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.ResultSetMetaData;
import java.sql.SQLException;
import java.sql.Statement;
import java.sql.Types;
import java.time.LocalDateTime;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.stream.Collectors;

/** One-time, offline H2 metadata migration. Reads a snapshot and writes to an empty PostgreSQL schema. */
public final class MigrateCloudVault {
    private static final int BATCH_SIZE = 200;
    private static final List<String> MERKLE = List.of("merkle_version", "merkle_algorithm", "merkle_chunk_size",
            "merkle_chunk_count", "merkle_root");
    private static final List<String> GRANT_POLICY = List.of("issuer", "delegated_by", "allow_download",
            "allow_reshare", "allow_delete_for_everyone");
    private static final List<Table> TABLES = List.of(
            new Table("users", true, false,
                    "id username email password_hash rsa_public_key created_at"),
            new Table("encrypted_files", true, false,
                    "id original_filename stored_filename file_size content_type iv owner_id uploaded_at "
                    + String.join(" ", MERKLE)),
            new Table("file_key_entries", true, false, "id file_id user_id encrypted_aes_key key_type"),
            new Table("audit_events", true, true,
                    "id event_type outcome occurred_at actor_user_id owner_user_id recipient_user_id file_id filename"),
            new Table("client_encrypted_files", false, true, "uid username created_at"),
            new Table("client_encrypted_versions", false, true,
                    "digest file_uid sequence manifest signature blob merkle_index created_at"),
            new Table("client_encrypted_grants", false, true,
                    "id file_uid version_digest username enc ciphertext signature " + String.join(" ", GRANT_POLICY)));

    private record Table(String name, boolean identity, boolean optional, List<String> columns) {
        private Table(String name, boolean identity, boolean optional, String columns) {
            this(name, identity, optional, List.of(columns.split(" ")));
        }
    }

    private record TablePlan(Table table, boolean present, Set<String> sourceColumns, int[] types,
                             long rows, long nextIdentity) {}

    private record RowCheck(long count, byte[] digest) {}

    public static void main(String[] args) {
        try {
            boolean apply = args.length == 1 && "--apply".equals(args[0]);
            if (!apply && args.length != 0) throw new IllegalArgumentException("Usage: MigrateCloudVault.java [--apply]");
            migrate(apply);
        } catch (IllegalArgumentException | IllegalStateException e) {
            System.err.println(e.getMessage());
            System.exit(1);
        } catch (SQLException e) {
            // Driver detail can include account data, password hashes, or signing metadata.
            System.err.println("Database operation failed (SQLSTATE " + e.getSQLState() + "). "
                    + "Check credentials, database schema, and migration prerequisites.");
            System.exit(1);
        }
    }

    private static void migrate(boolean apply) throws SQLException {
        String h2Url = setting("H2_URL");
        if (!h2Url.startsWith("jdbc:h2:file:") || h2Url.contains(";")) {
            throw new IllegalArgumentException("Supply an H2 file URL for the offline snapshot, without JDBC options.");
        }
        String pgUrl = setting("PG_URL");
        if (!pgUrl.startsWith("jdbc:postgresql://")) {
            throw new IllegalArgumentException("Supply a PostgreSQL JDBC URL for the destination.");
        }
        try (Connection source = DriverManager.getConnection(h2Url + ";IFEXISTS=TRUE;ACCESS_MODE_DATA=r",
                    setting("H2_USER"), setting("H2_PASSWORD"));
             Connection target = DriverManager.getConnection(pgUrl, setting("PG_USER"), setting("PG_PASSWORD"))) {
            target.setAutoCommit(false);
            boolean committed = false;
            try {
                if (apply) lockTarget(target);
                List<TablePlan> plan = plan(source, target);
                for (TablePlan item : plan) {
                    System.out.printf("%s: %d source rows%s%n", item.table().name(), item.rows(),
                            item.present() ? "" : " (table absent in older H2 schema)");
                }
                if (!apply) {
                    System.out.println("Dry run passed. No rows or sequences were changed.");
                    return;
                }
                for (TablePlan item : plan) {
                    if (!item.present()) continue;
                    try {
                        copyAndVerify(source, target, item);
                        if (item.table().identity()) restartIdentity(target, item);
                    } catch (SQLException e) {
                        throw new IllegalStateException("Migration failed for " + item.table().name()
                                + " (SQLSTATE " + e.getSQLState() + ").");
                    }
                }
                target.commit();
                committed = true;
                System.out.println("Migration committed. Recheck normal application workflows before switching traffic.");
            } finally {
                if (!committed) target.rollback();
            }
        }
    }

    private static List<TablePlan> plan(Connection source, Connection target) throws SQLException {
        Set<String> sourceTables = new HashSet<>();
        try (ResultSet rows = source.getMetaData().getTables(null, "PUBLIC", null, new String[] { "BASE TABLE" })) {
            while (rows.next()) sourceTables.add(rows.getString("TABLE_NAME").toLowerCase(Locale.ROOT));
        }
        long clientTables = sourceTables.stream().filter(name -> name.startsWith("client_encrypted_")).count();
        if (clientTables != 0 && clientTables != 3) throw new IllegalStateException("Incomplete E2EE source schema.");
        List<TablePlan> result = new ArrayList<>();
        for (Table table : TABLES) {
            String destination = qualified("public", table.name());
            int[] types;
            try (Statement statement = target.createStatement();
                    ResultSet empty = statement.executeQuery("SELECT " + targetColumns(table) + " FROM "
                            + destination + " WHERE 1=0")) {
                types = new int[table.columns().size()];
                ResultSetMetaData columns = empty.getMetaData();
                for (int i = 0; i < types.length; i++) types[i] = destinationType(columns, i + 1);
            } catch (SQLException e) {
                throw new IllegalStateException("Prepare the destination schema before migrating table " + table.name()
                        + " (SQLSTATE " + e.getSQLState() + ").");
            }
            if (count(target, destination) != 0) {
                throw new IllegalStateException("The destination table " + table.name() + " already contains rows.");
            }
            if (!sourceTables.contains(table.name())) {
                if (!table.optional()) throw new IllegalStateException("H2 source is missing " + table.name() + ".");
                result.add(new TablePlan(table, false, Set.of(), types, 0, 0));
                continue;
            }
            Set<String> sourceColumns = inspectSourceColumns(source, table);
            long next = table.identity() ? nextIdentity(source, table) : 0;
            result.add(new TablePlan(table, true, sourceColumns, types, count(source, sourceTable(table)), next));
        }
        return result;
    }

    private static int destinationType(ResultSetMetaData columns, int column) throws SQLException {
        // PostgreSQL's driver can report both timestamp types as java.sql.Types.TIMESTAMP.
        return "timestamptz".equals(columns.getColumnTypeName(column))
                ? Types.TIMESTAMP_WITH_TIMEZONE : columns.getColumnType(column);
    }

    private static Set<String> inspectSourceColumns(Connection source, Table table) throws SQLException {
        Set<String> sourceColumns = new HashSet<>();
        try (ResultSet columns = source.getMetaData().getColumns(null, "PUBLIC", table.name().toUpperCase(Locale.ROOT), null)) {
            while (columns.next()) sourceColumns.add(columns.getString("COLUMN_NAME").toLowerCase(Locale.ROOT));
        }
        for (String column : table.columns()) {
            boolean optional = (table.name().equals("encrypted_files") && MERKLE.contains(column))
                    || (table.name().equals("client_encrypted_grants") && GRANT_POLICY.contains(column));
            if (!sourceColumns.contains(column) && !optional) {
                throw new IllegalStateException("H2 table " + table.name() + " is missing column " + column + ".");
            }
        }
        if (!new HashSet<>(table.columns()).containsAll(sourceColumns)) {
            throw new IllegalStateException("H2 table " + table.name() + " has columns unknown to this migration.");
        }
        return sourceColumns;
    }

    private static long nextIdentity(Connection source, Table table) throws SQLException {
        try (PreparedStatement query = source.prepareStatement("""
                SELECT IDENTITY_BASE, IDENTITY_INCREMENT FROM INFORMATION_SCHEMA.COLUMNS
                WHERE TABLE_SCHEMA = 'PUBLIC' AND TABLE_NAME = ? AND COLUMN_NAME = 'ID'
                """)) {
            query.setString(1, table.name().toUpperCase(Locale.ROOT));
            try (ResultSet rows = query.executeQuery()) {
                if (!rows.next()) throw new IllegalStateException("Missing H2 identity for " + table.name() + ".");
                long next = rows.getLong(1);
                if (rows.wasNull() || next <= 0 || rows.getLong(2) != 1) {
                    throw new IllegalStateException("Unsupported H2 identity for " + table.name() + ".");
                }
                return next;
            }
        }
    }

    private static void lockTarget(Connection target) throws SQLException {
        String names = TABLES.stream().map(table -> qualified("public", table.name())).collect(Collectors.joining(", "));
        try (Statement statement = target.createStatement()) {
            statement.execute("LOCK TABLE " + names + " IN ACCESS EXCLUSIVE MODE NOWAIT");
        } catch (SQLException e) {
            throw new IllegalStateException("Could not lock the empty destination tables. Initialize the schema "
                    + "and stop other application connections first (SQLSTATE " + e.getSQLState() + ").");
        }
    }

    private static void copyAndVerify(Connection source, Connection target, TablePlan item) throws SQLException {
        Table table = item.table();
        String targetName = qualified("public", table.name());
        String selected = table.columns().stream().map(column -> item.sourceColumns().contains(column)
                ? quote(column.toUpperCase(Locale.ROOT)) : "NULL").collect(Collectors.joining(", "));
        String slots = String.join(", ", java.util.Collections.nCopies(table.columns().size(), "?"));
        String insertSql = "INSERT INTO " + targetName + " (" + targetColumns(table) + ")"
                + (table.identity() ? " OVERRIDING SYSTEM VALUE" : "") + " VALUES (" + slots + ")";
        RowCheck from;
        try (Statement statement = source.createStatement();
                ResultSet rows = statement.executeQuery("SELECT " + selected + " FROM " + sourceTable(table));
                PreparedStatement insert = target.prepareStatement(insertSql)) {
            from = processRows(rows, item.types(), insert);
        }
        RowCheck copied;
        try (Statement statement = target.createStatement()) {
            statement.setFetchSize(BATCH_SIZE);
            try (ResultSet rows = statement.executeQuery("SELECT " + targetColumns(table) + " FROM " + targetName)) {
                copied = processRows(rows, item.types(), null);
            }
        }
        if (from.count() != item.rows() || copied.count() != from.count()
                || !Arrays.equals(from.digest(), copied.digest())) {
            throw new IllegalStateException("Row validation failed for " + table.name() + ".");
        }
    }

    private static RowCheck processRows(ResultSet rows, int[] types, PreparedStatement insert) throws SQLException {
        long count = 0;
        MessageDigest check = sha256();
        byte[] aggregate = new byte[32];
        while (rows.next()) {
            for (int i = 0; i < types.length; i++) {
                int column = i + 1;
                Object value = readValue(rows, column, types[i]);
                updateDigest(check, value);
                if (insert != null) {
                    if (value == null) insert.setNull(column, types[i]);
                    else insert.setObject(column, value);
                }
            }
            count++;
            byte[] rowDigest = check.digest();
            for (int i = 0; i < aggregate.length; i++) aggregate[i] ^= rowDigest[i];
            if (insert != null) {
                insert.addBatch();
                if (count % BATCH_SIZE == 0) insert.executeBatch();
            }
        }
        if (insert != null && count % BATCH_SIZE != 0) insert.executeBatch();
        return new RowCheck(count, aggregate);
    }

    private static Object readValue(ResultSet rows, int column, int type) throws SQLException {
        return switch (type) {
            case Types.BIGINT -> rows.getObject(column, Long.class);
            case Types.BOOLEAN, Types.BIT -> rows.getObject(column, Boolean.class);
            case Types.INTEGER, Types.SMALLINT -> rows.getObject(column, Integer.class);
            case Types.TIMESTAMP -> rows.getObject(column, LocalDateTime.class);
            case Types.TIMESTAMP_WITH_TIMEZONE -> {
                OffsetDateTime value = rows.getObject(column, OffsetDateTime.class);
                yield value == null ? null : value.withOffsetSameInstant(ZoneOffset.UTC);
            }
            case Types.VARCHAR, Types.LONGVARCHAR, Types.CHAR -> rows.getString(column);
            default -> throw new IllegalStateException("Unsupported destination column type " + type + ".");
        };
    }

    private static void updateDigest(MessageDigest digest, Object value) {
        byte[] bytes = value == null ? null : value.toString().getBytes(StandardCharsets.UTF_8);
        digest.update(ByteBuffer.allocate(4).putInt(bytes == null ? -1 : bytes.length).array());
        if (bytes != null) digest.update(bytes);
    }

    private static MessageDigest sha256() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new AssertionError(e);
        }
    }

    private static void restartIdentity(Connection target, TablePlan item) throws SQLException {
        String name = qualified("public", item.table().name());
        long next;
        try (Statement statement = target.createStatement();
                ResultSet rows = statement.executeQuery("SELECT COALESCE(max(id), 0) FROM " + name)) {
            rows.next();
            long highest = rows.getLong(1);
            next = Math.max(item.nextIdentity(), Math.addExact(highest, 1));
        }
        // Hibernate can create a serial column on PostgreSQL even though it uses GenerationType.IDENTITY.
        // Both serial and SQL-standard identity columns have an owned sequence.
        String sequence;
        try (PreparedStatement query = target.prepareStatement("""
                SELECT ns.nspname, seq.relname FROM pg_catalog.pg_class seq
                JOIN pg_catalog.pg_namespace ns ON ns.oid = seq.relnamespace
                WHERE seq.oid = pg_catalog.pg_get_serial_sequence(?, 'id')::regclass
                  AND seq.relkind = 'S'
                """)) {
            query.setString(1, name);
            try (ResultSet row = query.executeQuery()) {
                if (!row.next()) throw new IllegalStateException("Missing owned PostgreSQL sequence for " + item.table().name() + ".");
                sequence = qualified(row.getString(1), row.getString(2));
            }
        }
        try (Statement statement = target.createStatement()) {
            statement.execute("ALTER SEQUENCE " + sequence + " RESTART WITH " + next);
        }
    }

    private static long count(Connection connection, String table) throws SQLException {
        try (Statement statement = connection.createStatement();
                ResultSet rows = statement.executeQuery("SELECT count(*) FROM " + table)) {
            rows.next();
            return rows.getLong(1);
        }
    }

    private static String targetColumns(Table table) {
        return table.columns().stream().map(MigrateCloudVault::quote).collect(Collectors.joining(", "));
    }

    private static String sourceTable(Table table) {
        return qualified("PUBLIC", table.name().toUpperCase(Locale.ROOT));
    }

    private static String qualified(String schema, String table) {
        return quote(schema) + "." + quote(table);
    }

    private static String quote(String identifier) {
        return "\"" + identifier.replace("\"", "\"\"") + "\"";
    }

    private static String setting(String name) {
        String variable = "CLOUDVAULT_MIGRATE_" + name;
        String value = System.getenv(variable);
        if (value == null || value.isBlank()) throw new IllegalArgumentException("Set " + variable + ".");
        return value;
    }
}
