package com.cloudsecurity;

import org.springframework.test.context.DynamicPropertyRegistry;

import java.sql.DriverManager;
import java.sql.SQLException;
import java.util.Locale;
import java.util.Objects;
import java.util.UUID;

public final class IntegrationDatabase {
    private IntegrationDatabase() {
    }

    public static void configure(DynamicPropertyRegistry properties, String h2Name) {
        String postgresUrl = System.getenv("CLOUDVAULT_TEST_POSTGRES_URL");
        if (postgresUrl == null || postgresUrl.isBlank()) {
            properties.add("spring.datasource.url", () -> "jdbc:h2:mem:" + h2Name + ";DB_CLOSE_DELAY=-1");
            return;
        }

        if (!postgresUrl.startsWith("jdbc:postgresql://")
                || postgresUrl.toLowerCase(Locale.ROOT).contains("currentschema=")) {
            throw new IllegalArgumentException("Provide a PostgreSQL test database URL without currentSchema");
        }
        String username = Objects.requireNonNull(System.getenv("CLOUDVAULT_TEST_POSTGRES_USERNAME"),
                "CLOUDVAULT_TEST_POSTGRES_USERNAME must be set");
        String password = Objects.requireNonNull(System.getenv("CLOUDVAULT_TEST_POSTGRES_PASSWORD"),
                "CLOUDVAULT_TEST_POSTGRES_PASSWORD must be set");
        String schema = "cloudvault_test_" + UUID.randomUUID().toString().replace("-", "");
        try (var connection = DriverManager.getConnection(postgresUrl, username, password);
             var statement = connection.createStatement()) {
            statement.execute("CREATE SCHEMA " + schema);
        } catch (SQLException failure) {
            throw new IllegalStateException("Could not create an isolated PostgreSQL test schema", failure);
        }

        String separator = postgresUrl.contains("?") ? "&" : "?";
        properties.add("spring.datasource.url", () -> postgresUrl + separator + "currentSchema=" + schema);
        properties.add("spring.datasource.username", () -> username);
        properties.add("spring.datasource.password", () -> password);
        properties.add("spring.datasource.driver-class-name", () -> "org.postgresql.Driver");
    }
}
