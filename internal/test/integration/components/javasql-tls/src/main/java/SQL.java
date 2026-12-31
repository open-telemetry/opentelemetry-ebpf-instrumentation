// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

public class SQL {
    // Connector/J emits its own spans when it finds the OpenTelemetry API.
    private static final String MYSQL_URL =
        "jdbc:mysql://sqlserver:3306/sakila?sslMode=REQUIRED&openTelemetry=DISABLED";
    private static final String POSTGRES_URL =
        "jdbc:postgresql://postgres:5432/sqltest?sslmode=require";

    public static void main(String[] args) throws IOException {
        HttpServer server = HttpServer.create(new InetSocketAddress(8080), 0);
        server.createContext("/mysql/newconnquery_tls", exchange ->
            queryOnNewConnection(exchange, MYSQL_URL, "sakila", "p_ssW0rd",
                "SELECT * FROM film WHERE film_id = 1"));
        server.createContext("/postgres/newconnquery_tls", exchange ->
            queryOnNewConnection(exchange, POSTGRES_URL, "postgres", "postgres",
                "SELECT * FROM accounting.contacts WHERE id = 1"));
        server.start();
    }

    private static void queryOnNewConnection(
            HttpExchange exchange, String url, String user, String password, String query)
            throws IOException {
        int status = 200;
        try (Connection connection = DriverManager.getConnection(url, user, password);
             Statement statement = connection.createStatement();
             ResultSet rows = statement.executeQuery(query)) {
            rows.next();
        } catch (SQLException e) {
            e.printStackTrace();
            status = 500;
        }
        exchange.sendResponseHeaders(status, -1);
        exchange.close();
    }
}
