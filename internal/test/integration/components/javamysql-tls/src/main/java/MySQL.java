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

public class MySQL {
    // Connector/J emits its own spans when it finds the OpenTelemetry API.
    private static final String URL =
        "jdbc:mysql://sqlserver:3306/sakila?sslMode=REQUIRED&openTelemetry=DISABLED";

    public static void main(String[] args) throws IOException {
        HttpServer server = HttpServer.create(new InetSocketAddress(8080), 0);
        server.createContext("/newconnquery_tls", MySQL::queryOnNewConnection);
        server.start();
    }

    private static void queryOnNewConnection(HttpExchange exchange) throws IOException {
        int status = 200;
        try (Connection connection = DriverManager.getConnection(URL, "sakila", "p_ssW0rd");
             Statement statement = connection.createStatement();
             ResultSet films = statement.executeQuery("SELECT * FROM film WHERE film_id = 1")) {
            films.next();
        } catch (SQLException e) {
            e.printStackTrace();
            status = 500;
        }
        exchange.sendResponseHeaders(status, -1);
        exchange.close();
    }
}
