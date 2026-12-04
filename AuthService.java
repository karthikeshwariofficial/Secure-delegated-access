
package com.securedelegate;

import java.sql.*;

public class AuthService {

    public long register(String username, char[] password) throws Exception {

        if (username == null ||
            !username.matches("[A-Za-z0-9_]{3,50}") ||
            password == null || password.length < 8) {

            throw new IllegalArgumentException(
                "Username must be 3-50 letters/numbers/underscore; password must be at least 8 characters."
            );
        }

        String idSql = "SELECT APP_USERS_SEQ.NEXTVAL FROM DUAL";

        String insertSql =
            "INSERT INTO APP_USERS (USER_ID, USERNAME, PASSWORD_HASH) VALUES (?, ?, ?)";

        try (Connection c = DBConnection.getConnection()) {

            long userId;

            try (PreparedStatement idStmt = c.prepareStatement(idSql);
                 ResultSet r = idStmt.executeQuery()) {

                r.next();
                userId = r.getLong(1);
            }

            try (PreparedStatement p = c.prepareStatement(insertSql)) {

                p.setLong(1, userId);
                p.setString(2, username);
                p.setString(3, PasswordUtil.hashPassword(password));

                p.executeUpdate();
            }

            return userId;
        }
    }

    public long login(String username, char[] password) throws Exception {

        String sql =
            "SELECT USER_ID, PASSWORD_HASH FROM APP_USERS WHERE USERNAME = ?";

        try (Connection c = DBConnection.getConnection();
             PreparedStatement p = c.prepareStatement(sql)) {

            p.setString(1, username);

            try (ResultSet r = p.executeQuery()) {

                if (r.next() &&
                    PasswordUtil.verifyPassword(
                        password, r.getString("PASSWORD_HASH"))) {

                    return r.getLong("USER_ID");
                }
            }
        }

        throw new SecurityException("Invalid username or password.");
    }
}
