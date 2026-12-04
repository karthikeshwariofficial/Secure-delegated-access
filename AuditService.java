package com.securedelegate;

import java.sql.Connection;
import java.sql.PreparedStatement;

public class AuditService {
    public static void log(Long userId, Long fileId, String action, String details) {
        String sql = "INSERT INTO AUDIT_LOGS (USER_ID, FILE_ID, ACTION, DETAILS) VALUES (?, ?, ?, ?)";
        try (Connection c = DBConnection.getConnection(); PreparedStatement p = c.prepareStatement(sql)) {
            if (userId == null) p.setNull(1, java.sql.Types.NUMERIC); else p.setLong(1, userId);
            if (fileId == null) p.setNull(2, java.sql.Types.NUMERIC); else p.setLong(2, fileId);
            p.setString(3, action); p.setString(4, details); p.executeUpdate();
        } catch (Exception e) { System.err.println("Audit log could not be saved: " + e.getMessage()); }
    }
}
