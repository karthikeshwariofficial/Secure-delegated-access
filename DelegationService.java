package com.securedelegate;

import java.sql.*;
import java.time.LocalDateTime;

public class DelegationService {
    public void grant(long ownerId, long fileId, String delegateUsername, String permission, int hours) throws Exception {
        if (!permission.equals("VIEW") && !permission.equals("DOWNLOAD")) throw new IllegalArgumentException("Permission must be VIEW or DOWNLOAD.");
        if (hours < 1 || hours > 720) throw new IllegalArgumentException("Expiry must be between 1 and 720 hours.");
        String find = "SELECT USER_ID FROM APP_USERS WHERE USERNAME=?";
        try (Connection c = DBConnection.getConnection(); PreparedStatement f = c.prepareStatement(find)) {
            f.setString(1, delegateUsername);
            long delegateId;
            try (ResultSet r = f.executeQuery()) {
                if (!r.next()) throw new IllegalArgumentException("Delegate username not found.");
                delegateId = r.getLong(1);
            }
            String owns = "SELECT COUNT(*) FROM CLOUD_FILES WHERE FILE_ID=? AND OWNER_ID=? AND IS_ACTIVE='Y'";
            try (PreparedStatement o = c.prepareStatement(owns)) {
                o.setLong(1, fileId); o.setLong(2, ownerId);
                try (ResultSet r = o.executeQuery()) { r.next(); if (r.getInt(1) == 0) throw new SecurityException("You do not own this active file."); }
            }
            String sql = "INSERT INTO FILE_ACCESS (FILE_ID, DELEGATE_ID, PERMISSION, EXPIRES_AT) VALUES (?, ?, ?, ?)";
            try (PreparedStatement p = c.prepareStatement(sql)) {
                p.setLong(1, fileId); p.setLong(2, delegateId); p.setString(3, permission);
                p.setTimestamp(4, Timestamp.valueOf(LocalDateTime.now().plusHours(hours))); p.executeUpdate();
            }
            AuditService.log(ownerId, fileId, "GRANT", "Granted " + permission + " to " + delegateUsername + " for " + hours + " hour(s)");
        }
    }

    public void revoke(long ownerId, long accessId) throws Exception {
        String sql = "UPDATE FILE_ACCESS A SET REVOKED_AT=CURRENT_TIMESTAMP WHERE A.ACCESS_ID=? AND EXISTS " +
                "(SELECT 1 FROM CLOUD_FILES F WHERE F.FILE_ID=A.FILE_ID AND F.OWNER_ID=?) AND A.REVOKED_AT IS NULL";
        try (Connection c = DBConnection.getConnection(); PreparedStatement p = c.prepareStatement(sql)) {
            p.setLong(1, accessId); p.setLong(2, ownerId);
            if (p.executeUpdate() == 0) throw new SecurityException("Access record not found, already revoked, or not yours.");
        }
        AuditService.log(ownerId, null, "REVOKE", "Revoked access record " + accessId);
    }
}
