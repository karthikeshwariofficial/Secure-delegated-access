
package com.securedelegate;

import java.awt.Desktop;
import javax.swing.JOptionPane;
import java.io.IOException;
import java.nio.file.*;
import java.security.MessageDigest;
import java.sql.*;
import java.util.HexFormat;

public class FileService {

    private static final Path STORAGE =
            Paths.get("storage").toAbsolutePath().normalize();

    public long upload(long ownerId, Path source, String accessKey)
            throws Exception {

        if (!Files.isRegularFile(source)) {
            throw new IOException("Choose a valid file.");
        }

        Files.createDirectories(STORAGE);

        String stored = java.util.UUID.randomUUID() + ".bin";
        Path destination = STORAGE.resolve(stored);

        Files.copy(source, destination);

        try {
            String keyHash = PasswordUtil.hashText(accessKey);
            String sha = sha256(destination);

            String idSql = "SELECT CLOUD_FILES_SEQ.NEXTVAL FROM DUAL";

            String sql = "INSERT INTO CLOUD_FILES " +
                    "(FILE_ID, OWNER_ID, ORIGINAL_NAME, STORED_NAME, ACCESS_KEY_HASH, SHA256_HASH) " +
                    "VALUES (?, ?, ?, ?, ?, ?)";

            long fileId;

            try (Connection c = DBConnection.getConnection()) {

                try (PreparedStatement idStmt = c.prepareStatement(idSql);
                     ResultSet r = idStmt.executeQuery()) {

                    r.next();
                    fileId = r.getLong(1);
                }

                try (PreparedStatement p = c.prepareStatement(sql)) {

                    p.setLong(1, fileId);
                    p.setLong(2, ownerId);
                    p.setString(3, source.getFileName().toString());
                    p.setString(4, stored);
                    p.setString(5, keyHash);
                    p.setString(6, sha);

                    p.executeUpdate();
                }
            }

            AuditService.log(
                    ownerId, fileId, "UPLOAD",
                    "Uploaded " + source.getFileName()
            );

            return fileId;

        } catch (Exception e) {
            Files.deleteIfExists(destination);
            throw e;
        }
    }

    public void openFile(
            long userId,
            long fileId,
            String accessKey,
            boolean saveCopy) throws Exception {

        String sql = "SELECT F.OWNER_ID, F.ORIGINAL_NAME, F.STORED_NAME, " +
                "F.ACCESS_KEY_HASH, F.SHA256_HASH, F.IS_ACTIVE, " +
                "A.PERMISSION, A.EXPIRES_AT, A.REVOKED_AT " +
                "FROM CLOUD_FILES F LEFT JOIN FILE_ACCESS A " +
                "ON A.FILE_ID=F.FILE_ID AND A.DELEGATE_ID=? " +
                "WHERE F.FILE_ID=?";

        try (Connection c = DBConnection.getConnection();
             PreparedStatement p = c.prepareStatement(sql)) {

            p.setLong(1, userId);
            p.setLong(2, fileId);

            try (ResultSet r = p.executeQuery()) {

                if (!r.next() || !"Y".equals(r.getString("IS_ACTIVE"))) {
                    throw new SecurityException("File not found or disabled.");
                }

                long owner = r.getLong("OWNER_ID");

                if (userId != owner) {

                    Timestamp expiry = r.getTimestamp("EXPIRES_AT");
                    Timestamp revoked = r.getTimestamp("REVOKED_AT");
                    String permission = r.getString("PERMISSION");

                    if (permission == null ||
                        revoked != null ||
                        expiry == null ||
                        expiry.before(new Timestamp(System.currentTimeMillis()))) {

                        throw new SecurityException(
                                "No active delegated permission for this file."
                        );
                    }

                    if (saveCopy && !"DOWNLOAD".equals(permission)) {
                        throw new SecurityException("Your permission is VIEW only.");
                    }
                }

                if (!PasswordUtil.verifyText(
                        accessKey, r.getString("ACCESS_KEY_HASH"))) {

                    throw new SecurityException("Incorrect access key.");
                }

                Path stored = STORAGE.resolve(
                        r.getString("STORED_NAME")).normalize();

                if (!stored.startsWith(STORAGE) || !Files.exists(stored)) {
                    throw new IOException("Stored file is missing.");
                }

                if (!sha256(stored).equalsIgnoreCase(
                        r.getString("SHA256_HASH"))) {

                    throw new SecurityException(
                            "Integrity check failed: file contents changed."
                    );
                }

                if (saveCopy) {

                    Path target = Paths.get(
                            System.getProperty("user.home"),
                            "Downloads",
                            r.getString("ORIGINAL_NAME")
                    );

                    Files.createDirectories(target.getParent());

                    Files.copy(
                            stored,
                            target,
                            StandardCopyOption.REPLACE_EXISTING
                    );

                    AuditService.log(
                            userId, fileId, "DOWNLOAD",
                            "Saved copy to Downloads"
                    );

                    JOptionPane.showMessageDialog(
                            null, "File saved to: " + target
                    );

                } else {

                    if (!Desktop.isDesktopSupported()) {
                        throw new IOException("Desktop opening is not supported.");
                    }

                    Desktop.getDesktop().open(stored.toFile());

                    AuditService.log(
                            userId, fileId, "VIEW",
                            "Opened file using desktop application"
                    );
                }
            }
        }
    }

    private String sha256(Path path) throws Exception {

        MessageDigest digest = MessageDigest.getInstance("SHA-256");

        try (var in = Files.newInputStream(path)) {

            byte[] buffer = new byte[8192];
            int n;

            while ((n = in.read(buffer)) > 0) {
                digest.update(buffer, 0, n);
            }
        }

        return HexFormat.of().formatHex(digest.digest());
    }
}