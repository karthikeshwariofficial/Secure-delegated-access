package com.securedelegate;

import javax.swing.*;
import java.awt.*;
import java.nio.file.Path;
import java.sql.*;

public class DashboardFrame extends JFrame {
    private final long userId;
    private final String username;
    private final JTextArea output = new JTextArea(15, 58);

    public DashboardFrame(long userId, String username) {
        this.userId = userId; this.username = username;
        setTitle("Secured Delegate Access - " + username);
        setDefaultCloseOperation(EXIT_ON_CLOSE); setSize(760, 470); setLocationRelativeTo(null);
        output.setEditable(false);
        JPanel actions = new JPanel(new FlowLayout());
        addButton(actions, "Upload file", this::upload);
        addButton(actions, "My files", this::listFiles);
        addButton(actions, "Grant access", this::grant);
        addButton(actions, "Revoke access", this::revoke);
        addButton(actions, "View file", () -> access(false));
        addButton(actions, "Download file", () -> access(true));
        addButton(actions, "Audit history", this::audit);
        setLayout(new BorderLayout()); add(new JLabel("Signed in as: " + username), BorderLayout.NORTH);
        add(actions, BorderLayout.CENTER); add(new JScrollPane(output), BorderLayout.SOUTH);
    }

    @FunctionalInterface
private interface Action {
    void run() throws Exception;
}

private void addButton(JPanel p, String label, Action action) {
    JButton b = new JButton(label);
    b.addActionListener(e -> {
        try {
            action.run();
        } catch (Exception ex) {
            error(ex);
        }
    });
    p.add(b);
}
    private String ask(String prompt) { return JOptionPane.showInputDialog(this, prompt); }
    private long askId(String prompt) {
    String value = ask(prompt);

    if (value == null || value.trim().isEmpty()) {
        throw new IllegalArgumentException("Please enter File ID.");
    }

    try {
        return Long.parseLong(value.trim());
    } catch (NumberFormatException e) {
        throw new IllegalArgumentException("Enter numbers only. Example: 1");
    }
}
    private void write(String s) { output.append(s + "\n"); }
    private void error(Exception e) { JOptionPane.showMessageDialog(this, e.getMessage(), "Error", JOptionPane.ERROR_MESSAGE); }

    private void upload() throws Exception {
        JFileChooser chooser = new JFileChooser();
        if (chooser.showOpenDialog(this) != JFileChooser.APPROVE_OPTION) return;
        String key = ask("Create an access key for this file:");
        if (key == null || key.length() < 6) throw new IllegalArgumentException("Access key must be at least 6 characters.");
        long id = new FileService().upload(userId, chooser.getSelectedFile().toPath(), key);
        write("Uploaded file. File ID: " + id);
    }

    private void listFiles() throws Exception {
        String sql = "SELECT FILE_ID, ORIGINAL_NAME, UPLOADED_AT FROM CLOUD_FILES WHERE OWNER_ID=? AND IS_ACTIVE='Y' ORDER BY FILE_ID";
        try (Connection c = DBConnection.getConnection(); PreparedStatement p = c.prepareStatement(sql)) {
            p.setLong(1, userId);
            try (ResultSet r = p.executeQuery()) {
                write("---- Your files ----");
                while (r.next()) write("ID " + r.getLong(1) + " | " + r.getString(2) + " | " + r.getTimestamp(3));
            }
        }
    }

    private void grant() throws Exception {
        long fileId = askId("File ID you own:");
        String delegate = ask("Registered delegate username:");
        String permission = ask("Permission (VIEW or DOWNLOAD):").trim().toUpperCase();
        int hours = Integer.parseInt(ask("Access duration in hours (1-720):"));
        new DelegationService().grant(userId, fileId, delegate, permission, hours);
        write("Temporary access granted.");
    }

    private void revoke() throws Exception {
        long accessId = askId("Access ID to revoke (see database FILE_ACCESS table):");
        new DelegationService().revoke(userId, accessId);
        write("Access revoked.");
    }

    private void access(boolean download) throws Exception {
        long fileId = askId("File ID:");
        String key = ask("File access key:");
        new FileService().openFile(userId, fileId, key, download);
    }

    private void audit() throws Exception {
        String sql = "SELECT LOG_ID, FILE_ID, ACTION, DETAILS, EVENT_AT FROM AUDIT_LOGS WHERE USER_ID=? ORDER BY EVENT_AT DESC";
        try (Connection c = DBConnection.getConnection(); PreparedStatement p = c.prepareStatement(sql)) {
            p.setLong(1, userId);
            try (ResultSet r = p.executeQuery()) {
                write("---- Your audit history ----");
                while (r.next()) write("#" + r.getLong(1) + " | file=" + r.getString(2) + " | " + r.getString(3) + " | " + r.getString(4) + " | " + r.getTimestamp(5));
            }
        }
    }
}
