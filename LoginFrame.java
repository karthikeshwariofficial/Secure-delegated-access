package com.securedelegate;

import javax.swing.*;
import java.awt.*;

public class LoginFrame extends JFrame {
    private final JTextField username = new JTextField(18);
    private final JPasswordField password = new JPasswordField(18);

    public LoginFrame() {
        setTitle("Secured Delegate Access - Login");
        setDefaultCloseOperation(EXIT_ON_CLOSE);
        setSize(430, 230); setLocationRelativeTo(null);
        JPanel panel = new JPanel(new GridBagLayout());
        GridBagConstraints g = new GridBagConstraints();
        g.insets = new Insets(7, 7, 7, 7); g.anchor = GridBagConstraints.WEST;
        addRow(panel, g, 0, "Username", username);
        addRow(panel, g, 1, "Password", password);
        JButton login = new JButton("Login");
        JButton register = new JButton("Register");
        JPanel buttons = new JPanel(); buttons.add(login); buttons.add(register);
        g.gridx = 0; g.gridy = 2; g.gridwidth = 2; panel.add(buttons, g);
        login.addActionListener(e -> doLogin());
        register.addActionListener(e -> doRegister());
        setContentPane(panel);
    }

    private void addRow(JPanel p, GridBagConstraints g, int y, String label, JComponent field) {
        g.gridy = y; g.gridx = 0; g.gridwidth = 1; p.add(new JLabel(label), g);
        g.gridx = 1; p.add(field, g);
    }

    private void doLogin() {
        try {
            long id = new AuthService().login(username.getText().trim(), password.getPassword());
            dispose(); new DashboardFrame(id, username.getText().trim()).setVisible(true);
        } catch (Exception ex) { showError(ex); }
    }

    private void doRegister() {
        try {
            new AuthService().register(username.getText().trim(), password.getPassword());
            JOptionPane.showMessageDialog(this, "Registration successful. Please log in.");
        } catch (Exception ex) { showError(ex); }
    }

    private void showError(Exception ex) {
        JOptionPane.showMessageDialog(this, ex.getMessage(), "Error", JOptionPane.ERROR_MESSAGE);
    }
}
