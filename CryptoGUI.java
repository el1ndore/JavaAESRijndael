import javax.swing.*;
import javax.swing.border.EmptyBorder;
import javax.swing.plaf.basic.BasicButtonUI;
import javax.swing.filechooser.FileNameExtensionFilter;
import java.awt.*;
import java.awt.event.*;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.SecureRandom;
import java.text.SimpleDateFormat;
import java.util.Base64;
import java.util.Date;


public class CryptoGUI extends JFrame {

    private static final Color BG = Color.decode("#E9EDF5");
    private static final Color PANEL_BG = Color.decode("#F7F9FC");
    private static final Color PANEL_BORDER = Color.decode("#D6DFED");
    private static final Color BUTTON_BG = Color.decode("#4B6EAF");
    private static final Color BUTTON_HOVER = Color.decode("#3C5A90");
    private static final Color TEXT = Color.decode("#2C2C2C");
    private static final Color TITLE = Color.decode("#283C63");


    private final JTextField tfPath = new JTextField();
    private final JButton btnChooseFile = new ModernButton("Выбрать файл...");
    private final JButton btnChooseFolder = new ModernButton("Выбрать папку...");
    private final JButton btnChooseKey = new ModernButton("Выбрать ключ (.txt)");
    private final JLabel lblKeyPath = new JLabel("(ключ не выбран)");
    private final JRadioButton rbKeyFile = new JRadioButton("Файл ключа (Base64 .txt)");
    private final JRadioButton rbPassword = new JRadioButton("Пароль (PBKDF2)");
    private final JPasswordField pfPassword = new JPasswordField();
    private final JCheckBox cbShowPassword = new JCheckBox("Показать пароль");
    private final JSpinner spinnerIterations = new JSpinner(new SpinnerNumberModel(200000, 1000, 2_000_000, 1000));
    private final JComboBox<String> cmbMode = new JComboBox<>(new String[]{"CBC", "CFB", "OFB", "CTR"});
    private final JComboBox<String> cmbKeySize = new JComboBox<>(new String[]{"128 бит", "192 бит", "256 бит"});
    private final JButton btnEncrypt = new ModernButton("Шифровать");
    private final JButton btnDecrypt = new ModernButton("Дешифровать");
    private final JProgressBar progress = new JProgressBar();
    private final JTextArea taLog = new JTextArea();
    private final JLabel lblStatus = new JLabel("Готово");


    private Path selectedPath = null;
    private Path keyFilePath = null;


    private final Path defaultDir = Paths.get(System.getProperty("user.dir"));

    public CryptoGUI() {
        super("Rijndael / AES — Modern Encryptor");
        initUI();
        setMinimumSize(new Dimension(1080, 720));
        setSize(1080, 720);
        setLocationRelativeTo(null);
        setDefaultCloseOperation(EXIT_ON_CLOSE);
        setVisible(true);


        boolean selfOK = AesRijndael.selfTest();
        if (selfOK) appendLog("[Self-test] AES self-test OK.");
        else appendLog("[Self-test] AES self-test FAILED! Do not use.");
        lblStatus.setText(selfOK ? "Self-test OK" : "Self-test FAILED");
    }

    private void initUI() {

        JPanel root = new JPanel(new BorderLayout(12, 12));
        root.setBackground(BG);
        root.setBorder(new EmptyBorder(12, 12, 12, 12));
        setContentPane(root);


        JLabel title = new JLabel("Rijndael / AES Encryptor");
        title.setFont(new Font("Segoe UI", Font.BOLD, 20));
        title.setForeground(TITLE);
        JPanel topTitle = new JPanel(new BorderLayout());
        topTitle.setBackground(BG);
        topTitle.add(title, BorderLayout.WEST);
        root.add(topTitle, BorderLayout.NORTH);


        JPanel center = new JPanel(new BorderLayout(12, 12));
        center.setOpaque(false);
        root.add(center, BorderLayout.CENTER);


        JPanel cfg = createRoundedPanel(new GridBagLayout());
        cfg.setPreferredSize(new Dimension(380, 0));
        center.add(cfg, BorderLayout.WEST);

        GridBagConstraints c = new GridBagConstraints();
        c.insets = new Insets(8, 12, 8, 12);
        c.fill = GridBagConstraints.HORIZONTAL;
        c.gridx = 0;
        c.weightx = 1;
        c.gridy = 0;


        JPanel pPath = new JPanel(new BorderLayout(6, 6));
        pPath.setOpaque(false);
        tfPath.setEditable(false);
        tfPath.setBackground(Color.WHITE);
        tfPath.setFont(new Font("Segoe UI", Font.PLAIN, 13));
        pPath.add(tfPath, BorderLayout.CENTER);
        JPanel pButtons = new JPanel(new GridLayout(1, 2, 6, 6));
        pButtons.setOpaque(false);
        btnChooseFile.setPreferredSize(new Dimension(140, 36));
        btnChooseFolder.setPreferredSize(new Dimension(140, 36));
        pButtons.add(btnChooseFile);
        pButtons.add(btnChooseFolder);
        pPath.add(pButtons, BorderLayout.EAST);
        cfg.add(pPath, c);


        c.gridy++;
        JPanel pKeySource = new JPanel(new GridBagLayout());
        pKeySource.setOpaque(false);
        GridBagConstraints kc = new GridBagConstraints();
        kc.insets = new Insets(4, 4, 4, 4);
        kc.gridx = 0;
        kc.gridy = 0;
        kc.anchor = GridBagConstraints.WEST;
        rbKeyFile.setSelected(true);
        rbKeyFile.setBackground(PANEL_BG);
        rbPassword.setBackground(PANEL_BG);
        ButtonGroup bg = new ButtonGroup();
        bg.add(rbKeyFile);
        bg.add(rbPassword);
        pKeySource.add(rbKeyFile, kc);
        kc.gridx = 1;
        pKeySource.add(rbPassword, kc);
        cfg.add(pKeySource, c);


        c.gridy++;
        JPanel pKeyRow = new JPanel(new BorderLayout(6, 6));
        pKeyRow.setOpaque(false);
        pKeyRow.add(btnChooseKey, BorderLayout.WEST);
        lblKeyPath.setFont(new Font("Segoe UI", Font.PLAIN, 12));
        lblKeyPath.setForeground(TEXT);
        pKeyRow.add(lblKeyPath, BorderLayout.CENTER);
        cfg.add(pKeyRow, c);


        c.gridy++;
        JPanel pPw = new JPanel(new GridBagLayout());
        pPw.setOpaque(false);
        GridBagConstraints pwc = new GridBagConstraints();
        pwc.insets = new Insets(4, 4, 4, 4);
        pwc.anchor = GridBagConstraints.WEST;


        JLabel lblPwd = new JLabel("Пароль:");
        lblPwd.setFont(new Font("Segoe UI", Font.PLAIN, 14));
        pwc.gridx = 0;
        pwc.gridy = 0;
        pwc.weightx = 0;
        pwc.fill = GridBagConstraints.NONE;
        pPw.add(lblPwd, pwc);


        pfPassword.setEnabled(false);
        pfPassword.setColumns(18);
        pfPassword.setFont(new Font("Segoe UI", Font.PLAIN, 14));
        pwc.gridx = 1;
        pwc.gridy = 0;
        pwc.weightx = 1;
        pwc.fill = GridBagConstraints.HORIZONTAL;
        pPw.add(pfPassword, pwc);


        cbShowPassword.setFont(new Font("Segoe UI", Font.PLAIN, 13));
        cbShowPassword.setOpaque(false);
        pwc.gridx = 2;
        pwc.gridy = 0;
        pwc.weightx = 0;
        pwc.fill = GridBagConstraints.NONE;
        pPw.add(cbShowPassword, pwc);


        JLabel lblIter = new JLabel("PBKDF2 итерации:");
        lblIter.setFont(new Font("Segoe UI", Font.PLAIN, 14));
        pwc.gridx = 0;
        pwc.gridy = 1;
        pwc.weightx = 0;
        pPw.add(lblIter, pwc);


        spinnerIterations.setFont(new Font("Segoe UI", Font.PLAIN, 14));
        spinnerIterations.setPreferredSize(new Dimension(140, spinnerIterations.getPreferredSize().height));
        pwc.gridx = 1;
        pwc.gridy = 1;
        pwc.weightx = 0.5;
        pwc.fill = GridBagConstraints.HORIZONTAL;
        pPw.add(spinnerIterations, pwc);

        cfg.add(pPw, c);


        c.gridy++;
        c.weightx = 1;
        c.fill = GridBagConstraints.HORIZONTAL;

        JPanel pMode = new JPanel(new GridBagLayout());
        pMode.setOpaque(false);

        GridBagConstraints pm = new GridBagConstraints();
        pm.insets = new Insets(8, 8, 8, 8);
        pm.anchor = GridBagConstraints.WEST;

        pm.gridx = 0;
        pm.gridy = 0;
        pm.weightx = 0;
        pm.fill = GridBagConstraints.NONE;
        pMode.add(new JLabel("Режим:"), pm);

        pm.gridx = 1;
        pm.weightx = 1;
        pm.fill = GridBagConstraints.HORIZONTAL;
        cmbMode.setPrototypeDisplayValue("CTR MODE XXXXX");
        pMode.add(cmbMode, pm);

        pm.gridx = 0;
        pm.gridy = 1;
        pm.weightx = 0;
        pm.fill = GridBagConstraints.NONE;
        pMode.add(new JLabel("Длина ключа:"), pm);

        pm.gridx = 1;
        pm.weightx = 1;
        pm.fill = GridBagConstraints.HORIZONTAL;
        cmbKeySize.setPrototypeDisplayValue("256 бит XXXXX");
        pMode.add(cmbKeySize, pm);

        pm.gridx = 0;
        pm.gridy = 2;
        pm.gridwidth = 2;
        pm.weightx = 1;
        pm.fill = GridBagConstraints.HORIZONTAL;

        JLabel ksInfo = new JLabel("Поддерживаются ключи размером 128/192/256 бит.");
        ksInfo.setFont(new Font("Segoe UI", Font.PLAIN, 11));
        ksInfo.setForeground(TEXT);

        pMode.add(ksInfo, pm);

        cfg.add(pMode, c);


        c.gridy++;
        cfg.add(Box.createVerticalStrut(6), c);


        c.gridy++;
        JPanel pActions = new JPanel(new GridLayout(1, 2, 12, 12));
        pActions.setOpaque(false);
        btnEncrypt.setPreferredSize(new Dimension(160, 44));
        btnDecrypt.setPreferredSize(new Dimension(160, 44));
        pActions.add(btnEncrypt);
        pActions.add(btnDecrypt);
        cfg.add(pActions, c);


        c.gridy++;
        JPanel pStatus = new JPanel(new BorderLayout());
        pStatus.setOpaque(false);
        lblStatus.setFont(new Font("Segoe UI", Font.PLAIN, 12));
        pStatus.add(lblStatus, BorderLayout.WEST);
        pStatus.add(progress, BorderLayout.CENTER);
        progress.setStringPainted(true);
        progress.setValue(0);
        cfg.add(pStatus, c);


        JPanel right = createRoundedPanel(new BorderLayout(8, 8));
        center.add(right, BorderLayout.CENTER);

        JLabel lblLogTitle = new JLabel("Отчёт и журнал");
        lblLogTitle.setForeground(TITLE);
        lblLogTitle.setFont(new Font("Segoe UI", Font.BOLD, 16));
        right.add(lblLogTitle, BorderLayout.NORTH);

        taLog.setEditable(false);
        taLog.setFont(new Font("Consolas", Font.PLAIN, 12));
        taLog.setBackground(Color.WHITE);
        JScrollPane sp = new JScrollPane(taLog);
        sp.setBorder(BorderFactory.createEmptyBorder(6, 6, 6, 6));
        right.add(sp, BorderLayout.CENTER);


        JPanel footer = new JPanel(new BorderLayout());
        footer.setOpaque(false);
        footer.add(new JLabel("Папка по умолчанию: " + defaultDir.toAbsolutePath()), BorderLayout.WEST);
        JButton help = new JButton("Помощь");
        help.setUI(new BasicButtonUI());
        help.addActionListener(e -> JOptionPane.showMessageDialog(this,
                "Rijndael/AES Encryptor\nModes: CBC/CFB/OFB/CTR\nPassword uses PBKDF2 (PBKDF2WithHmacSHA256).",
                "Помощь", JOptionPane.INFORMATION_MESSAGE));
        footer.add(help, BorderLayout.EAST);
        root.add(footer, BorderLayout.SOUTH);


        btnChooseFile.addActionListener(e -> chooseFile(false));
        btnChooseFolder.addActionListener(e -> chooseFile(true));
        btnChooseKey.addActionListener(e -> chooseKeyFile());
        rbKeyFile.addActionListener(e -> switchKeyMode());
        rbPassword.addActionListener(e -> switchKeyMode());
        cbShowPassword.addActionListener(e -> toggleShowPassword());
        btnEncrypt.addActionListener(e -> actionEncrypt());
        btnDecrypt.addActionListener(e -> actionDecrypt());


        rbKeyFile.setSelected(true);
        switchKeyMode();


        setFonts(root);
    }

    private void setFonts(Container c) {
        for (Component comp : c.getComponents()) {
            if (comp instanceof JLabel) comp.setFont(new Font("Segoe UI", Font.PLAIN, 13));
            if (comp instanceof JButton) comp.setFont(new Font("Segoe UI", Font.PLAIN, 13));
            if (comp instanceof JPanel) setFonts((Container) comp);
        }
    }

    private JPanel createRoundedPanel(LayoutManager lm) {
        JPanel p = new JPanel(lm) {
            @Override
            protected void paintComponent(Graphics g) {
                Graphics2D g2 = (Graphics2D) g.create();
                g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                g2.setColor(PANEL_BG);
                g2.fillRoundRect(0, 0, getWidth(), getHeight(), 12, 12);
                g2.setColor(PANEL_BORDER);
                g2.drawRoundRect(0, 0, getWidth() - 1, getHeight() - 1, 12, 12);
                g2.dispose();
                super.paintComponent(g);
            }
        };
        p.setOpaque(false);
        p.setBorder(new EmptyBorder(10, 10, 10, 10));
        return p;
    }

    private void chooseFile(boolean directory) {
        JFileChooser fc = new JFileChooser(defaultDir.toFile());
        fc.setFileSelectionMode(directory ? JFileChooser.DIRECTORIES_ONLY : JFileChooser.FILES_ONLY);
        fc.setDialogTitle(directory ? "Выберите папку для шифрования" : "Выберите файл");
        int r = fc.showOpenDialog(this);
        if (r == JFileChooser.APPROVE_OPTION) {
            selectedPath = fc.getSelectedFile().toPath();
            tfPath.setText(selectedPath.toAbsolutePath().toString());
            if (selectedPath.toFile().isDirectory()) {
                appendLog("[UI] выбрана папка: " + selectedPath);
            } else {
                appendLog("[UI] выбран файл: " + selectedPath);
            }
        }
    }

    private void chooseKeyFile() {
        JFileChooser fc = new JFileChooser(defaultDir.toFile());
        fc.setFileFilter(new FileNameExtensionFilter("Text key (*.txt)", "txt"));
        int r = fc.showOpenDialog(this);
        if (r == JFileChooser.APPROVE_OPTION) {
            keyFilePath = fc.getSelectedFile().toPath();
            lblKeyPath.setText(keyFilePath.toAbsolutePath().toString());
            appendLog("[UI] выбран файл ключа: " + keyFilePath);
        }
    }

    private void switchKeyMode() {
        boolean usePwd = rbPassword.isSelected();
        pfPassword.setEnabled(usePwd);
        cbShowPassword.setEnabled(usePwd);
        spinnerIterations.setEnabled(usePwd);
        btnChooseKey.setEnabled(!usePwd);
        lblKeyPath.setEnabled(!usePwd);
        if (usePwd) appendLog("[UI] режим: пароль (PBKDF2)");
        else appendLog("[UI] режим: файл ключа");
    }

    private void toggleShowPassword() {
        if (cbShowPassword.isSelected()) pfPassword.setEchoChar((char) 0);
        else pfPassword.setEchoChar('\u2022');
    }

    private void actionEncrypt() {
        if (selectedPath == null) {
            JOptionPane.showMessageDialog(this, "Выберите файл или папку для шифрования.", "Ошибка", JOptionPane.WARNING_MESSAGE);
            return;
        }
        disableUI();
        appendLog("[Action] Запуск шифрования...");
        progress.setIndeterminate(true);
        new SwingWorker<Void, Void>() {
            String status = "Success";
            String error = null;
            Path outPath = null;
            byte[] generatedKey = null;

            @Override
            protected Void doInBackground() {
                try {
                    boolean isDir = Files.isDirectory(selectedPath);
                    int keyBytes = keyBytesFromCombo();
                    byte mode = modeFromCombo();
                    char[] pwd = null;
                    byte[] salt = null;
                    int iterations = (Integer) spinnerIterations.getValue();
                    byte[] providedKey = null;
                    if (rbPassword.isSelected()) {
                        pwd = pfPassword.getPassword();
                        salt = new byte[16];
                        new SecureRandom().nextBytes(salt);
                        appendLog("[Encrypt] Используется пароль, PBKDF2 iterations=" + iterations);
                    } else {
                        if (keyFilePath != null) {
                            providedKey = readKeyFlexible(keyFilePath);
                            appendLog("[Encrypt] Используется ключ из файла (" + providedKey.length * 8 + " бит)");
                        }
                    }
                    String outName = selectedPath.getFileName().toString() + ".enc";
                    outPath = selectedPath.resolveSibling(outName);
                    appendLog("[Encrypt] output -> " + outPath);

                    generatedKey = AesRijndael.encryptFileWithHeader(selectedPath, outPath, mode, providedKey, salt, keyBytes, isDir, iterations, pwd);
                    if (generatedKey != null) {
                        Path keyOut = selectedPath.resolveSibling("aes_key.txt");
                        String b64 = Base64.getEncoder().encodeToString(generatedKey);
                        Files.write(keyOut, b64.getBytes(StandardCharsets.UTF_8));
                        appendLog("[Encrypt] Сгенерирован ключ сохранён: " + keyOut);
                    }
                } catch (Exception ex) {
                    status = "Failed";
                    error = ex.getClass().getSimpleName() + ": " + ex.getMessage();
                    appendLog("[ERROR] " + error);
                    ex.printStackTrace();
                }
                return null;
            }

            @Override
            protected void done() {
                progress.setIndeterminate(false);
                enableUI();
                if ("Success".equals(status)) {
                    appendLog("[Encrypt] Процесс завершён успешно.");
                    lblStatus.setText("Готово: зашифровано");
                    try {
                        writeReport("Encryption", selectedPath, selectedPath.resolveSibling(selectedPath.getFileName().toString() + ".enc"), (generatedKey != null ? selectedPath.resolveSibling("aes_key.txt") : keyFilePath), (rbPassword.isSelected()), (Integer) spinnerIterations.getValue(), null, "Success");
                    } catch (IOException ioe) {
                        appendLog("[ERROR] Не удалось записать отчёт: " + ioe.getMessage());
                    }
                } else {
                    lblStatus.setText("Ошибка: " + error);
                    appendLog("[Encrypt] Ошибка: " + error);
                    try {
                        writeReport("Encryption", selectedPath, (outPath == null ? selectedPath : outPath), null, (rbPassword.isSelected()), (Integer) spinnerIterations.getValue(), error, "Failed");
                    } catch (IOException ioe) {
                        appendLog("[ERROR] Не удалось записать отчёт: " + ioe.getMessage());
                    }
                }
            }
        }.execute();
    }

    private void actionDecrypt() {
        if (selectedPath == null) {
            JOptionPane.showMessageDialog(this, "Выберите .enc файл для расшифровки.", "Ошибка", JOptionPane.WARNING_MESSAGE);
            return;
        }
        disableUI();
        appendLog("[Action] Запуск расшифровки...");
        progress.setIndeterminate(true);
        new SwingWorker<Void, Void>() {
            String status = "Success", error = null;
            Path outPath = null;

            @Override
            protected Void doInBackground() {
                try {
                    char[] pwd = null;
                    byte[] providedKey = null;
                    if (rbPassword.isSelected()) {
                        pwd = pfPassword.getPassword();
                        appendLog("[Decrypt] Используется вводимый пароль.");
                    } else {
                        if (keyFilePath == null)
                            throw new IllegalArgumentException("Укажите файл ключа или выберите пароль.");
                        providedKey = readKeyFlexible(keyFilePath);
                        appendLog("[Decrypt] Загружен ключ из файла.");
                    }
                    int iterations = (Integer) spinnerIterations.getValue();
                    String inName = selectedPath.getFileName().toString();
                    String base = inName.toLowerCase().endsWith(".enc") ? inName.substring(0, inName.length() - 4) : inName;
                    int dot = base.lastIndexOf('.');
                    String nameWithoutExt = (dot >= 0) ? base.substring(0, dot) : base;
                    String ext = (dot >= 0) ? base.substring(dot) : "";
                    String outName = nameWithoutExt + "_decrypted" + ext;
                    outPath = selectedPath.resolveSibling(outName);
                    appendLog("[Decrypt] output -> " + outPath);

                    AesRijndael.DecryptResult dr = AesRijndael.decryptFileWithHeader(selectedPath, outPath, pwd, providedKey, iterations);
                    if (!dr.integrityOk) {
                        status = "Failed";
                        error = "Integrity check failed (SHA256 mismatch)";
                        appendLog("[Decrypt] Контроль целостности не пройден!");
                    } else {
                        appendLog("[Decrypt] Контроль целостности пройден.");
                        if (dr.isArchive) {
                            appendLog("[Decrypt] Это архив. Распаковка не реализована автоматически в UI (можно открыть вручную).");
                        }
                    }
                } catch (Exception ex) {
                    status = "Failed";
                    error = ex.getClass().getSimpleName() + ": " + ex.getMessage();
                    appendLog("[ERROR] " + error);
                    ex.printStackTrace();
                }
                return null;
            }

            @Override
            protected void done() {
                progress.setIndeterminate(false);
                enableUI();
                if ("Success".equals(status)) {
                    appendLog("[Decrypt] Расшифровка успешно завершена.");
                    lblStatus.setText("Готово: расшифровано");
                    try {
                        writeReport("Decryption", selectedPath, outPath, keyFilePath, rbPassword.isSelected(), (Integer) spinnerIterations.getValue(), null, "Success");
                    } catch (IOException ioe) {
                        appendLog("[ERROR] Не удалось сохранить отчёт: " + ioe.getMessage());
                    }
                } else {
                    lblStatus.setText("Ошибка: " + error);
                    appendLog("[Decrypt] Ошибка: " + error);
                    try {
                        writeReport("Decryption", selectedPath, outPath, keyFilePath, rbPassword.isSelected(), (Integer) spinnerIterations.getValue(), error, "Failed");
                    } catch (IOException ioe) {
                        appendLog("[ERROR] Не удалось сохранить отчёт: " + ioe.getMessage());
                    }
                }
            }
        }.execute();
    }

    private int keyBytesFromCombo() {
        String s = (String) cmbKeySize.getSelectedItem();
        if (s.startsWith("128")) return 16;
        if (s.startsWith("192")) return 24;
        return 32;
    }

    private byte modeFromCombo() {
        String s = (String) cmbMode.getSelectedItem();
        switch (s) {
            case "CBC":
                return 3;
            case "CFB":
                return 1;
            case "OFB":
                return 2;
            default:
                return 0;
        }
    }

    private void appendLog(String line) {
        SwingUtilities.invokeLater(() -> {
            taLog.append(new SimpleDateFormat("HH:mm:ss").format(new Date()) + " " + line + "\n");
            taLog.setCaretPosition(taLog.getDocument().getLength());
        });
    }

    private byte[] readKeyFlexible(Path p) throws IOException {
        byte[] raw = Files.readAllBytes(p);
        String maybe = new String(raw, StandardCharsets.UTF_8).trim();
        try {
            byte[] dec = Base64.getDecoder().decode(maybe);
            if (dec.length == 16 || dec.length == 24 || dec.length == 32) return dec;
        } catch (IllegalArgumentException ignored) {
        }
        if (raw.length == 16 || raw.length == 24 || raw.length == 32) return raw;
        throw new IOException("Invalid key file format");
    }

    private void disableUI() {
        btnEncrypt.setEnabled(false);
        btnDecrypt.setEnabled(false);
        btnChooseFile.setEnabled(false);
        btnChooseFolder.setEnabled(false);
        btnChooseKey.setEnabled(false);
        rbKeyFile.setEnabled(false);
        rbPassword.setEnabled(false);
        pfPassword.setEnabled(false);
        spinnerIterations.setEnabled(false);
        cmbMode.setEnabled(false);
        cmbKeySize.setEnabled(false);
    }

    private void enableUI() {
        btnEncrypt.setEnabled(true);
        btnDecrypt.setEnabled(true);
        btnChooseFile.setEnabled(true);
        btnChooseFolder.setEnabled(true);
        btnChooseKey.setEnabled(true);
        rbKeyFile.setEnabled(true);
        rbPassword.setEnabled(true);
        pfPassword.setEnabled(rbPassword.isSelected());
        spinnerIterations.setEnabled(rbPassword.isSelected());
        cmbMode.setEnabled(true);
        cmbKeySize.setEnabled(true);
    }

    private void writeReport(String operation, Path input, Path output, Path key, boolean usedPassword, int iterations, String error, String status) throws IOException {
        Path reportPath = (output == null) ? input.resolveSibling(input.getFileName().toString() + ".report.txt") : output.resolveSibling(output.getFileName().toString() + ".report.txt");
        StringBuilder sb = new StringBuilder();
        sb.append("Operation: ").append(operation).append("\n");
        sb.append("Time: ").append(new SimpleDateFormat("yyyy-MM-dd HH:mm:ss").format(new Date())).append("\n");
        sb.append("Input: ").append(input.toAbsolutePath()).append("\n");
        sb.append("Output: ").append(output == null ? "(none)" : output.toAbsolutePath()).append("\n");
        sb.append("Used password: ").append(usedPassword).append("\n");
        if (usedPassword) sb.append("PBKDF2 iterations: ").append(iterations).append("\n");
        if (key != null) sb.append("Key file: ").append(key.toAbsolutePath()).append("\n");
        sb.append("Status: ").append(status).append("\n");
        if (error != null) sb.append("Error: ").append(error).append("\n");
        Files.write(reportPath, sb.toString().getBytes(StandardCharsets.UTF_8), StandardOpenOption.CREATE, StandardOpenOption.TRUNCATE_EXISTING);
        appendLog("[Report] Сохранён отчёт: " + reportPath.toAbsolutePath());
    }

    private static class ModernButton extends JButton {
        private Color base = BUTTON_BG;
        private Color hover = BUTTON_HOVER;
        private float anim = 0f;
        private Timer hoverTimer;
        private boolean hovering = false;

        public ModernButton(String text) {
            super(text);
            setUI(new BasicButtonUI());
            setForeground(Color.WHITE);
            setBackground(base);
            setOpaque(false);
            setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
            setFocusPainted(false);
            setBorder(BorderFactory.createEmptyBorder(8, 14, 8, 14));
            initHover();
        }

        private void initHover() {
            addMouseListener(new MouseAdapter() {
                @Override
                public void mouseEntered(MouseEvent e) {
                    hovering = true;
                    // запустить таймер анимации, если он ещё не запущен
                    if (hoverTimer != null && !hoverTimer.isRunning()) {
                        hoverTimer.start();
                    }
                    repaint();
                }

                @Override
                public void mouseExited(MouseEvent e) {
                    hovering = false;
                    repaint();
                }
            });

            hoverTimer = new Timer(15, e -> {
                if (hovering) {
                    anim += 0.08f;
                    if (anim > 1f) anim = 1f;
                } else {
                    anim -= 0.08f;
                    if (anim < 0f) anim = 0f;
                }
                repaint();
            });
        }

        @Override
        protected void paintComponent(Graphics g) {
            int w = getWidth(), h = getHeight();
            Graphics2D g2 = (Graphics2D) g.create();
            g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            float t = anim;
            Color c = blend(base, hover, t);
            g2.setColor(c);
            g2.fillRoundRect(0, 0, w, h, 12, 12);
            FontMetrics fm = g2.getFontMetrics(getFont());
            int tx = (w - fm.stringWidth(getText())) / 2;
            int ty = (h - fm.getHeight()) / 2 + fm.getAscent();
            g2.setColor(getForeground());
            g2.setFont(getFont());
            g2.drawString(getText(), tx, ty);
            g2.dispose();
        }

        private Color blend(Color a, Color b, float t) {
            t = Math.max(0f, Math.min(1f, t));
            int r = (int) (a.getRed() * (1 - t) + b.getRed() * t);
            int g = (int) (a.getGreen() * (1 - t) + b.getGreen() * t);
            int bl = (int) (a.getBlue() * (1 - t) + b.getBlue() * t);
            return new Color(r, g, bl);
        }
    }

    public static void main(String[] args) {
        SwingUtilities.invokeLater(() -> {
            try {
                UIManager.put("Label.font", new Font("Segoe UI", Font.PLAIN, 13));
                UIManager.put("Button.font", new Font("Segoe UI", Font.PLAIN, 13));
            } catch (Exception ignored) {
            }
            new CryptoGUI();
        });
    }
}
