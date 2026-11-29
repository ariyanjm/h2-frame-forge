package h2forge;

import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.requests.HttpRequest;

import javax.swing.*;
import javax.swing.text.BadLocationException;
import java.awt.*;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;

/**
 * Frame-sequence editor and transport panel. One instance backs the standalone
 * suite tab; a fresh instance backs each Repeater/Proxy request-editor tab.
 */
public class ForgePanel extends JPanel {
    private static final long serialVersionUID = 1L;

    private final JTextArea framesArea = new JTextArea();
    private final JTextArea outputArea = new JTextArea();
    private final JTextField hostField = new JTextField(16);
    private final JTextField portField = new JTextField("443", 5);
    private final JTextField timeoutField = new JTextField("3000", 5);
    private final JTextField streamField = new JTextField("1", 4);
    private final JCheckBox tlsBox = new JCheckBox("TLS", true);
    private final JCheckBox trustBox = new JCheckBox("Trust any cert", false);
    private final JCheckBox prefaceBox = new JCheckBox("Auto preface", true);
    private final JCheckBox ackBox = new JCheckBox("Auto SETTINGS ACK", true);
    private final JCheckBox autoStreamBox = new JCheckBox("Auto stream IDs", false);

    private static final List<String> ILLEGAL_H2 = List.of(
            "connection", "keep-alive", "proxy-connection", "transfer-encoding",
            "upgrade", "host");

    public ForgePanel() {
        super(new BorderLayout(8, 8));
        setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));

        JPanel form = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 2));
        form.add(new JLabel("Host:"));
        form.add(hostField);
        form.add(new JLabel("Port:"));
        form.add(portField);
        form.add(tlsBox);
        form.add(trustBox);
        trustBox.setToolTipText("Disables TLS certificate and hostname validation. Use only in a controlled test environment.");
        form.add(new JLabel("Stream:"));
        form.add(streamField);
        form.add(autoStreamBox);
        form.add(new JLabel("Timeout:"));
        form.add(timeoutField);
        form.add(prefaceBox);
        form.add(ackBox);
        JButton send = new JButton("Send frames");
        JButton clearOutput = new JButton("Clear output");
        send.addActionListener(e -> onSend());
        clearOutput.addActionListener(e -> outputArea.setText(""));
        form.add(send);
        form.add(clearOutput);

        JLabel note = new JLabel("Uses an independent HTTP/2 socket. Generated fuzz cases are inserted into the editor and are not sent automatically.");
        note.setFont(note.getFont().deriveFont(Font.ITALIC, 11f));
        note.setBorder(BorderFactory.createEmptyBorder(2, 4, 4, 4));

        JPanel top = new JPanel(new BorderLayout());
        top.add(form, BorderLayout.CENTER);
        top.add(note, BorderLayout.SOUTH);

        framesArea.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 13));
        outputArea.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        outputArea.setEditable(false);

        JPanel sequenceTools = new JPanel(new FlowLayout(FlowLayout.LEFT, 5, 2));
        addActionButton(sequenceTools, "Move up", () -> moveSelectedLine(-1));
        addActionButton(sequenceTools, "Move down", () -> moveSelectedLine(1));
        addActionButton(sequenceTools, "Duplicate", this::duplicateSelectedLine);
        addActionButton(sequenceTools, "Remove", this::removeSelectedLine);
        addActionButton(sequenceTools, "Validate", this::validateSequence);
        addActionButton(sequenceTools, "Generate fuzz cases", this::generateFuzzCases);
        addActionButton(sequenceTools, "Load", this::loadSequence);
        addActionButton(sequenceTools, "Save", this::saveSequence);

        JPanel editorPanel = new JPanel(new BorderLayout(0, 3));
        editorPanel.add(new JScrollPane(framesArea), BorderLayout.CENTER);
        editorPanel.add(sequenceTools, BorderLayout.SOUTH);
        editorPanel.setBorder(BorderFactory.createTitledBorder("Frame sequence editor"));

        JScrollPane outputScroll = new JScrollPane(outputArea);
        outputScroll.setBorder(BorderFactory.createTitledBorder("Wire trace and connection state"));
        JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT, editorPanel, outputScroll);
        split.setResizeWeight(0.55);

        add(top, BorderLayout.NORTH);
        add(split, BorderLayout.CENTER);
    }

    private static void addActionButton(JPanel panel, String label, Runnable action) {
        JButton button = new JButton(label);
        button.addActionListener(e -> action.run());
        panel.add(button);
    }

    private void log(String s) {
        SwingUtilities.invokeLater(() -> outputArea.append(s + "\n"));
    }

    private void onSend() {
        final String host = hostField.getText().trim();
        if (host.isEmpty()) {
            log("[!] set a host first");
            return;
        }
        final int port;
        final int timeout;
        final long defStream;
        try {
            port = Integer.parseInt(portField.getText().trim());
            timeout = Integer.parseInt(timeoutField.getText().trim());
            defStream = Long.decode(streamField.getText().trim());
            if (port < 1 || port > 65535) throw new NumberFormatException("port out of range");
            if (timeout < 1) throw new NumberFormatException("timeout must be positive");
            if (defStream < 0 || defStream > 0x7fffffffL) throw new NumberFormatException("stream ID out of range");
        } catch (NumberFormatException ex) {
            log("[!] invalid port / timeout / stream: " + ex.getMessage());
            return;
        }
        final boolean tls = tlsBox.isSelected();
        final boolean trust = trustBox.isSelected();
        final boolean preface = prefaceBox.isSelected();
        final boolean ack = ackBox.isSelected();
        final boolean autoStreams = autoStreamBox.isSelected();

        final List<String> lines = Arrays.asList(framesArea.getText().split("\\R", -1));
        final List<byte[]> frames;
        try {
            frames = H2Engine.parseDirectives(lines, defStream, autoStreams);
        } catch (Exception ex) {
            log("[!] directive error: " + ex.getMessage());
            return;
        }
        if (frames.isEmpty()) {
            log("[!] no frame directives to send");
            return;
        }

        log("\n==== " + host + ":" + port + (tls ? " (TLS)" : " (cleartext)") + " ====");
        new Thread(() -> {
            try {
                H2Engine.run(host, port, tls, trust, preface, ack, timeout, frames, this::log);
            } catch (Exception ex) {
                log("[!] " + ex.getClass().getSimpleName() + ": " + ex.getMessage());
            }
        }, "h2-frame-forge-send").start();
    }

    private int selectedLine() {
        try {
            return framesArea.getLineOfOffset(framesArea.getCaretPosition());
        } catch (BadLocationException e) {
            return 0;
        }
    }

    private List<String> currentLines() {
        return new ArrayList<>(Arrays.asList(framesArea.getText().split("\\n", -1)));
    }

    private void setLines(List<String> lines, int selectedLine) {
        framesArea.setText(String.join("\n", lines));
        int line = Math.max(0, Math.min(selectedLine, Math.max(0, lines.size() - 1)));
        try {
            framesArea.setCaretPosition(framesArea.getLineStartOffset(line));
        } catch (BadLocationException ignored) {
            framesArea.setCaretPosition(framesArea.getDocument().getLength());
        }
        framesArea.requestFocusInWindow();
    }

    private void moveSelectedLine(int direction) {
        List<String> lines = currentLines();
        int index = selectedLine();
        int target = index + direction;
        if (target < 0 || target >= lines.size()) return;
        String current = lines.get(index);
        lines.set(index, lines.get(target));
        lines.set(target, current);
        setLines(lines, target);
    }

    private void duplicateSelectedLine() {
        List<String> lines = currentLines();
        int index = selectedLine();
        lines.add(Math.min(index + 1, lines.size()), lines.get(index));
        setLines(lines, index + 1);
    }

    private void removeSelectedLine() {
        List<String> lines = currentLines();
        int index = selectedLine();
        if (lines.size() == 1) lines.set(0, "");
        else lines.remove(index);
        setLines(lines, Math.min(index, lines.size() - 1));
    }

    private void validateSequence() {
        try {
            List<byte[]> frames = H2Engine.parseDirectives(currentLines(),
                    Long.decode(streamField.getText().trim()), autoStreamBox.isSelected());
            log("[sequence] valid: " + frames.size() + " directive(s) parsed");
            for (int i = 0; i < frames.size(); i++) {
                byte[] frame = frames.get(i);
                if (H2Engine.startsWithPreface(frame)) log("[sequence] " + (i + 1) + ": connection preface");
                else if (frame.length >= 9) log("[sequence] " + (i + 1) + ": " + H2Engine.describeFrame(frame, 0, frame.length));
                else log("[sequence] " + (i + 1) + ": raw bytes (" + frame.length + " bytes)");
            }
        } catch (Exception e) {
            log("[sequence] invalid: " + e.getMessage());
        }
    }

    private void generateFuzzCases() {
        String[] categories = {"Flags", "Length", "Stream ID", "Type"};
        String selected = (String) JOptionPane.showInputDialog(this,
                "Choose which frame-header field to mutate. Cases are added to the editor, not sent.",
                "Generate HTTP/2 fuzz cases", JOptionPane.QUESTION_MESSAGE,
                null, categories, categories[0]);
        if (selected == null) return;
        String line;
        try {
            int lineNumber = selectedLine();
            line = framesArea.getText(framesArea.getLineStartOffset(lineNumber),
                    framesArea.getLineEndOffset(lineNumber) - framesArea.getLineStartOffset(lineNumber)).trim();
        } catch (BadLocationException e) {
            log("[fuzz] could not read selected line: " + e.getMessage());
            return;
        }
        if (line.isEmpty() || line.startsWith("#")) {
            log("[fuzz] select a frame directive first");
            return;
        }
        try {
            long defaultStream = Long.decode(streamField.getText().trim());
            byte[] original = H2Engine.directiveToBytes(line, defaultStream);
            List<byte[]> variants = H2Engine.fuzzVariants(original, selected);
            StringBuilder addition = new StringBuilder();
            addition.append("\n# --- ").append(selected).append(" fuzz cases generated from selected directive ---\n");
            for (int i = 0; i < variants.size(); i++) {
                byte[] bytes = variants.get(i);
                addition.append("# case ").append(i + 1).append("\nRAW=")
                        .append(H2Engine.hex(bytes, 0, bytes.length)).append("\n");
            }
            framesArea.append(addition.toString());
            log("[fuzz] added " + variants.size() + " "+ selected + " variants. Review before sending.");
        } catch (Exception e) {
            log("[fuzz] could not generate cases: " + e.getMessage());
        }
    }

    private void loadSequence() {
        JFileChooser chooser = new JFileChooser();
        chooser.setDialogTitle("Load H2 Frame Forge sequence");
        if (chooser.showOpenDialog(this) != JFileChooser.APPROVE_OPTION) return;
        try {
            framesArea.setText(Files.readString(chooser.getSelectedFile().toPath(), StandardCharsets.UTF_8));
            log("[sequence] loaded " + chooser.getSelectedFile().getName());
        } catch (IOException e) {
            log("[sequence] load failed: " + e.getMessage());
        }
    }

    private void saveSequence() {
        JFileChooser chooser = new JFileChooser();
        chooser.setDialogTitle("Save H2 Frame Forge sequence");
        if (chooser.showSaveDialog(this) != JFileChooser.APPROVE_OPTION) return;
        Path path = chooser.getSelectedFile().toPath();
        try {
            Files.writeString(path, framesArea.getText(), StandardCharsets.UTF_8);
            log("[sequence] saved " + path.getFileName());
        } catch (IOException e) {
            log("[sequence] save failed: " + e.getMessage());
        }
    }

    /** Fill host/port/TLS and build HEADERS(+DATA) directives from a request. */
    public void prefill(HttpRequest req) {
        String host = req.httpService().host();
        int port = req.httpService().port();
        boolean secure = req.httpService().secure();
        String scheme = secure ? "https" : "http";
        boolean standard = (secure && port == 443) || (!secure && port == 80);
        String authority = standard ? host : host + ":" + port;

        List<String[]> h = new ArrayList<>();
        h.add(new String[]{":method", req.method()});
        h.add(new String[]{":path", req.path()});
        h.add(new String[]{":scheme", scheme});
        h.add(new String[]{":authority", authority});
        for (HttpHeader hd : req.headers()) {
            String name = hd.name().toLowerCase(Locale.ROOT);
            if (ILLEGAL_H2.contains(name)) continue;
            h.add(new String[]{name, hd.value()});
        }

        byte[] hpack = H2Engine.hpackEncode(h);
        String hpackHex = H2Engine.hex(hpack, 0, hpack.length);
        // Montoya's ByteArray#getBytes() preserves the exact body octets, including NULs.
        byte[] body = req.body().getBytes();

        StringBuilder sb = new StringBuilder();
        sb.append("# Edit any field, then 'Send frames'. Flags/type/stream/len are fully under your control.\n");
        if (body.length == 0) {
            sb.append("BUILD/type=HEADERS/flags=END_STREAM,END_HEADERS/stream=1/payload=")
                    .append(hpackHex).append("\n");
        } else {
            sb.append("BUILD/type=HEADERS/flags=END_HEADERS/stream=1/payload=")
                    .append(hpackHex).append("\n");
            sb.append("BUILD/type=DATA/flags=END_STREAM/stream=1/payload=")
                    .append(H2Engine.hex(body, 0, body.length)).append("\n");
        }

        final String host2 = host;
        final int port2 = port;
        final boolean secure2 = secure;
        final String text = sb.toString();
        SwingUtilities.invokeLater(() -> {
            hostField.setText(host2);
            portField.setText(String.valueOf(port2));
            tlsBox.setSelected(secure2);
            framesArea.setText(text);
        });
    }
}
