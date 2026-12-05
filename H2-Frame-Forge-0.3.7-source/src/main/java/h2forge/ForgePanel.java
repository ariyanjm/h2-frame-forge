package h2forge;

import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.requests.HttpRequest;

import javax.swing.*;
import javax.swing.border.EmptyBorder;
import javax.swing.filechooser.FileNameExtensionFilter;
import javax.swing.text.BadLocationException;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import java.awt.*;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.charset.Charset;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;
import java.util.function.BiConsumer;

/**
 * Burp-integrated HTTP/2 frame editor and direct-connection sender.
 * One instance is used by the suite tab and a separate instance by each
 * Burp request editor tab.
 */
public class ForgePanel extends JPanel {
    private static final long serialVersionUID = 1L;

    private final JTextArea framesArea = new JTextArea();
    private final JTextArea outputArea = new JTextArea(); // raw incoming/outgoing frame trace
    private final JTextArea diagnosticArea = new JTextArea();
    private final JTextArea responseHeadersArea = new JTextArea();
    private final JTextArea responseBodyArea = new JTextArea(); // Pretty response body
    private final JTextArea responseRawArea = new JTextArea(); // Decoded but unformatted body
    private final JTextArea responseHexArea = new JTextArea();
    private final JComboBox<Long> responseStreamCombo = new JComboBox<>();
    private final JLabel responseStatusLabel = new JLabel("No response yet");
    private final JLabel pingStatusLabel = new JLabel("");
    private final JLabel responseInfoLabel = new JLabel("Send a sequence to inspect the HTTP/2 response.");
    private final JTabbedPane resultTabs = new JTabbedPane();
    private final Map<Long, H2ConnectionState.ResponseSnapshot> responseSnapshots = new TreeMap<>();
    private final JTextField hostField = new JTextField(18);
    private final JTextField sniField = new JTextField(18);
    private final JTextField portField = new JTextField("443", 5);
    private final JTextField timeoutField = new JTextField("15000", 6);
    private final JTextField streamField = new JTextField("1", 4);
    private final JCheckBox tlsBox = new JCheckBox("TLS", true);
    private final JCheckBox trustBox = new JCheckBox("Trust any certificate", false);
    private final JCheckBox prefaceBox = new JCheckBox("Send client preface + SETTINGS", true);
    private final JCheckBox ackBox = new JCheckBox("Auto-ACK peer SETTINGS", true);
    private final JCheckBox autoStreamBox = new JCheckBox("Allocate stream IDs automatically", false);
    private final JCheckBox avoidBrotliBox = new JCheckBox("Prefer gzip/deflate (avoid Brotli)", true);
    private final JCheckBox autoWindowUpdateBox = new JCheckBox("Auto-WINDOW_UPDATE (receive flow control)", true);
    private final JPanel advancedPanel = new JPanel(new GridBagLayout());
    private final JButton sendButton = new JButton("Send frames");
    private final JButton reloadButton = new JButton("Reload from Burp request");
    private final JButton advancedButton = new JButton("Advanced connection options  ▾");
    private final JTextArea requestInfo = new JTextArea("No request loaded. Open an HTTP/2 request in Burp and select the HTTP/2 Frames tab.");
    private final JLabel statusInfo = new JLabel("Ready");
    private final BiConsumer<HttpRequest, List<H2ConnectionState.ResponseSnapshot>> responsePublisher;

    private HttpRequest sourceRequest;
    private HttpRequest activeSendRequest;
    private boolean editorDirty;
    private boolean suppressDirtyTracking;
    private boolean advancedVisible;
    private boolean runFinished;
    private boolean updatingResponseSelection;
    private volatile String latestPingAckSummary;

    public ForgePanel() {
        this(null);
    }

    public ForgePanel(BiConsumer<HttpRequest, List<H2ConnectionState.ResponseSnapshot>> responsePublisher) {
        super(new BorderLayout(8, 8));
        this.responsePublisher = responsePublisher;
        setBorder(new EmptyBorder(10, 10, 10, 10));

        framesArea.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 13));
        framesArea.setTabSize(4);
        framesArea.setLineWrap(true);
        framesArea.setWrapStyleWord(false);
        configureReadOnlyArea(outputArea, false);
        configureReadOnlyArea(diagnosticArea, true);
        configureReadOnlyArea(responseHeadersArea, false);
        configureReadOnlyArea(responseBodyArea, true);
        configureReadOnlyArea(responseRawArea, true);
        configureReadOnlyArea(responseHexArea, false);
        responseStreamCombo.setToolTipText("Select an HTTP/2 stream when the peer returns multiple responses.");
        responseStreamCombo.addActionListener(e -> {
            if (!updatingResponseSelection) renderSelectedResponse();
        });

        framesArea.getDocument().addDocumentListener(new DocumentListener() {
            private void changed() {
                if (!suppressDirtyTracking) {
                    editorDirty = true;
                    statusInfo.setText("Sequence modified locally");
                }
            }
            @Override public void insertUpdate(DocumentEvent e) { changed(); }
            @Override public void removeUpdate(DocumentEvent e) { changed(); }
            @Override public void changedUpdate(DocumentEvent e) { changed(); }
        });

        add(buildWorkArea(), BorderLayout.CENTER);
        add(buildStatusBar(), BorderLayout.SOUTH);

        reloadButton.setEnabled(false);
    }

    private JComponent buildTopPanel() {
        JPanel root = new JPanel();
        root.setLayout(new BoxLayout(root, BoxLayout.Y_AXIS));

        JPanel heading = new JPanel(new BorderLayout(8, 2));
        heading.setAlignmentX(Component.LEFT_ALIGNMENT);
        JLabel title = new JLabel("H2 Frame Forge");
        title.setFont(title.getFont().deriveFont(Font.BOLD, 18f));
        JTextArea subtitle = new JTextArea("Craft and send HTTP/2 frames from the request currently selected in Burp.");
        subtitle.setEditable(false);
        subtitle.setOpaque(false);
        subtitle.setLineWrap(true);
        subtitle.setWrapStyleWord(true);
        subtitle.setRows(2);
        subtitle.setColumns(34);
        subtitle.setFont(UIManager.getFont("Label.font"));
        subtitle.setForeground(UIManager.getColor("Label.disabledForeground"));
        JPanel headingText = new JPanel();
        headingText.setLayout(new BoxLayout(headingText, BoxLayout.Y_AXIS));
        headingText.add(title);
        headingText.add(subtitle);
        heading.add(headingText, BorderLayout.CENTER);
        root.add(heading);
        root.add(Box.createVerticalStrut(8));

        JPanel requestStrip = new JPanel(new BorderLayout(8, 2));
        requestStrip.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createEtchedBorder(), new EmptyBorder(6, 8, 6, 8)));
        requestInfo.setEditable(false);
        requestInfo.setOpaque(false);
        requestInfo.setLineWrap(true);
        requestInfo.setWrapStyleWord(true);
        requestInfo.setRows(2);
        requestInfo.setColumns(28);
        requestInfo.setFont(UIManager.getFont("Label.font"));
        requestInfo.setBorder(null);
        requestStrip.add(requestInfo, BorderLayout.CENTER);
        reloadButton.setToolTipText("Rebuild the frame sequence from the latest request supplied by Burp. This replaces local edits.");
        reloadButton.addActionListener(e -> {
            if (sourceRequest != null) prefill(sourceRequest, true);
        });
        requestStrip.add(reloadButton, BorderLayout.EAST);
        requestStrip.setAlignmentX(Component.LEFT_ALIGNMENT);
        root.add(requestStrip);
        root.add(Box.createVerticalStrut(7));

        JPanel connection = new JPanel(new WrapLayout(FlowLayout.LEFT, 6, 2));
        connection.setAlignmentX(Component.LEFT_ALIGNMENT);
        connection.add(new JLabel("Target"));
        hostField.setToolTipText("Target hostname or IP address. Automatically filled from the selected Burp request.");
        connection.add(hostField);
        connection.add(new JLabel(":"));
        portField.setToolTipText("Target TCP port, automatically filled from the selected Burp request.");
        connection.add(portField);
        tlsBox.setToolTipText("Use TLS. For TLS connections, the server must negotiate h2 through ALPN.");
        connection.add(tlsBox);
        connection.add(advancedButton);
        advancedButton.addActionListener(e -> toggleAdvanced());
        sendButton.setFont(sendButton.getFont().deriveFont(Font.BOLD));
        sendButton.setToolTipText("Send the edited frame sequence over a separate direct connection to the target.");
        sendButton.addActionListener(e -> onSend());
        connection.add(sendButton);
        root.add(connection);

        JPanel sniRow = new JPanel(new WrapLayout(FlowLayout.LEFT, 6, 2));
        sniRow.setAlignmentX(Component.LEFT_ALIGNMENT);
        JLabel sniLabel = new JLabel("TLS SNI / verify host");
        sniField.setColumns(24);
        sniField.setToolTipText("Editable TLS Server Name Indication and certificate-verification hostname. This does not change the TCP target or HTTP :authority.");
        sniRow.add(sniLabel);
        sniRow.add(sniField);
        JButton useTargetButton = new JButton("Use target");
        useTargetButton.setToolTipText("Copy the Target field into the TLS SNI / verify host field.");
        useTargetButton.addActionListener(e -> sniField.setText(hostField.getText().trim()));
        sniRow.add(useTargetButton);
        JLabel sniHelp = new JLabel("(independent of Target and :authority)");
        sniHelp.setForeground(UIManager.getColor("Label.disabledForeground"));
        sniRow.add(sniHelp);
        tlsBox.addItemListener(e -> sniField.setEnabled(tlsBox.isSelected()));
        sniField.setEnabled(tlsBox.isSelected());
        root.add(sniRow);

        avoidBrotliBox.setToolTipText("When loading a request from Burp, remove 'br' from Accept-Encoding. H2 Frame Forge can display gzip/deflate responses, but does not bundle a Brotli decoder. Uncheck to preserve the original header exactly.");
        avoidBrotliBox.addActionListener(e -> {
            if (sourceRequest != null) {
                statusInfo.setText("Compression preference changed · click Reload from Burp request to regenerate the frame sequence");
            }
        });

        buildAdvancedPanel();
        advancedPanel.setAlignmentX(Component.LEFT_ALIGNMENT);
        advancedPanel.setVisible(false);
        root.add(advancedPanel);

        JTextArea note = new JTextArea("Note: crafted frames use a separate direct socket. Burp's Repeater Send button does not send this frame sequence.");
        note.setEditable(false);
        note.setOpaque(false);
        note.setLineWrap(true);
        note.setWrapStyleWord(true);
        note.setRows(2);
        note.setColumns(34);
        note.setFont(UIManager.getFont("Label.font").deriveFont(Font.ITALIC, 11f));
        note.setForeground(UIManager.getColor("Label.disabledForeground"));
        note.setBorder(new EmptyBorder(2, 5, 5, 5));
        note.setAlignmentX(Component.LEFT_ALIGNMENT);
        root.add(note);
        return root;
    }

    private void buildAdvancedPanel() {
        // Three invisible horizontal groups (three option cells per row).
        // The individual cells have no border/background so the settings remain compact.
        advancedPanel.setLayout(new GridLayout(0, 3, 10, 5));
        advancedPanel.setBorder(BorderFactory.createTitledBorder("Advanced connection settings"));

        timeoutField.setColumns(6);
        streamField.setColumns(5);
        advancedPanel.add(optionFieldCell("Read idle timeout (ms)", timeoutField));
        advancedPanel.add(optionFieldCell("Default stream ID", streamField));
        autoStreamBox.setText("Allocate stream IDs");
        prefaceBox.setText("Send preface + SETTINGS");
        ackBox.setText("Auto-ACK SETTINGS");
        autoWindowUpdateBox.setText("Auto WINDOW_UPDATE");
        avoidBrotliBox.setText("Avoid Brotli");
        trustBox.setText("Trust any cert");
        prefaceBox.setText("Client preface + SETTINGS");
        autoStreamBox.setText("Auto stream IDs");
        advancedPanel.add(optionCell(autoStreamBox));

        advancedPanel.add(optionCell(prefaceBox));
        advancedPanel.add(optionCell(ackBox));
        advancedPanel.add(optionCell(autoWindowUpdateBox));

        advancedPanel.add(optionCell(trustBox));
        advancedPanel.add(optionCell(avoidBrotliBox));

        autoStreamBox.setToolTipText("Automatically allocate increasing odd client stream IDs for new HEADERS/PUSH_PROMISE directives.");
        prefaceBox.setToolTipText("Send the HTTP/2 client connection preface followed by an empty SETTINGS frame.");
        avoidBrotliBox.setToolTipText("Prefer gzip/deflate by removing 'br' from Accept-Encoding when generating a request from Burp. Reload the request after changing this option.");
        ackBox.setToolTipText("Automatically acknowledge non-ACK peer SETTINGS frames.");
        trustBox.setToolTipText("Disables TLS certificate and hostname validation. Keep disabled unless testing a controlled environment with an untrusted certificate.");
        autoWindowUpdateBox.setToolTipText("Automatically return HTTP/2 flow-control credit after receiving DATA frames. Disable only when deliberately testing peer flow-control behavior.");
        avoidBrotliBox.setToolTipText("When loading a request from Burp, remove 'br' from Accept-Encoding. Gzip/deflate responses can be decoded; Brotli is not bundled. Reload the request after changing this option.");
    }

    private JPanel optionFieldCell(String label, JComponent field) {
        JPanel cell = new JPanel();
        cell.setLayout(new BoxLayout(cell, BoxLayout.Y_AXIS));
        cell.setOpaque(false);
        JLabel title = new JLabel(label);
        title.setAlignmentX(Component.LEFT_ALIGNMENT);
        field.setAlignmentX(Component.LEFT_ALIGNMENT);
        cell.add(title);
        cell.add(field);
        return cell;
    }

    private JPanel optionCell(Component... components) {
        JPanel cell = new JPanel(new FlowLayout(FlowLayout.LEFT, 4, 1));
        cell.setOpaque(false);
        cell.setBorder(null);
        for (Component component : components) cell.add(component);
        return cell;
    }

    private void toggleAdvanced() {
        advancedVisible = !advancedVisible;
        advancedPanel.setVisible(advancedVisible);
        advancedButton.setText(advancedVisible ? "Advanced connection options  ▴" : "Advanced connection options  ▾");
        revalidate();
    }

    private static void configureReadOnlyArea(JTextArea area, boolean wrap) {
        area.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        area.setEditable(false);
        area.setLineWrap(wrap);
        area.setWrapStyleWord(false);
        area.setTabSize(4);
    }

    private JComponent buildWorkArea() {
        // Every input and action belongs to the left column. The right column is
        // exclusively for response data and protocol diagnostics.
        JPanel editorPanel = new JPanel(new BorderLayout(0, 5));
        editorPanel.setBorder(BorderFactory.createTitledBorder("1. Frame sequence"));
        editorPanel.add(buildEditorToolbar(), BorderLayout.NORTH);
        JScrollPane frameScroll = new JScrollPane(framesArea,
                JScrollPane.VERTICAL_SCROLLBAR_AS_NEEDED,
                JScrollPane.HORIZONTAL_SCROLLBAR_NEVER);
        frameScroll.getViewport().setScrollMode(JViewport.BACKINGSTORE_SCROLL_MODE);
        framesArea.setToolTipText("Frame directives wrap to the available editor width. Use the vertical scrollbar to move through long sequences.");
        editorPanel.add(frameScroll, BorderLayout.CENTER);

        JPanel leftColumn = new JPanel(new BorderLayout(0, 5));
        leftColumn.setBorder(BorderFactory.createTitledBorder("Controls and frame editor"));
        leftColumn.add(buildTopPanel(), BorderLayout.NORTH);
        leftColumn.add(editorPanel, BorderLayout.CENTER);

        resultTabs.addTab("Response", buildResponseViewer());
        resultTabs.addTab("Frame trace", new JScrollPane(outputArea));
        resultTabs.addTab("Connection log", new JScrollPane(diagnosticArea));
        resultTabs.setToolTipTextAt(0, "Decoded response headers and reassembled DATA body, per stream");
        resultTabs.setToolTipTextAt(1, "Raw incoming and outgoing HTTP/2 frame summary");
        resultTabs.setToolTipTextAt(2, "TLS, HPACK, connection state, timeout and network diagnostics");

        JPanel resultsPanel = new JPanel(new BorderLayout());
        resultsPanel.setBorder(BorderFactory.createTitledBorder("2. Results"));
        resultsPanel.add(resultTabs, BorderLayout.CENTER);
        JButton clearOutput = new JButton("Clear results");
        clearOutput.addActionListener(e -> clearResults());
        JPanel outputActions = new JPanel(new FlowLayout(FlowLayout.RIGHT, 4, 2));
        outputActions.add(clearOutput);
        resultsPanel.add(outputActions, BorderLayout.SOUTH);

        JSplitPane split = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, leftColumn, resultsPanel);
        split.setResizeWeight(0.42);
        split.setDividerLocation(0.42);
        split.setContinuousLayout(true);
        split.setOneTouchExpandable(true);
        leftColumn.setMinimumSize(new Dimension(390, 220));
        resultsPanel.setMinimumSize(new Dimension(360, 220));
        return split;
    }

    private JComponent buildResponseViewer() {
        JPanel root = new JPanel(new BorderLayout(6, 6));
        JPanel toolbar = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 3));
        toolbar.add(new JLabel("Stream:"));
        responseStreamCombo.setPreferredSize(new Dimension(95, responseStreamCombo.getPreferredSize().height));
        responseStreamCombo.setEnabled(false);
        toolbar.add(responseStreamCombo);
        responseStatusLabel.setFont(responseStatusLabel.getFont().deriveFont(Font.BOLD));
        toolbar.add(responseStatusLabel);
        pingStatusLabel.setFont(pingStatusLabel.getFont().deriveFont(Font.BOLD));
        pingStatusLabel.setForeground(new Color(35, 125, 75));
        pingStatusLabel.setToolTipText("Round-trip time for the most recently acknowledged client PING probe.");
        toolbar.add(pingStatusLabel);
        JButton saveBody = new JButton("Save raw body…");
        saveBody.addActionListener(e -> saveResponseBody());
        toolbar.add(saveBody);
        root.add(toolbar, BorderLayout.NORTH);

        JPanel headersPanel = new JPanel(new BorderLayout());
        headersPanel.setBorder(BorderFactory.createTitledBorder("Decoded response headers"));
        headersPanel.add(new JScrollPane(responseHeadersArea), BorderLayout.CENTER);

        JTabbedPane bodyTabs = new JTabbedPane();
        JPanel prettyPanel = new JPanel(new BorderLayout());
        prettyPanel.setBorder(BorderFactory.createTitledBorder("Pretty response body"));
        prettyPanel.add(new JScrollPane(responseBodyArea), BorderLayout.CENTER);
        bodyTabs.addTab("Pretty", prettyPanel);
        JPanel rawPanel = new JPanel(new BorderLayout());
        rawPanel.setBorder(BorderFactory.createTitledBorder("Decoded, unformatted response body"));
        rawPanel.add(new JScrollPane(responseRawArea), BorderLayout.CENTER);
        bodyTabs.addTab("Raw", rawPanel);
        bodyTabs.addTab("Hex", new JScrollPane(responseHexArea));
        bodyTabs.setToolTipTextAt(0, "Readable response body; JSON is indented when it is valid JSON.");
        bodyTabs.setToolTipTextAt(1, "Decoded response body without JSON formatting.");
        bodyTabs.setToolTipTextAt(2, "Original captured response-body bytes, before Content-Encoding decoding.");

        JSplitPane responseSplit = new JSplitPane(JSplitPane.VERTICAL_SPLIT, headersPanel, bodyTabs);
        responseSplit.setResizeWeight(0.32);
        responseSplit.setDividerLocation(0.32);
        responseSplit.setContinuousLayout(true);
        root.add(responseSplit, BorderLayout.CENTER);
        responseInfoLabel.setBorder(new EmptyBorder(2, 4, 2, 4));
        responseInfoLabel.setForeground(UIManager.getColor("Label.disabledForeground"));
        root.add(responseInfoLabel, BorderLayout.SOUTH);
        return root;
    }

    private JComponent buildEditorToolbar() {
        JPanel tools = new JPanel();
        tools.setLayout(new BoxLayout(tools, BoxLayout.Y_AXIS));
        JPanel compose = new JPanel(new WrapLayout(FlowLayout.LEFT, 4, 2));
        JComboBox<String> templates = new JComboBox<>(new String[]{
                "Insert frame template…", "Client preface", "HEADERS", "DATA", "SETTINGS",
                "PING", "RST_STREAM", "GOAWAY", "CONTINUATION", "RAW bytes"});
        templates.setToolTipText("Insert a starter directive at the editor caret.");
        JButton insert = new JButton("Insert");
        insert.addActionListener(e -> {
            String selected = (String) templates.getSelectedItem();
            if (selected != null && !selected.startsWith("Insert")) insertTemplate(selected);
            templates.setSelectedIndex(0);
        });
        compose.add(templates);
        compose.add(insert);
        addActionButton(compose, "Validate", this::validateSequence);
        addActionButton(compose, "Fuzz selected", this::generateFuzzCases);

        JPanel edit = new JPanel(new WrapLayout(FlowLayout.LEFT, 4, 2));
        addActionButton(edit, "Move up", () -> moveSelectedLine(-1));
        addActionButton(edit, "Move down", () -> moveSelectedLine(1));
        addActionButton(edit, "Duplicate", this::duplicateSelectedLine);
        addActionButton(edit, "Remove", this::removeSelectedLine);
        addActionButton(edit, "Load sequence", this::loadSequence);
        addActionButton(edit, "Save sequence", this::saveSequence);
        tools.add(compose);
        tools.add(edit);
        return tools;
    }

    private JComponent buildStatusBar() {
        JPanel status = new JPanel(new BorderLayout());
        status.setBorder(new EmptyBorder(4, 2, 0, 2));
        status.add(statusInfo, BorderLayout.WEST);
        JLabel hint = new JLabel("Workflow: load request → edit frames → validate → send → inspect response / trace / log");
        hint.setForeground(UIManager.getColor("Label.disabledForeground"));
        status.add(hint, BorderLayout.EAST);
        return status;
    }

    private static void addActionButton(JPanel panel, String label, Runnable action) {
        JButton button = new JButton(label);
        button.addActionListener(e -> action.run());
        panel.add(button);
    }

    private void log(String s) {
        SwingUtilities.invokeLater(() -> {
            JTextArea target = (s.startsWith(">> ") || s.startsWith("<< ")) ? outputArea : diagnosticArea;
            target.append(s + "\n");
            target.setCaretPosition(target.getDocument().getLength());
        });
    }

    private void resetResults() {
        outputArea.setText("");
        diagnosticArea.setText("");
        responseSnapshots.clear();
        updatingResponseSelection = true;
        responseStreamCombo.removeAllItems();
        updatingResponseSelection = false;
        responseStreamCombo.setEnabled(false);
        runFinished = false;
        latestPingAckSummary = null;
        pingStatusLabel.setText("");
        responseStatusLabel.setText("Waiting for response");
        responseHeadersArea.setText("Waiting for response HEADERS frames…");
        responseBodyArea.setText("Waiting for response DATA frames…");
        responseRawArea.setText("Waiting for response DATA frames…");
        responseHexArea.setText("");
        responseInfoLabel.setText("Response data will appear here as frames arrive.");
        publishResponseSnapshots(List.of());
    }

    private void clearResults() {
        resetResults();
        responseStatusLabel.setText("No response yet");
        responseHeadersArea.setText("");
        responseBodyArea.setText("");
        responseRawArea.setText("");
        responseInfoLabel.setText("Results cleared.");
    }

    private void updateResponses(List<H2ConnectionState.ResponseSnapshot> snapshots) {
        SwingUtilities.invokeLater(() -> {
            Long selected = (Long) responseStreamCombo.getSelectedItem();
            responseSnapshots.clear();
            for (H2ConnectionState.ResponseSnapshot snapshot : snapshots)
                responseSnapshots.put(snapshot.streamId, snapshot);

            updatingResponseSelection = true;
            responseStreamCombo.removeAllItems();
            for (Long streamId : responseSnapshots.keySet()) responseStreamCombo.addItem(streamId);
            if (selected != null && responseSnapshots.containsKey(selected))
                responseStreamCombo.setSelectedItem(selected);
            else if (responseStreamCombo.getItemCount() > 0)
                responseStreamCombo.setSelectedIndex(0);
            updatingResponseSelection = false;
            responseStreamCombo.setEnabled(responseStreamCombo.getItemCount() > 0);
            renderSelectedResponse();
            publishResponseSnapshots(new ArrayList<>(responseSnapshots.values()));
        });
    }

    private void publishResponseSnapshots(List<H2ConnectionState.ResponseSnapshot> snapshots) {
        HttpRequest resultOwner = activeSendRequest != null ? activeSendRequest : sourceRequest;
        if (responsePublisher == null || resultOwner == null) return;
        try {
            responsePublisher.accept(resultOwner, List.copyOf(snapshots));
        } catch (RuntimeException ex) {
            diagnosticArea.append("[response editor] Could not publish result to Burp response tab: "
                    + ex.getMessage() + "\n");
        }
    }

    private void renderSelectedResponse() {
        Long streamId = (Long) responseStreamCombo.getSelectedItem();
        H2ConnectionState.ResponseSnapshot response = streamId == null ? null : responseSnapshots.get(streamId);
        if (response == null) {
            if (runFinished) {
                responseStatusLabel.setText("No HTTP response received");
                responseHeadersArea.setText("No response HEADERS frame was received.\n\nSee Frame trace and Connection log for protocol activity or connection errors.");
                responseBodyArea.setText("No response DATA frames were received.");
                responseRawArea.setText("No response DATA frames were received.");
                responseHexArea.setText("");
                responseInfoLabel.setText("The connection finished without an HTTP/2 response stream.");
            } else {
                responseStatusLabel.setText("Waiting for response");
            }
            return;
        }

        String status = headerValue(response, ":status");
        StringBuilder headers = new StringBuilder();
        if (status != null) headers.append("HTTP/2 ").append(status).append("\n");
        else if (!response.headersSeen) headers.append("No decoded response headers received.\n");
        for (HpackDecoder.HeaderField field : response.headers) {
            headers.append(HpackDecoder.display(field.name)).append(": ")
                    .append(safeHeader(HpackDecoder.display(field.value))).append("\n");
        }
        if (!response.decodeError.isEmpty())
            headers.append("\n[HPACK decode error] ").append(response.decodeError).append("\n");
        if (response.reset && !response.headersSeen)
            headers.append("The peer reset this stream before returning response headers.\n");
        responseHeadersArea.setText(headers.toString());
        responseHeadersArea.setCaretPosition(0);

        String contentType = headerValue(response, "content-type");
        String contentEncoding = headerValues(response, "content-encoding");
        byte[] body = response.body;
        boolean responseBodyComplete = response.remoteEnded && !response.reset && !response.bodyTruncated;
        H2ContentDecoder.Result decodedBody = H2ContentDecoder.decode(body, contentEncoding, responseBodyComplete);
        byte[] displayBody = decodedBody.body;
        boolean text = isTextContent(contentType) || (contentType == null && looksLikeText(displayBody));
        Charset charset = responseCharset(contentType);

        if (body.length == 0) {
            responseBodyArea.setText("No response body bytes captured.");
            responseRawArea.setText("No response body bytes captured.");
        } else if (decodedBody.pending) {
            String pending = "[Compressed response body is incomplete]\n\n"
                    + "Captured " + body.length + " compressed byte(s). Decompression is deferred until the HTTP/2 stream sends END_STREAM.\n"
                    + (response.bodyTruncated
                    ? "The response capture limit was reached; the complete compressed body is not available.\n"
                    : response.reset
                    ? "The peer reset this stream before the compressed body was complete.\n"
                    : "The stream is still open or the connection read timed out. Increase the response timeout or allow the stream to finish.\n")
                    + "The original bytes remain available in Hex and Save raw body…";
            responseBodyArea.setText(pending);
            responseRawArea.setText(rawBodyText(body));
        } else if (!decodedBody.successful()) {
            responseBodyArea.setText("[Response body was not decoded]\n\n"
                    + decodedBody.error + "\n\nThe captured body is preserved unchanged in the Hex tab and in Save raw body…");
            responseRawArea.setText(rawBodyText(body));
        } else if (text) {
            int displayLength = Math.min(displayBody.length, 2 * 1024 * 1024);
            String decoded = new String(displayBody, 0, displayLength, charset);
            String note = decodedBody.decoded ? "\n\n[Decoded Content-Encoding: " + decodedBody.encodings + "]" : "";
            String truncatedNote = displayLength < displayBody.length
                    ? "\n\n[display truncated; save the body to inspect all captured bytes]" : "";
            String pretty = H2BodyFormatter.pretty(decoded, contentType);
            responseBodyArea.setText(pretty + note + truncatedNote);
            responseRawArea.setText(rawBodyText(body));
        } else {
            String binary = "Binary response body (" + displayBody.length + " decoded/captured bytes).\n"
                    + "Use Hex or Save raw body… to inspect the original payload.";
            responseBodyArea.setText(binary);
            responseRawArea.setText(rawBodyText(body));
        }
        responseBodyArea.setCaretPosition(0);
        responseRawArea.setCaretPosition(0);
        responseHexArea.setText(hexDump(body, 256 * 1024));
        responseHexArea.setCaretPosition(0);

        String info;
        if (response.reset) {
            responseStatusLabel.setText("Stream reset · " + response.resetName + " (" + response.resetCode + ")");
            info = "Stream " + response.streamId + " was reset by the peer. Any headers/body shown are partial.";
        } else if (response.remoteEnded) {
            responseStatusLabel.setText("Complete · HTTP/2 " + (status == null ? "response" : status));
            info = "Stream " + response.streamId + " ended. Captured " + response.totalBodyBytes
                    + " body byte(s)" + (response.bodyTruncated ? " · capture limit reached" : "") + ".";
        } else {
            responseStatusLabel.setText("Partial · stream still open");
            info = "Stream " + response.streamId + " is still open. Captured " + response.totalBodyBytes
                    + " body byte(s) so far" + (response.bodyTruncated ? " · capture limit reached" : "") + ".";
        }
        if (decodedBody.pending) info += " Compressed body decoding is waiting for END_STREAM; automatic WINDOW_UPDATE is "
                + (autoWindowUpdateBox.isSelected() ? "enabled." : "disabled.");
        if (decodedBody.decoded) info += " Decoded Content-Encoding: " + decodedBody.encodings + "; raw bytes remain in Hex.";
        if (!decodedBody.successful()) info += " " + decodedBody.error;
        responseInfoLabel.setText(info);
    }

    private void saveResponseBody() {
        Long streamId = (Long) responseStreamCombo.getSelectedItem();
        H2ConnectionState.ResponseSnapshot response = streamId == null ? null : responseSnapshots.get(streamId);
        if (response == null) {
            JOptionPane.showMessageDialog(this, "There is no response body to save yet.",
                    "H2 Frame Forge", JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        JFileChooser chooser = new JFileChooser();
        chooser.setDialogTitle("Save response body for stream " + streamId);
        chooser.setSelectedFile(new java.io.File("h2-response-stream-" + streamId + ".bin"));
        if (chooser.showSaveDialog(this) != JFileChooser.APPROVE_OPTION) return;
        try {
            Files.write(chooser.getSelectedFile().toPath(), response.body);
            diagnosticArea.append("[response] Saved " + response.body.length + " captured byte(s) from stream "
                    + streamId + " to " + chooser.getSelectedFile().getName() + "\n");
            if (response.bodyTruncated)
                diagnosticArea.append("[response] Warning: the per-stream capture limit was reached; the saved file is partial.\n");
        } catch (IOException e) {
            JOptionPane.showMessageDialog(this, "Could not save response body: " + e.getMessage(),
                    "Save failed", JOptionPane.ERROR_MESSAGE);
        }
    }

    private static String headerValue(H2ConnectionState.ResponseSnapshot response, String name) {
        for (int i = response.headers.size() - 1; i >= 0; i--) {
            HpackDecoder.HeaderField field = response.headers.get(i);
            if (name.equalsIgnoreCase(HpackDecoder.display(field.name)))
                return HpackDecoder.display(field.value);
        }
        return null;
    }

    private static String headerValues(H2ConnectionState.ResponseSnapshot response, String name) {
        List<String> values = new ArrayList<>();
        for (HpackDecoder.HeaderField field : response.headers) {
            if (name.equalsIgnoreCase(HpackDecoder.display(field.name)))
                values.add(HpackDecoder.display(field.value));
        }
        return String.join(", ", values);
    }

    private static String safeHeader(String value) {
        return value.replace("\r", "\\r").replace("\n", "\\n");
    }

    private static String rawBodyText(byte[] body) {
        if (body == null || body.length == 0) return "<empty>";
        int shown = Math.min(body.length, 2 * 1024 * 1024);
        // ISO-8859-1 maps every byte to the same-valued character, preserving a byte-faithful raw view.
        String raw = new String(body, 0, shown, StandardCharsets.ISO_8859_1);
        if (shown < body.length) raw += "\n\n[raw display limited to " + shown + " of " + body.length + " bytes]";
        return raw;
    }

    private static boolean isTextContent(String contentType) {
        if (contentType == null) return false;
        String value = contentType.toLowerCase(Locale.ROOT);
        return value.startsWith("text/") || value.contains("json") || value.contains("xml")
                || value.contains("javascript") || value.contains("x-www-form-urlencoded")
                || value.contains("graphql") || value.contains("svg");
    }

    private static Charset responseCharset(String contentType) {
        if (contentType != null) {
            java.util.regex.Matcher matcher = java.util.regex.Pattern
                    .compile("(?i)charset\\s*=\\s*[\"']?([^;\"'\\s]+)").matcher(contentType);
            if (matcher.find()) {
                try { return Charset.forName(matcher.group(1)); } catch (Exception ignored) {}
            }
        }
        return StandardCharsets.UTF_8;
    }

    private static boolean looksLikeText(byte[] body) {
        if (body.length == 0) return true;
        int sample = Math.min(body.length, 4096);
        int controls = 0;
        for (int i = 0; i < sample; i++) {
            int b = body[i] & 0xff;
            if ((b < 0x20 && b != 9 && b != 10 && b != 13) || b == 0) controls++;
        }
        return controls < Math.max(2, sample / 50);
    }

    private static String hexDump(byte[] bytes, int maxBytes) {
        if (bytes.length == 0) return "<empty>";
        int length = Math.min(bytes.length, maxBytes);
        StringBuilder out = new StringBuilder(length * 4);
        for (int offset = 0; offset < length; offset += 16) {
            int row = Math.min(16, length - offset);
            out.append(String.format("%08x  ", offset));
            for (int i = 0; i < 16; i++) {
                if (i < row) out.append(String.format("%02x ", bytes[offset + i] & 0xff));
                else out.append("   ");
            }
            out.append(" |");
            for (int i = 0; i < row; i++) {
                int b = bytes[offset + i] & 0xff;
                out.append(b >= 32 && b <= 126 ? (char) b : '.');
            }
            out.append("|\n");
        }
        if (length < bytes.length) out.append("\n[hex display limited to ").append(length)
                .append(" of ").append(bytes.length).append(" captured bytes]");
        return out.toString();
    }

    private void onSend() {
        final String host = hostField.getText().trim();
        if (host.isEmpty()) {
            log("[!] Set a target host first. Open an HTTP/2 request in Burp or enter a host manually.");
            hostField.requestFocusInWindow();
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
            log("[!] Invalid connection setting: " + ex.getMessage());
            return;
        }

        final String tlsPeerHost = sniField.getText().trim().isEmpty() ? host : sniField.getText().trim();
        final boolean tls = tlsBox.isSelected();
        final boolean trust = trustBox.isSelected();
        final boolean preface = prefaceBox.isSelected();
        final boolean ack = ackBox.isSelected();
        final boolean autoStreams = autoStreamBox.isSelected();
        final boolean autoWindowUpdates = autoWindowUpdateBox.isSelected();
        final List<byte[]> frames;
        try {
            frames = H2Engine.parseDirectives(Arrays.asList(framesArea.getText().split("\\R", -1)),
                    defStream, autoStreams);
        } catch (Exception ex) {
            log("[!] Could not parse sequence: " + ex.getMessage());
            return;
        }
        if (frames.isEmpty()) {
            log("[!] The sequence is empty. Insert or load at least one directive first.");
            return;
        }

        activeSendRequest = sourceRequest;
        resetResults();
        resultTabs.setSelectedIndex(0);
        sendButton.setEnabled(false);
        sendButton.setText("Sending…");
        statusInfo.setText("Sending to " + host + ":" + port
                + (tls ? " · TLS SNI " + tlsPeerHost : "") + "…");
        latestPingAckSummary = null;
        pingStatusLabel.setText("");
        log("\n==== Sending " + frames.size() + " directive(s) to " + host + ":" + port
                + (tls ? " (TLS, SNI/verify=" + tlsPeerHost + ")" : " (cleartext / h2c)") + " ====");
        Thread worker = new Thread(() -> {
            try {
                H2Engine.run(host, tlsPeerHost, port, tls, trust, preface, ack, timeout, frames,
                        this::logTrace, this::updateResponses, autoWindowUpdates);
            } catch (Exception ex) {
                log("[!] " + ex.getClass().getSimpleName() + ": " + ex.getMessage());
            } finally {
                SwingUtilities.invokeLater(() -> {
                    runFinished = true;
                    renderSelectedResponse();
                    String pingAck = latestPingAckSummary;
                    if (pingAck != null) {
                        String display = pingAck.replaceFirst("^\\[ping\\] ", "");
                        pingStatusLabel.setText(pingStatusText(pingAck));
                        if (responseSnapshots.isEmpty()) {
                            responseStatusLabel.setText("PING acknowledged");
                            responseHeadersArea.setText("PING is a connection-level HTTP/2 frame; it does not produce HTTP response headers.\n\n" + display);
                            responseBodyArea.setText("No HTTP response body is expected for a PING frame.\n\n" + display);
                            responseRawArea.setText("PING ACK details: " + display);
                            responseHexArea.setText("");
                            responseInfoLabel.setText("PING probe successful. The round-trip time is shown above and in Connection log. No HTTP response stream was opened.");
                        }
                    }
                    activeSendRequest = null;
                    sendButton.setEnabled(true);
                    sendButton.setText("Send frames");
                    statusInfo.setText(pingAck == null
                            ? "Finished · inspect Response, Frame trace, or Connection log"
                            : "Finished · " + pingStatusText(pingAck));
                });
            }
        }, "h2-frame-forge-send");
        worker.setDaemon(true);
        worker.start();
    }

    private void logTrace(String line) {
        if (line != null && line.startsWith("[ping] ACK received")) {
            latestPingAckSummary = line;
            SwingUtilities.invokeLater(() -> pingStatusLabel.setText(pingStatusText(line)));
        }
        log(line);
    }

    private static String pingStatusText(String line) {
        if (line == null) return "";
        int start = line.indexOf("RTT=");
        if (start >= 0) {
            int end = line.indexOf(" ms", start);
            if (end > start) return "PING ACK · RTT " + line.substring(start + 4, end) + " ms";
        }
        return "PING ACK received";
    }

    private void insertTemplate(String type) {
        String directive;
        switch (type) {
            case "Client preface": directive = "PREFACE"; break;
            case "HEADERS":
                directive = "BUILD/type=HEADERS/flags=END_HEADERS/stream=AUTO/payload=828487410b6578616d706c652e636f6d";
                break;
            case "DATA": directive = "BUILD/type=DATA/flags=END_STREAM/stream=AUTO/payload="; break;
            case "SETTINGS": directive = "BUILD/type=SETTINGS/flags=0/stream=0/payload="; break;
            case "PING": directive = "BUILD/type=PING/flags=0/stream=0/payload=0000000000000000"; break;
            case "RST_STREAM": directive = "BUILD/type=RST_STREAM/flags=0/stream=AUTO/payload=00000008"; break;
            case "GOAWAY": directive = "BUILD/type=GOAWAY/flags=0/stream=0/payload=0000000000000000"; break;
            case "CONTINUATION": directive = "BUILD/type=CONTINUATION/flags=END_HEADERS/stream=AUTO/payload="; break;
            case "RAW bytes": directive = "RAW="; break;
            default: return;
        }
        try {
            int caret = framesArea.getCaretPosition();
            String text = framesArea.getText();
            String before = caret > 0 && text.charAt(caret - 1) != '\n' ? "\n" : "";
            String after = caret < text.length() && text.charAt(caret) != '\n' ? "\n" : "";
            framesArea.insert(before + directive + after, caret);
            framesArea.requestFocusInWindow();
            int position = caret + before.length() + directive.length();
            framesArea.setCaretPosition(Math.min(position, framesArea.getDocument().getLength()));
            statusInfo.setText("Inserted " + type + " template");
        } catch (Exception ex) {
            log("[!] Could not insert template: " + ex.getMessage());
        }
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
        suppressDirtyTracking = true;
        try {
            framesArea.setText(String.join("\n", lines));
            editorDirty = true;
        } finally {
            suppressDirtyTracking = false;
        }
        int line = Math.max(0, Math.min(selectedLine, Math.max(0, lines.size() - 1)));
        try {
            framesArea.setCaretPosition(framesArea.getLineStartOffset(line));
        } catch (BadLocationException ignored) {
            framesArea.setCaretPosition(framesArea.getDocument().getLength());
        }
        framesArea.requestFocusInWindow();
        statusInfo.setText("Sequence modified locally");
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
            log("[sequence] Valid: " + frames.size() + " directive(s) parsed.");
            for (int i = 0; i < frames.size(); i++) {
                byte[] frame = frames.get(i);
                if (H2Engine.startsWithPreface(frame)) log("[sequence] " + (i + 1) + ": connection preface");
                else if (frame.length >= 9) log("[sequence] " + (i + 1) + ": " + H2Engine.describeFrame(frame, 0, frame.length));
                else log("[sequence] " + (i + 1) + ": raw bytes (" + frame.length + " bytes)");
            }
            statusInfo.setText("Sequence valid · " + frames.size() + " directive(s)");
        } catch (Exception e) {
            log("[sequence] Invalid: " + e.getMessage());
            statusInfo.setText("Sequence validation failed");
        }
    }

    private void generateFuzzCases() {
        String[] categories = {"Flags", "Length", "Stream ID", "Type"};
        String selected = (String) JOptionPane.showInputDialog(this,
                "Choose a frame-header field to mutate. Generated cases are added below the current sequence and are never sent automatically.",
                "Generate HTTP/2 fuzz cases", JOptionPane.QUESTION_MESSAGE,
                null, categories, categories[0]);
        if (selected == null) return;
        String line;
        try {
            int lineNumber = selectedLine();
            line = framesArea.getText(framesArea.getLineStartOffset(lineNumber),
                    framesArea.getLineEndOffset(lineNumber) - framesArea.getLineStartOffset(lineNumber)).trim();
        } catch (BadLocationException e) {
            log("[fuzz] Could not read selected line: " + e.getMessage());
            return;
        }
        if (line.isEmpty() || line.startsWith("#")) {
            log("[fuzz] Place the caret on a complete frame directive first.");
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
            log("[fuzz] Added " + variants.size() + " " + selected + " variants. Review the cases before sending.");
        } catch (Exception e) {
            log("[fuzz] Could not generate cases: " + e.getMessage());
        }
    }

    private void loadSequence() {
        JFileChooser chooser = new JFileChooser();
        chooser.setDialogTitle("Load H2 Frame Forge sequence");
        chooser.setFileFilter(new FileNameExtensionFilter("H2 Frame Forge sequences (*.h2f, *.txt)", "h2f", "txt"));
        if (chooser.showOpenDialog(this) != JFileChooser.APPROVE_OPTION) return;
        try {
            suppressDirtyTracking = true;
            framesArea.setText(Files.readString(chooser.getSelectedFile().toPath(), StandardCharsets.UTF_8));
            editorDirty = true;
            log("[sequence] Loaded " + chooser.getSelectedFile().getName());
            statusInfo.setText("Sequence loaded from file");
        } catch (IOException e) {
            log("[sequence] Load failed: " + e.getMessage());
        } finally {
            suppressDirtyTracking = false;
        }
    }

    private void saveSequence() {
        JFileChooser chooser = new JFileChooser();
        chooser.setDialogTitle("Save H2 Frame Forge sequence");
        chooser.setFileFilter(new FileNameExtensionFilter("H2 Frame Forge sequences (*.h2f)", "h2f"));
        if (chooser.showSaveDialog(this) != JFileChooser.APPROVE_OPTION) return;
        Path path = chooser.getSelectedFile().toPath();
        if (!path.getFileName().toString().toLowerCase(Locale.ROOT).endsWith(".h2f"))
            path = path.resolveSibling(path.getFileName() + ".h2f");
        try {
            Files.writeString(path, framesArea.getText(), StandardCharsets.UTF_8);
            log("[sequence] Saved " + path.getFileName());
            statusInfo.setText("Sequence saved");
        } catch (IOException e) {
            log("[sequence] Save failed: " + e.getMessage());
        }
    }

    /** Called by Burp when this editor receives a request. Preserves local edits. */
    public void prefill(HttpRequest req) {
        prefill(req, false);
    }

    /** Explicitly replace the current sequence with a sequence built from req. */
    public void loadFromRequest(HttpRequest req) {
        prefill(req, true);
    }

    private void prefill(HttpRequest req, boolean force) {
        if (req == null) return;
        sourceRequest = req;
        final String connectHost = req.httpService().host();
        final int port = req.httpService().port();
        final boolean secure = req.httpService().secure();
        final String method = req.method();
        final String path = req.path();
        final String version = req.httpVersion();
        final String fallbackAuthority = ((secure && port == 443) || (!secure && port == 80))
                ? connectHost : connectHost + ":" + port;
        List<String[]> sourceHeaders = new ArrayList<>();
        for (HttpHeader hd : req.headers())
            sourceHeaders.add(new String[]{hd.name(), hd.value()});
        String authority = H2Engine.selectRequestAuthority(fallbackAuthority, sourceHeaders);
        String tlsPeerHost = H2Engine.hostFromAuthority(authority);

        if (editorDirty && !force) {
            SwingUtilities.invokeLater(() -> {
                requestInfo.setText("Burp request updated: " + method + " " + path + " → " + authority
                        + " · local sequence edits preserved (use Reload to rebuild)");
                reloadButton.setEnabled(true);
            });
            return;
        }

        List<String[]> headersForEncoding = avoidBrotliBox.isSelected()
                ? H2Engine.withoutBrotliAcceptEncoding(sourceHeaders)
                : sourceHeaders;
        boolean brotliWasRemoved = avoidBrotliBox.isSelected()
                && sourceHeaders.stream().anyMatch(h -> h != null && h.length >= 2 && h[0] != null
                && h[0].equalsIgnoreCase("accept-encoding") && h[1] != null
                && java.util.Arrays.stream(h[1].split(","))
                .anyMatch(value -> value.trim().split(";", 2)[0].trim().equalsIgnoreCase("br")));
        List<String[]> headers = H2Engine.buildRequestHeaderFields(
                method, path, secure ? "https" : "http", fallbackAuthority, headersForEncoding);

        byte[] hpack = H2Engine.hpackEncode(headers);
        byte[] body = req.body().getBytes();
        StringBuilder sequence = new StringBuilder();
        sequence.append("# Generated from the selected Burp request. Edit or remove any directive.\n");
        sequence.append("# This sequence is sent over H2 Frame Forge's independent connection.\n");
        if (brotliWasRemoved) {
            sequence.append("# Accept-Encoding adjusted: removed br so the response viewer can decode gzip/deflate.\n");
        }
        if (body.length == 0) {
            sequence.append("BUILD/type=HEADERS/flags=END_STREAM,END_HEADERS/stream=1/payload=")
                    .append(H2Engine.hex(hpack, 0, hpack.length)).append("\n");
        } else {
            sequence.append("BUILD/type=HEADERS/flags=END_HEADERS/stream=1/payload=")
                    .append(H2Engine.hex(hpack, 0, hpack.length)).append("\n");
            sequence.append("BUILD/type=DATA/flags=END_STREAM/stream=1/payload=")
                    .append(H2Engine.hex(body, 0, body.length)).append("\n");
        }

        String displayPath = path.length() > 78 ? path.substring(0, 75) + "…" : path;
        String summary = "Loaded from Burp: " + method + " " + displayPath + " → " + authority
                + " · " + version + (secure ? " / TLS" : " / cleartext");
        SwingUtilities.invokeLater(() -> {
            hostField.setText(connectHost);
            sniField.setText(tlsPeerHost);
            portField.setText(String.valueOf(port));
            tlsBox.setSelected(secure);
            suppressDirtyTracking = true;
            try {
                framesArea.setText(sequence.toString());
                editorDirty = false;
            } finally {
                suppressDirtyTracking = false;
            }
            requestInfo.setText(summary);
            requestInfo.setToolTipText(method + " " + path + " → " + authority);
            reloadButton.setEnabled(true);
            statusInfo.setText("Request loaded · edit the sequence, then validate and send");
        });
    }

    /** FlowLayout variant that wraps toolbar and connection controls to the available width. */
    private static final class WrapLayout extends FlowLayout {
        private static final long serialVersionUID = 1L;

        WrapLayout(int alignment, int horizontalGap, int verticalGap) {
            super(alignment, horizontalGap, verticalGap);
        }

        @Override
        public Dimension preferredLayoutSize(Container target) {
            return layoutSize(target, true);
        }

        @Override
        public Dimension minimumLayoutSize(Container target) {
            Dimension size = layoutSize(target, false);
            size.width = Math.max(0, size.width - getHgap() - 1);
            return size;
        }

        private Dimension layoutSize(Container target, boolean preferred) {
            synchronized (target.getTreeLock()) {
                Insets insets = target.getInsets();
                int available = target.getWidth();
                if (available <= 0) available = 360;
                int maxWidth = Math.max(120, available - insets.left - insets.right - getHgap() * 2);
                int rowWidth = 0;
                int rowHeight = 0;
                int totalHeight = getVgap();
                int widestRow = 0;
                boolean hasRow = false;
                for (Component component : target.getComponents()) {
                    if (!component.isVisible()) continue;
                    Dimension d = preferred ? component.getPreferredSize() : component.getMinimumSize();
                    if (hasRow && rowWidth + getHgap() + d.width > maxWidth) {
                        widestRow = Math.max(widestRow, rowWidth);
                        totalHeight += rowHeight + getVgap();
                        rowWidth = 0;
                        rowHeight = 0;
                        hasRow = false;
                    }
                    if (hasRow) rowWidth += getHgap();
                    rowWidth += d.width;
                    rowHeight = Math.max(rowHeight, d.height);
                    hasRow = true;
                }
                if (hasRow) {
                    widestRow = Math.max(widestRow, rowWidth);
                    totalHeight += rowHeight + getVgap();
                }
                return new Dimension(widestRow + insets.left + insets.right + getHgap() * 2,
                        totalHeight + insets.top + insets.bottom);
            }
        }

        @Override
        public void layoutContainer(Container target) {
            synchronized (target.getTreeLock()) {
                Insets insets = target.getInsets();
                int maxX = target.getWidth() - insets.right - getHgap();
                int x = insets.left + getHgap();
                int y = insets.top + getVgap();
                int rowHeight = 0;
                for (Component component : target.getComponents()) {
                    if (!component.isVisible()) continue;
                    Dimension d = component.getPreferredSize();
                    if (x > insets.left + getHgap() && x + d.width > maxX) {
                        x = insets.left + getHgap();
                        y += rowHeight + getVgap();
                        rowHeight = 0;
                    }
                    component.setBounds(x, y, d.width, d.height);
                    x += d.width + getHgap();
                    rowHeight = Math.max(rowHeight, d.height);
                }
            }
        }
    }

}
