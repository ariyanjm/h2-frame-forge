package h2forge;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.ui.Selection;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;
import burp.api.montoya.ui.editor.extension.EditorCreationContext;
import burp.api.montoya.ui.editor.extension.ExtensionProvidedHttpRequestEditor;
import burp.api.montoya.ui.editor.extension.HttpRequestEditorProvider;
import burp.api.montoya.ui.editor.extension.ExtensionProvidedHttpResponseEditor;
import burp.api.montoya.ui.editor.extension.HttpResponseEditorProvider;

import javax.swing.*;
import java.awt.*;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.Map;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.function.Consumer;

/**
 * H2 Frame Forge - low-level HTTP/2 frame crafting for Burp Suite.
 *
 * Integrates as a message-editor tab ("HTTP/2 Frames") that appears inside
 * Repeater / Proxy whenever the request is HTTP/2 - the same way JWT Editor
 * shows its tab when a JWT is present. The tab decomposes the request into
 * editable raw frames and sends them over the extension's OWN HTTP/2 socket.
 *
 * Why its own socket and not Repeater's Send button: Burp's HTTP/2 engine and
 * the Montoya API only expose the normalized HTTP/1-style request, so anything
 * handed back to Repeater is re-framed and loses custom Type/Flags/Length.
 * Sending over our own connection is the only way to put arbitrary frames on
 * the wire. (A standalone suite tab is also registered for free-form crafting.)
 */
public class H2FrameForge implements BurpExtension {

    private MontoyaApi api;
    private ForgePanel suitePanel;
    private final H2ResponseStore responseStore = new H2ResponseStore();

    @Override
    public void initialize(MontoyaApi api) {
        this.api = api;
        api.extension().setName("H2 Frame Forge");

        SwingUtilities.invokeLater(() -> {
            suitePanel = new ForgePanel(responseStore::publish);
            api.userInterface().registerSuiteTab("H2 Frame Forge", suitePanel);
        });

        // The Repeater/Proxy-integrated editor tab (the main feature).
        api.userInterface().registerHttpRequestEditorProvider(new H2EditorProvider());
        api.userInterface().registerHttpResponseEditorProvider(new H2ResponseEditorProvider());

        // Optional convenience: push a request into the standalone suite tab.
        api.userInterface().registerContextMenuItemsProvider(new MenuProvider());

        api.logging().logToOutput("H2 Frame Forge loaded - open an HTTP/2 request in Proxy or Repeater and select the H2 Frames editor tab.");
    }

    // =====================================================================
    //  Message-editor tab, shown inside Repeater/Proxy for HTTP/2 requests
    // =====================================================================
    private class H2EditorProvider implements HttpRequestEditorProvider {
        @Override
        public ExtensionProvidedHttpRequestEditor provideHttpRequestEditor(EditorCreationContext ctx) {
            return new H2FramesEditor();
        }
    }

    private class H2FramesEditor implements ExtensionProvidedHttpRequestEditor {
        private final ForgePanel panel = new ForgePanel(responseStore::publish);
        private HttpRequestResponse current;

        @Override
        public String caption() {
            return "HTTP/2 Frames";
        }

        @Override
        public Component uiComponent() {
            return panel;
        }

        @Override
        public Selection selectedData() {
            return null;
        }

        @Override
        public boolean isModified() {
            return false; // we never change the request Burp itself sends
        }

        @Override
        public HttpRequest getRequest() {
            return current != null ? current.request() : HttpRequest.httpRequest();
        }

        @Override
        public void setRequestResponse(HttpRequestResponse requestResponse) {
            this.current = requestResponse;
            try {
                panel.prefill(requestResponse.request());
            } catch (Exception e) {
                api.logging().logToError("prefill failed: " + e.getMessage());
            }
        }

        /**
         * Show the tab when the request's first line ends with "HTTP/2"
         * (e.g. "GET / HTTP/2") - i.e. the request is going out over HTTP/2.
         * We rebuild the first line from Burp's parsed fields; httpVersion() is
         * the version token of that line.
         */
        @Override
        public boolean isEnabledFor(HttpRequestResponse requestResponse) {
            return requestResponse != null && isHttp2Request(requestResponse.request());
        }
    }

    // =====================================================================
    //  H2 Frame Forge response tab inside Burp's Repeater/Proxy response area
    // =====================================================================
    private class H2ResponseEditorProvider implements HttpResponseEditorProvider {
        @Override
        public ExtensionProvidedHttpResponseEditor provideHttpResponseEditor(EditorCreationContext ctx) {
            return new H2FramesResponseEditor();
        }
    }

    private class H2FramesResponseEditor implements ExtensionProvidedHttpResponseEditor {
        private static final Set<String> HOP_BY_HOP = Set.of(
                "connection", "keep-alive", "proxy-connection", "transfer-encoding", "upgrade");

        private final JPanel root = new JPanel(new BorderLayout(4, 4));
        private final JPanel toolbar = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 2));
        private final JComboBox<Long> streamSelector = new JComboBox<>();
        private final JLabel stateLabel = new JLabel("No H2 Frame Forge result yet");
        private final JTextArea prettyArea = responseArea();
        private final JTextArea rawArea = responseArea();
        private final JTextArea hexArea = responseArea();
        private final JTabbedPane viewTabs = new JTabbedPane();
        private final Consumer<List<H2ConnectionState.ResponseSnapshot>> listener = this::setSnapshots;

        private String subscribedKey;
        private Map<Long, H2ConnectionState.ResponseSnapshot> snapshots = Map.of();
        private boolean changingSelection;
        private HttpResponse currentResponse;

        H2FramesResponseEditor() {
            streamSelector.setPreferredSize(new Dimension(95, streamSelector.getPreferredSize().height));
            streamSelector.setEnabled(false);
            streamSelector.addActionListener(e -> {
                if (!changingSelection) renderSelectedStream();
            });
            stateLabel.setFont(stateLabel.getFont().deriveFont(Font.BOLD));
            toolbar.add(new JLabel("H2 stream:"));
            toolbar.add(streamSelector);
            toolbar.add(stateLabel);
            JPanel north = new JPanel(new BorderLayout(2, 2));
            north.add(toolbar, BorderLayout.NORTH);
            JLabel sourceNote = new JLabel("H2 Frame Forge direct-socket result; Burp's built-in Response remains unchanged.");
            sourceNote.setForeground(UIManager.getColor("Label.disabledForeground"));
            sourceNote.setBorder(BorderFactory.createEmptyBorder(0, 7, 3, 4));
            north.add(sourceNote, BorderLayout.SOUTH);
            root.add(north, BorderLayout.NORTH);
            viewTabs.addTab("Pretty", new JScrollPane(prettyArea));
            viewTabs.addTab("Raw", new JScrollPane(rawArea));
            viewTabs.addTab("Hex", new JScrollPane(hexArea));
            root.add(viewTabs, BorderLayout.CENTER);
            setEditorMessage("No H2 Frame Forge result is stored for this request.\n"
                    + "Open the HTTP/2 Frames request tab and click Send frames.");
        }

        @Override
        public String caption() {
            return "H2 Response";
        }

        @Override
        public Component uiComponent() {
            return root;
        }

        @Override
        public HttpResponse getResponse() {
            return currentResponse;
        }

        @Override
        public Selection selectedData() {
            // The custom Pretty/Raw/Hex views are read-only Swing text areas.
            return null;
        }

        @Override
        public boolean isModified() {
            return false;
        }

        @Override
        public boolean isEnabledFor(HttpRequestResponse requestResponse) {
            return requestResponse != null && isHttp2Request(requestResponse.request());
        }

        @Override
        public void setRequestResponse(HttpRequestResponse requestResponse) {
            if (subscribedKey != null) responseStore.unsubscribe(subscribedKey, listener);
            subscribedKey = requestResponse == null || requestResponse.request() == null
                    ? null : H2ResponseStore.requestKey(requestResponse.request());
            if (subscribedKey == null || subscribedKey.isBlank()) {
                setSnapshots(List.of());
            } else {
                responseStore.subscribe(subscribedKey, listener);
            }
        }

        private void setSnapshots(List<H2ConnectionState.ResponseSnapshot> values) {
            Runnable update = () -> {
                Long selected = (Long) streamSelector.getSelectedItem();
                Map<Long, H2ConnectionState.ResponseSnapshot> next = new java.util.TreeMap<>();
                if (values != null) {
                    for (H2ConnectionState.ResponseSnapshot snapshot : values)
                        next.put(snapshot.streamId, snapshot);
                }
                snapshots = Map.copyOf(next);
                changingSelection = true;
                streamSelector.removeAllItems();
                for (Long streamId : next.keySet()) streamSelector.addItem(streamId);
                if (selected != null && next.containsKey(selected))
                    streamSelector.setSelectedItem(selected);
                else if (streamSelector.getItemCount() > 0)
                    streamSelector.setSelectedIndex(0);
                changingSelection = false;
                streamSelector.setEnabled(streamSelector.getItemCount() > 0);
                renderSelectedStream();
            };
            if (SwingUtilities.isEventDispatchThread()) update.run();
            else SwingUtilities.invokeLater(update);
        }

        private void renderSelectedStream() {
            Long streamId = (Long) streamSelector.getSelectedItem();
            H2ConnectionState.ResponseSnapshot snapshot = streamId == null ? null : snapshots.get(streamId);
            if (snapshot == null) {
                stateLabel.setText("No H2 result for this request");
                setEditorMessage("No H2 Frame Forge result is stored for this request.\n"
                        + "Use the HTTP/2 Frames tab to craft and send a frame sequence.");
                return;
            }
            String status = headerValue(snapshot, ":status");
            if (snapshot.reset) {
                stateLabel.setText("Stream " + streamId + " reset · " + snapshot.resetName
                        + " (" + snapshot.resetCode + ")");
            } else if (snapshot.remoteEnded) {
                stateLabel.setText("Stream " + streamId + " complete"
                        + (status == null ? "" : " · HTTP/2 " + status));
            } else {
                stateLabel.setText("Stream " + streamId + " partial"
                        + (status == null ? "" : " · HTTP/2 " + status));
            }

            String head = buildDecodedHead(snapshot);
            byte[] body = snapshot.body;
            String contentEncoding = headerValues(snapshot, "content-encoding");
            boolean responseBodyComplete = snapshot.remoteEnded && !snapshot.reset && !snapshot.bodyTruncated;
            H2ContentDecoder.Result decodedBody = H2ContentDecoder.decode(body, contentEncoding, responseBodyComplete);
            byte[] displayBody = decodedBody.body;
            StringBuilder pretty = new StringBuilder();
            pretty.append("Decoded HTTP/2 response · stream ").append(snapshot.streamId).append("\n\n");
            pretty.append(head.replace("\r\n", "\n"));
            pretty.append("\n");
            if (body.length == 0) {
                if (snapshot.reset && status == null) {
                    pretty.append("No HTTP response headers or body were received. The peer reset this stream with ")
                            .append(snapshot.resetName).append(" (").append(snapshot.resetCode).append(").\n");
                } else {
                    pretty.append("No response body bytes captured.\n");
                }
            } else if (decodedBody.pending) {
                pretty.append("[Compressed response body is incomplete]\n\n")
                        .append("Captured ").append(body.length).append(" compressed byte(s). Decompression is deferred until END_STREAM.\n")
                        .append(snapshot.bodyTruncated
                                ? "The response capture limit was reached; the complete compressed body is not available.\n"
                                : snapshot.reset
                                ? "The peer reset this stream before the compressed body was complete.\n"
                                : "The stream is still open or the connection read timed out. Increase the response timeout or allow the stream to finish.\n")
                        .append("The original bytes remain available in Raw and Hex views.\n");
            } else if (!decodedBody.successful()) {
                pretty.append("[Response body was not decoded]\n\n")
                        .append(decodedBody.error).append("\n")
                        .append("The original body bytes are preserved in Raw and Hex views.\n");
            } else if (isTextContent(headerValue(snapshot, "content-type")) || looksLikeText(displayBody)) {
                java.nio.charset.Charset charset = responseCharset(headerValue(snapshot, "content-type"));
                int shown = Math.min(displayBody.length, 2 * 1024 * 1024);
                String bodyText = new String(displayBody, 0, shown, charset);
                pretty.append(H2BodyFormatter.pretty(bodyText, headerValue(snapshot, "content-type")));
                if (decodedBody.decoded)
                    pretty.append("\n\n[Decoded Content-Encoding: ").append(decodedBody.encodings).append("]");
                if (shown < displayBody.length) pretty.append("\n\n[display truncated; captured bytes remain available in Hex]");
            } else {
                pretty.append("Binary response body (").append(displayBody.length)
                        .append(" decoded/captured bytes). Select Hex to inspect the original payload.\n");
            }
            if (!snapshot.decodeError.isEmpty())
                pretty.append("\n[HPACK decode error] ").append(snapshot.decodeError).append("\n");
            if (snapshot.bodyTruncated)
                pretty.append("\n[Capture limit reached; response body is partial.]\n");
            if (decodedBody.pending)
                pretty.append("\n[Content decoding deferred until the response stream is complete.]\n");
            prettyArea.setText(pretty.toString());
            prettyArea.setCaretPosition(0);

            // Raw and Hex intentionally preserve the exact DATA bytes received on the wire.
            String raw = head + "\r\n" + new String(body, StandardCharsets.ISO_8859_1);
            rawArea.setText(raw);
            rawArea.setCaretPosition(0);
            hexArea.setText(hexDump(body, 8 * 1024 * 1024));
            hexArea.setCaretPosition(0);
            currentResponse = buildBurpResponse(snapshot, head, body);
        }

        private void setEditorMessage(String message) {
            String head = "HTTP/2 599\r\ncontent-type: text/plain; charset=utf-8\r\n"
                    + "x-h2-frame-forge-result: informational\r\n";
            prettyArea.setText(head.replace("\r\n", "\n") + "\n" + message);
            rawArea.setText(head + "\r\n" + message);
            hexArea.setText("<no response body>");
            currentResponse = HttpResponse.httpResponse(ByteArray.byteArray(
                    (head + "\r\n" + message).getBytes(StandardCharsets.UTF_8)));
        }

        private String buildDecodedHead(H2ConnectionState.ResponseSnapshot snapshot) {
            String status = headerValue(snapshot, ":status");
            StringBuilder head = new StringBuilder("HTTP/2 ")
                    .append(status != null && status.matches("[1-5][0-9][0-9]") ? status : "599")
                    .append("\r\n");
            for (HpackDecoder.HeaderField field : snapshot.headers) {
                String name = HpackDecoder.display(field.name).toLowerCase(java.util.Locale.ROOT);
                if (name.isEmpty() || name.startsWith(":") || HOP_BY_HOP.contains(name)) continue;
                String value = HpackDecoder.display(field.value).replace("\r", "\\r").replace("\n", "\\n");
                head.append(name).append(": ").append(value).append("\r\n");
            }
            head.append("x-h2-frame-forge-stream-id: ").append(snapshot.streamId).append("\r\n");
            if (status == null || !status.matches("[1-5][0-9][0-9]"))
                head.append("x-h2-frame-forge-result: no-http-status\r\n");
            if (snapshot.reset) {
                head.append("x-h2-frame-forge-stream-state: reset\r\n")
                        .append("x-h2-frame-forge-reset: ").append(snapshot.resetName)
                        .append(" (").append(snapshot.resetCode).append(")\r\n");
            } else {
                head.append("x-h2-frame-forge-stream-state: ")
                        .append(snapshot.remoteEnded ? "complete" : "partial").append("\r\n");
            }
            if (snapshot.bodyTruncated) head.append("x-h2-frame-forge-body-truncated: true\r\n");
            if (!snapshot.decodeError.isEmpty())
                head.append("x-h2-frame-forge-hpack-error: ")
                        .append(snapshot.decodeError.replace("\r", " ").replace("\n", " ")).append("\r\n");
            return head.toString();
        }

        private HttpResponse buildBurpResponse(H2ConnectionState.ResponseSnapshot snapshot,
                                               String head, byte[] body) {
            byte[] bodyForView = body;
            if (headerValue(snapshot, ":status") == null && body.length == 0 && snapshot.reset) {
                bodyForView = ("No HTTP response headers were received. The peer reset this stream with "
                        + snapshot.resetName + " (" + snapshot.resetCode + ").\n")
                        .getBytes(StandardCharsets.UTF_8);
            }
            try {
                ByteArrayOutputStream raw = new ByteArrayOutputStream(head.length() + bodyForView.length + 2);
                raw.write(head.getBytes(StandardCharsets.ISO_8859_1));
                raw.write("\r\n".getBytes(StandardCharsets.ISO_8859_1));
                raw.write(bodyForView);
                return HttpResponse.httpResponse(ByteArray.byteArray(raw.toByteArray()));
            } catch (IOException impossibleForMemoryStream) {
                throw new IllegalStateException("Could not build the Burp response model", impossibleForMemoryStream);
            }
        }

        private String headerValue(H2ConnectionState.ResponseSnapshot snapshot, String name) {
            for (int i = snapshot.headers.size() - 1; i >= 0; i--) {
                HpackDecoder.HeaderField field = snapshot.headers.get(i);
                if (name.equalsIgnoreCase(HpackDecoder.display(field.name)))
                    return HpackDecoder.display(field.value);
            }
            return null;
        }

        private String headerValues(H2ConnectionState.ResponseSnapshot snapshot, String name) {
            List<String> values = new ArrayList<>();
            for (HpackDecoder.HeaderField field : snapshot.headers) {
                if (name.equalsIgnoreCase(HpackDecoder.display(field.name)))
                    values.add(HpackDecoder.display(field.value));
            }
            return String.join(", ", values);
        }

        private boolean isTextContent(String contentType) {
            if (contentType == null) return false;
            String value = contentType.toLowerCase(java.util.Locale.ROOT);
            return value.startsWith("text/") || value.contains("json") || value.contains("xml")
                    || value.contains("javascript") || value.contains("x-www-form-urlencoded")
                    || value.contains("graphql") || value.contains("svg");
        }

        private java.nio.charset.Charset responseCharset(String contentType) {
            if (contentType != null) {
                java.util.regex.Matcher matcher = java.util.regex.Pattern
                        .compile("(?i)charset\\s*=\\s*[\\\"']?([^;\\\"'\\s]+)").matcher(contentType);
                if (matcher.find()) {
                    try { return java.nio.charset.Charset.forName(matcher.group(1)); }
                    catch (Exception ignored) {}
                }
            }
            return StandardCharsets.UTF_8;
        }

        private boolean looksLikeText(byte[] body) {
            if (body.length == 0) return true;
            int sample = Math.min(body.length, 4096);
            int controls = 0;
            for (int i = 0; i < sample; i++) {
                int b = body[i] & 0xff;
                if ((b < 0x20 && b != 9 && b != 10 && b != 13) || b == 0) controls++;
            }
            return controls < Math.max(2, sample / 50);
        }

        private String hexDump(byte[] bytes, int maxBytes) {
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
                out.append(" | ");
                for (int i = 0; i < row; i++) {
                    int b = bytes[offset + i] & 0xff;
                    out.append(b >= 32 && b <= 126 ? (char) b : '.');
                }
                out.append(" |\n");
            }
            if (length < bytes.length)
                out.append("\n[hex display limited to ").append(length).append(" of ")
                        .append(bytes.length).append(" captured bytes]");
            return out.toString();
        }

        private JTextArea responseArea() {
            JTextArea area = new JTextArea();
            area.setEditable(false);
            area.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
            area.setTabSize(4);
            area.setLineWrap(false);
            return area;
        }
    }

    private static boolean isHttp2Request(HttpRequest request) {
        if (request == null) return false;
        try {
            String firstLine = (request.method() + " " + request.path() + " " + request.httpVersion()).trim();
            return firstLine.toUpperCase(java.util.Locale.ROOT).endsWith("HTTP/2");
        } catch (Exception e) {
            return false;
        }
    }

    // =====================================================================
    //  Context menu -> push into the standalone suite tab (optional)
    // =====================================================================
    private class MenuProvider implements ContextMenuItemsProvider {
        @Override
        public List<Component> provideMenuItems(ContextMenuEvent event) {
            JMenuItem item = new JMenuItem("Load request into H2 Frame Forge");
            item.addActionListener(e -> {
                HttpRequest req = null;
                if (event.messageEditorRequestResponse().isPresent()) {
                    req = event.messageEditorRequestResponse().get().requestResponse().request();
                } else if (!event.selectedRequestResponses().isEmpty()) {
                    req = event.selectedRequestResponses().get(0).request();
                }
                if (req != null && suitePanel != null) {
                    suitePanel.loadFromRequest(req);
                }
            });
            List<Component> items = new ArrayList<>();
            items.add(item);
            return items;
        }
    }
}
