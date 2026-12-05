package h2forge;

import java.nio.charset.StandardCharsets;
import java.awt.Component;
import java.io.IOException;
import java.io.ByteArrayOutputStream;
import java.util.zip.GZIPOutputStream;
import java.util.zip.DeflaterOutputStream;
import java.util.zip.Deflater;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;
import java.util.concurrent.atomic.AtomicInteger;
import java.lang.reflect.Field;
import java.lang.reflect.Proxy;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.message.requests.HttpRequest;

/** Lightweight regression checks; run with ./test.sh. */
public final class SelfTest {
    private static int assertions;

    public static void main(String[] args) {
        testHpackHuffmanAndDynamicTable();
        testRequestHeaderPrefillSanitization();
        testContentEncodingDecoding();
        testPrettyJsonFormatting();
        testPrettyContentTypeFormatting();
        testAdvancedSettingsThreeColumnLayout();
        testFrameSequenceVerticalScrollAndWrapping();
        testPartialGzipIsDeferredUntilStreamCompletion();
        testWindowUpdateFrameBuilder();
        testPingTrackingAndProbeDetection();
        testPingProbeEndsAfterAcknowledgment();
        testAutomaticStreamIds();
        testFuzzVariants();
        testConnectionStateAndHeaderDecoding();
        testResponseSnapshotsAndDataReassembly();
        testResetStreamSnapshot();
        testResponseViewerConstruction();
        testSideBySideResultLayout();
        testSniFieldIsVisibleInMainConnectionArea();
        testResponseStoreRequestIsolationAndSubscription();
        testEndToEndResponseDelivery();
        testLargeCompressedResponseUsesWindowUpdates();
        System.out.println("[+] SelfTest passed (" + assertions + " assertions)");
    }

    private static void testHpackHuffmanAndDynamicTable() {
        HpackDecoder decoder = new HpackDecoder();
        List<HpackDecoder.HeaderField> first = decoder.decode(hex(
                "885f8b1d75d0620d263d4c7441ea4085f2b24a84ff849cb4507f"));
        check(first.size() == 3, "first HPACK block should contain three fields");
        check(first.get(0).toString().equals(":status: 200"), "status header should decode");
        check(first.get(1).toString().equals("content-type: application/json"), "Huffman string should decode");
        check(first.get(2).toString().equals("x-test: hello"), "literal header should decode");
        List<HpackDecoder.HeaderField> second = decoder.decode(hex("89be"));
        check(second.size() == 2, "second HPACK block should contain two fields");
        check(second.get(1).toString().equals("x-test: hello"), "dynamic table index should persist across blocks");

        HpackDecoder resized = new HpackDecoder();
        resized.decode(hex("885f8b1d75d0620d263d4c7441ea4085f2b24a84ff849cb4507f"));
        resized.decode(hex("2088")); // Set dynamic table capacity to zero, then use static :status 200.
        boolean evicted = false;
        try { resized.decode(hex("be")); } catch (IllegalArgumentException expected) { evicted = true; }
        check(evicted, "table size update to zero should evict dynamic entries");
    }

    private static void testRequestHeaderPrefillSanitization() {
        List<String[]> original = List.of(
                new String[]{":method", "GET"},
                new String[]{":path", "/watch?v=test"},
                new String[]{":scheme", "https"},
                new String[]{":authority", "www.youtube.com"},
                new String[]{"host", "www.youtube.com"},
                new String[]{"user-agent", "H2 Frame Forge test"},
                new String[]{"accept", "*/*"},
                new String[]{"connection", "keep-alive"},
                new String[]{"te", "trailers"},
                new String[]{"te", "gzip"});
        String authority = H2Engine.selectRequestAuthority("142.251.142.14", original);
        check(authority.equals("www.youtube.com"),
                "request prefill should preserve original :authority instead of resolved target IP");
        check(H2Engine.hostFromAuthority("www.youtube.com:8443").equals("www.youtube.com"),
                "authority host extraction should remove an explicit port");
        check(H2Engine.hostFromAuthority("[2001:db8::1]:443").equals("2001:db8::1"),
                "authority host extraction should support bracketed IPv6");

        List<String[]> fields = H2Engine.buildRequestHeaderFields("GET", "/watch?v=test",
                "https", "142.251.142.14", original);
        List<HpackDecoder.HeaderField> decoded = new HpackDecoder().decode(H2Engine.hpackEncode(fields));
        for (String pseudo : List.of(":method", ":scheme", ":authority", ":path")) {
            long count = decoded.stream().filter(h -> h.name.equals(pseudo)).count();
            check(count == 1, "generated request must contain exactly one " + pseudo);
        }
        check(decoded.stream().anyMatch(h -> h.name.equals(":authority") && h.value.equals("www.youtube.com")),
                "generated :authority must retain original host name");
        check(decoded.stream().noneMatch(h -> h.name.equals("host") || h.name.equals("connection")),
                "HTTP/1-only Host and connection headers must not be copied into HTTP/2");
        check(decoded.stream().anyMatch(h -> h.name.equals("te") && h.value.equals("trailers")),
                "the permitted TE: trailers field should be preserved");
        check(decoded.stream().noneMatch(h -> h.name.equals("te") && h.value.equals("gzip")),
                "invalid HTTP/2 TE values should be omitted");

        List<String[]> filtered = H2Engine.withoutBrotliAcceptEncoding(List.of(
                new String[]{"accept-encoding", "gzip, deflate, br"},
                new String[]{"user-agent", "test"}));
        check(filtered.stream().anyMatch(h -> h[0].equalsIgnoreCase("accept-encoding")
                        && h[1].equals("gzip, deflate")),
                "Brotli preference should remove br while preserving gzip and deflate");
        check(filtered.stream().anyMatch(h -> h[0].equalsIgnoreCase("user-agent")),
                "Brotli preference should preserve unrelated headers");
    }

    private static void testContentEncodingDecoding() {
        byte[] source = "HTTP/2 compressed response body: {\"ok\":true}".getBytes(StandardCharsets.UTF_8);
        try {
            ByteArrayOutputStream gzipBytes = new ByteArrayOutputStream();
            try (GZIPOutputStream gzip = new GZIPOutputStream(gzipBytes)) { gzip.write(source); }
            H2ContentDecoder.Result gzip = H2ContentDecoder.decode(gzipBytes.toByteArray(), "gzip");
            check(gzip.successful() && gzip.decoded, "gzip response body should decode successfully");
            check(Arrays.equals(source, gzip.body), "gzip decoding should reproduce the original body");

            ByteArrayOutputStream deflateBytes = new ByteArrayOutputStream();
            try (DeflaterOutputStream deflate = new DeflaterOutputStream(deflateBytes)) { deflate.write(source); }
            H2ContentDecoder.Result deflate = H2ContentDecoder.decode(deflateBytes.toByteArray(), "deflate");
            check(deflate.successful() && Arrays.equals(source, deflate.body),
                    "zlib-wrapped deflate response body should decode successfully");

            ByteArrayOutputStream rawDeflateBytes = new ByteArrayOutputStream();
            try (DeflaterOutputStream rawDeflater = new DeflaterOutputStream(rawDeflateBytes, new Deflater(Deflater.DEFAULT_COMPRESSION, true))) {
                rawDeflater.write(source);
            }
            H2ContentDecoder.Result rawDeflate = H2ContentDecoder.decode(rawDeflateBytes.toByteArray(), "deflate");
            check(rawDeflate.successful() && Arrays.equals(source, rawDeflate.body),
                    "raw deflate response body should decode using compatibility fallback");

            H2ContentDecoder.Result unsupported = H2ContentDecoder.decode(new byte[]{1, 2, 3}, "br");
            check(!unsupported.successful() && Arrays.equals(unsupported.body, new byte[]{1, 2, 3}),
                    "unsupported Brotli should preserve original bytes and report a clear message");

            H2ContentDecoder.Result oversized = H2ContentDecoder.decode(gzipBytes.toByteArray(), "gzip", 8);
            check(!oversized.successful(), "decompression output should be capped by the configured safety limit");
        } catch (IOException e) {
            throw new AssertionError("compression test setup failed", e);
        }
    }


    private static void testPrettyJsonFormatting() {
        String compact = "{\"name\":\"frame-forge\",\"items\":[1,true,{\"ok\":false}]}";
        String pretty = H2BodyFormatter.prettyJson(compact);
        check(pretty.contains("\n  \"name\": \"frame-forge\""),
                "Pretty response view should indent JSON object properties");
        check(pretty.contains("\n    {\n      \"ok\": false\n    }"),
                "Pretty response view should indent nested objects and arrays");
        String invalid = "{not valid json}";
        check(H2BodyFormatter.prettyJson(invalid).equals(invalid),
                "invalid JSON should remain unchanged in the Pretty response view");
        check(H2BodyFormatter.prettyJson("[1,2]").equals("[\n  1,\n  2\n]"),
                "Pretty response view should format JSON arrays");
    }

    private static void testPrettyContentTypeFormatting() {
        String json = H2BodyFormatter.pretty("{\"ok\":true,\"items\":[1,2]}", "application/json; charset=utf-8");
        check(json.contains("\n  \"ok\": true"),
                "Pretty should format JSON response bodies even when Content-Type includes parameters");

        String xml = H2BodyFormatter.pretty("<root><child>value</child></root>", "application/xml");
        check(xml.contains("\n") && xml.contains("<child>value</child>"),
                "Pretty should indent valid XML response bodies");

        String html = H2BodyFormatter.pretty("<!doctype html><html><body><h1>Hello</h1></body></html>", "text/html");
        check(html.contains("<!doctype html>\n<html>") && html.contains("\n      Hello"),
                "Pretty should separate and indent HTML tags and text nodes");

        String css = H2BodyFormatter.pretty("body{color:red;margin:0}", "text/css");
        check(css.contains("body {") && css.contains("color: red;") && css.contains("margin: 0;"),
                "Pretty should format CSS declarations and blocks");
        String pseudoCss = H2BodyFormatter.pretty("a:hover{color:red}", "text/css");
        check(pseudoCss.contains("a:hover {") && !pseudoCss.contains("a: hover"),
                "CSS formatting should preserve pseudo-class selectors");

        String form = H2BodyFormatter.pretty("user=alice&role=admin", "application/x-www-form-urlencoded");
        check(form.equals("user=alice\nrole=admin"),
                "Pretty should put URL-encoded form fields on separate lines");

        String invalidJson = "{not-json}";
        check(H2BodyFormatter.pretty(invalidJson, "application/json").equals(invalidJson),
                "Pretty should preserve invalid JSON unchanged");
    }

    private static void testAdvancedSettingsThreeColumnLayout() {
        System.setProperty("java.awt.headless", "true");
        try {
            ForgePanel panel = new ForgePanel();
            Field advancedRef = ForgePanel.class.getDeclaredField("advancedPanel");
            Field avoidBrotliRef = ForgePanel.class.getDeclaredField("avoidBrotliBox");
            advancedRef.setAccessible(true);
            avoidBrotliRef.setAccessible(true);
            javax.swing.JPanel advanced = (javax.swing.JPanel) advancedRef.get(panel);
            java.awt.LayoutManager layout = advanced.getLayout();
            check(layout instanceof java.awt.GridLayout,
                    "advanced options should use a compact invisible grid layout");
            java.awt.GridLayout grid = (java.awt.GridLayout) layout;
            check(grid.getColumns() == 3,
                    "advanced connection settings should display three options per horizontal row");
            check(advanced.getComponentCount() == 8,
                    "all eight advanced options should be arranged in the grid");
            javax.swing.JCheckBox avoidBrotli = (javax.swing.JCheckBox) avoidBrotliRef.get(panel);
            check(javax.swing.SwingUtilities.isDescendingFrom(avoidBrotli, advanced),
                    "compression preference should be inside Advanced connection settings");
        } catch (Exception e) {
            throw new AssertionError("advanced settings layout test failed", e);
        }
    }

    private static void testFrameSequenceVerticalScrollAndWrapping() {
        System.setProperty("java.awt.headless", "true");
        try {
            ForgePanel panel = new ForgePanel();
            Field framesRef = ForgePanel.class.getDeclaredField("framesArea");
            framesRef.setAccessible(true);
            javax.swing.JTextArea frames = (javax.swing.JTextArea) framesRef.get(panel);
            check(frames.getLineWrap(), "frame sequence editor should wrap long directives to fit its width");
            java.awt.Container parent = frames.getParent();
            while (parent != null && !(parent instanceof javax.swing.JScrollPane)) parent = parent.getParent();
            check(parent instanceof javax.swing.JScrollPane,
                    "frame sequence editor should be inside a scroll pane");
            javax.swing.JScrollPane scroll = (javax.swing.JScrollPane) parent;
            check(scroll.getVerticalScrollBarPolicy() == javax.swing.JScrollPane.VERTICAL_SCROLLBAR_AS_NEEDED,
                    "frame sequence should scroll vertically as needed");
            check(scroll.getHorizontalScrollBarPolicy() == javax.swing.JScrollPane.HORIZONTAL_SCROLLBAR_NEVER,
                    "frame sequence should not require horizontal scrolling");

            Field responseBodyRef = ForgePanel.class.getDeclaredField("responseBodyArea");
            responseBodyRef.setAccessible(true);
            javax.swing.JTextArea prettyArea = (javax.swing.JTextArea) responseBodyRef.get(panel);
            java.awt.Container p = prettyArea.getParent();
            while (p != null && !(p instanceof javax.swing.JTabbedPane)) p = p.getParent();
            check(p instanceof javax.swing.JTabbedPane, "response body should be displayed in a tabbed viewer");
            javax.swing.JTabbedPane tabs = (javax.swing.JTabbedPane) p;
            check(tabs.indexOfTab("Pretty") >= 0, "response body viewer should have a Pretty tab");
            check(tabs.indexOfTab("Raw") >= 0 && tabs.indexOfTab("Hex") >= 0,
                    "response body viewer should retain Raw and Hex tabs");
        } catch (Exception e) {
            throw new AssertionError("frame sequence scroll/wrap or Pretty response UI test failed", e);
        }
    }

    private static void testPartialGzipIsDeferredUntilStreamCompletion() {
        byte[] source = "a response that arrives in multiple HTTP/2 DATA frames".getBytes(StandardCharsets.UTF_8);
        try {
            ByteArrayOutputStream compressedBytes = new ByteArrayOutputStream();
            try (GZIPOutputStream gzip = new GZIPOutputStream(compressedBytes)) { gzip.write(source); }
            byte[] complete = compressedBytes.toByteArray();
            byte[] partial = Arrays.copyOf(complete, complete.length - 4);

            H2ContentDecoder.Result inFlight = H2ContentDecoder.decode(partial, "gzip", false);
            check(inFlight.pending && inFlight.successful() && !inFlight.decoded,
                    "partial gzip body should be marked pending rather than reported as a decode failure");
            check(Arrays.equals(partial, inFlight.body),
                    "pending gzip result should preserve captured bytes unchanged");

            H2ContentDecoder.Result completed = H2ContentDecoder.decode(complete, "gzip", true);
            check(completed.successful() && completed.decoded && Arrays.equals(source, completed.body),
                    "complete gzip response should decode after END_STREAM");

            H2ContentDecoder.Result actuallyTruncated = H2ContentDecoder.decode(partial, "gzip", true);
            check(!actuallyTruncated.successful() && actuallyTruncated.error.contains("gzip"),
                    "a truncated gzip stream should still report an error once END_STREAM confirms completion");
        } catch (IOException e) {
            throw new AssertionError("could not create gzip regression fixture", e);
        }
    }

    private static void testWindowUpdateFrameBuilder() {
        byte[] connection = H2Engine.buildWindowUpdateFrame(0, 0x1234);
        check((connection[3] & 0xff) == 8 && (connection[4] & 0xff) == 0,
                "WINDOW_UPDATE builder should use frame type 8 and zero flags");
        check((connection[8] & 0xff) == 0 && (connection[11] & 0xff) == 0x12
                        && (connection[12] & 0xff) == 0x34,
                "WINDOW_UPDATE should encode the 31-bit increment in network byte order");
        byte[] stream = H2Engine.buildWindowUpdateFrame(3, 16384);
        check((stream[8] & 0xff) == 3 && (stream[11] & 0xff) == 0x40,
                "stream WINDOW_UPDATE should preserve its stream ID and increment");
        boolean rejectsZero = false;
        try { H2Engine.buildWindowUpdateFrame(0, 0); }
        catch (IllegalArgumentException expected) { rejectsZero = true; }
        check(rejectsZero, "WINDOW_UPDATE builder should reject an increment of zero");
    }

    private static void testPingTrackingAndProbeDetection() {
        byte[] payload = hex("1122334455667788");
        byte[] ping = H2Engine.buildFrame(H2Engine.TYPES.get("PING"), 0, 0, payload, null);
        H2PingTracker tracker = new H2PingTracker();
        check(tracker.recordOutgoingFrames(ping, 1_000_000_000L) == 1,
                "valid outgoing client PING should be registered as a probe");
        check(H2PingTracker.isPingOnlyProbe(List.of(ping)),
                "PING-only sequence should be recognized as a probe without an HTTP response stream");
        byte[] ack = H2Engine.buildFrame(H2Engine.TYPES.get("PING"), 0x1, 0, payload, null);
        List<String> trace = new ArrayList<>();
        check(tracker.observeIncomingFrame(ack, 0, ack.length, 1_012_500_000L, trace::add),
                "matching PING ACK should be associated with the pending probe");
        check(tracker.allAcknowledged() && tracker.acknowledgedCount() == 1 && tracker.pendingCount() == 0,
                "matching ACK should clear the outstanding probe");
        check(trace.stream().anyMatch(line -> line.contains("RTT=12.500 ms")),
                "PING ACK trace should report the measured round-trip time");
        List<String> summary = new ArrayList<>();
        tracker.reportSummary(1_020_000_000L, summary::add);
        check(summary.stream().anyMatch(line -> line.contains("RTT min/avg/max=12.500/12.500/12.500 ms")),
                "PING summary should report min, average, and max RTT");

        byte[] unmatched = H2Engine.buildFrame(H2Engine.TYPES.get("PING"), 0x1, 0,
                hex("0102030405060708"), null);
        check(!tracker.observeIncomingFrame(unmatched, 0, unmatched.length, 1_030_000_000L, trace::add),
                "PING ACK with an unknown payload should not be matched to the probe");
        check(trace.stream().anyMatch(line -> line.contains("unmatched ACK received")),
                "unmatched PING ACK should be reported explicitly");

        byte[] requestHeaders = H2Engine.buildFrame(H2Engine.TYPES.get("HEADERS"), 0x5, 1,
                new byte[0], null);
        check(!H2PingTracker.isPingOnlyProbe(List.of(ping, requestHeaders)),
                "PING mixed with an HTTP request stream must not terminate after PING ACK");
        byte[] pingAck = H2Engine.buildFrame(H2Engine.TYPES.get("PING"), 0x1, 0, payload, null);
        check(!H2PingTracker.isPingOnlyProbe(List.of(pingAck)),
                "an outgoing PING ACK must not be counted as a client probe");
    }

    private static void testPingProbeEndsAfterAcknowledgment() {
        byte[] payload = hex("1122334455667788");
        byte[] clientPing = H2Engine.buildFrame(H2Engine.TYPES.get("PING"), 0, 0, payload, null);
        byte[] peerSettings = H2Engine.buildFrame(H2Engine.TYPES.get("SETTINGS"), 0, 0, new byte[0], null);
        byte[] peerPingAck = H2Engine.buildFrame(H2Engine.TYPES.get("PING"), 0x1, 0, payload, null);
        int expectedClientBytes = H2Engine.PREFACE.length + 9 + clientPing.length;
        AtomicReference<Throwable> serverFailure = new AtomicReference<>();
        try (ServerSocket server = new ServerSocket(0, 1, java.net.InetAddress.getLoopbackAddress())) {
            Thread peer = new Thread(() -> {
                try (Socket client = server.accept()) {
                    client.setSoTimeout(3000);
                    byte[] sent = client.getInputStream().readNBytes(expectedClientBytes);
                    if (sent.length != expectedClientBytes)
                        throw new IOException("client did not send preface, SETTINGS, and PING");
                    int pingOffset = H2Engine.PREFACE.length + 9;
                    if ((sent[pingOffset + 3] & 0xff) != H2Engine.TYPES.get("PING"))
                        throw new IOException("expected an outgoing PING frame");
                    client.getOutputStream().write(peerSettings);
                    client.getOutputStream().write(peerPingAck);
                    client.getOutputStream().flush();
                    byte[] settingsAck = client.getInputStream().readNBytes(9);
                    if (settingsAck.length != 9 || (settingsAck[3] & 0xff) != H2Engine.TYPES.get("SETTINGS")
                            || (settingsAck[4] & 0x1) == 0)
                        throw new IOException("client did not automatically acknowledge peer SETTINGS");
                } catch (Throwable t) {
                    serverFailure.set(t);
                }
            }, "h2-frame-forge-ping-peer");
            peer.setDaemon(true);
            peer.start();

            List<String> trace = new ArrayList<>();
            H2Engine.run("127.0.0.1", "127.0.0.1", server.getLocalPort(), false, false,
                    true, true, 2500, List.of(clientPing), trace::add, ignored -> {}, false);
            peer.join(3500);
            if (serverFailure.get() != null)
                throw new AssertionError("PING mock peer failed", serverFailure.get());
            check(trace.stream().anyMatch(line -> line.startsWith("[ping] ACK received")
                            && line.contains("RTT=") && line.contains("1122334455667788")),
                    "end-to-end PING exchange should report ACK payload and RTT");
            check(trace.stream().anyMatch(line -> line.contains("probe completed; all 1 PING ACK(s) received")),
                    "PING-only sequence should report successful completion after its ACK");
            check(trace.stream().noneMatch(line -> line.contains("timed out waiting for additional HTTP/2 frames")),
                    "successful PING-only probe should not wait for or report a misleading read timeout");
            check(trace.stream().anyMatch(line -> line.contains("RTT min/avg/max=")),
                    "end-to-end PING output should include RTT summary statistics");
        } catch (Exception e) {
            throw new AssertionError("PING probe integration regression failed", e);
        }
    }

    private static void testAutomaticStreamIds() {
        List<String> lines = List.of(
                "BUILD/type=HEADERS/flags=END_HEADERS/payload=",
                "BUILD/type=DATA/flags=END_STREAM/payload=aa",
                "BUILD/type=HEADERS/flags=END_HEADERS/payload=",
                "BUILD/type=DATA/flags=END_STREAM/payload=bb");
        List<byte[]> frames = H2Engine.parseDirectives(lines, 1, true);
        check(stream(frames.get(0)) == 1, "first automatic HEADERS stream should be 1");
        check(stream(frames.get(1)) == 1, "DATA should inherit current stream");
        check(stream(frames.get(2)) == 3, "second automatic HEADERS stream should be 3");
        check(stream(frames.get(3)) == 3, "second DATA should inherit stream 3");

        List<byte[]> explicit = H2Engine.parseDirectives(
                List.of("BUILD/type=HEADERS/stream=AUTO/payload=",
                        "BUILD/type=DATA/stream=AUTO/payload=00"), 1, false);
        check(stream(explicit.get(0)) == 1 && stream(explicit.get(1)) == 1,
                "stream=AUTO should allocate and then inherit even when automatic mode is off");
    }

    private static void testFuzzVariants() {
        byte[] frame = H2Engine.buildFrame(1, 4, 1, new byte[]{(byte) 0x82}, null);
        check(H2Engine.fuzzVariants(frame, "flags").size() == 4, "flag fuzzing should make four variants");
        check(H2Engine.fuzzVariants(frame, "length").size() == 4, "length fuzzing should make four variants");
        check(H2Engine.fuzzVariants(frame, "stream id").size() == 4, "stream fuzzing should make four variants");
        check(H2Engine.fuzzVariants(frame, "type").size() == 3, "type fuzzing should make three variants");
        byte[] badLength = H2Engine.fuzzVariants(frame, "length").get(0);
        check((badLength[0] | badLength[1] | badLength[2]) == 0, "first length variant should declare zero bytes");
    }

    private static void testConnectionStateAndHeaderDecoding() {
        HpackDecoder encoderDecoder = new HpackDecoder();
        // RFC 7541 Appendix C.4 response block (Huffman-coded values).
        byte[] headerBlock = hex("885f8b1d75d0620d263d4c7441ea4085f2b24a84ff849cb4507f");
        int split = headerBlock.length / 2;
        byte[] firstFragment = Arrays.copyOfRange(headerBlock, 0, split);
        byte[] secondFragment = Arrays.copyOfRange(headerBlock, split, headerBlock.length);
        byte[] headers = H2Engine.buildFrame(1, 0x0, 1, firstFragment, null);
        byte[] continuation = H2Engine.buildFrame(9, 0x4, 1, secondFragment, null);
        H2ConnectionState state = new H2ConnectionState();
        List<String> trace = new ArrayList<>();
        state.observe(headers, 0, headers.length, encoderDecoder, trace::add);
        state.observe(continuation, 0, continuation.length, encoderDecoder, trace::add);
        check(trace.stream().anyMatch(x -> x.contains("content-type: application/json")),
                "connection state should print decoded header fields");
        check(state.summary().contains("remote-ended=0"), "HEADERS without END_STREAM should remain open");
    }


    private static void testResponseSnapshotsAndDataReassembly() {
        List<String[]> fields = List.of(
                new String[]{":status", "200"},
                new String[]{"content-type", "application/json; charset=utf-8"},
                new String[]{"x-test", "response"});
        byte[] headerBlock = H2Engine.hpackEncode(fields);
        byte[] headers = H2Engine.buildFrame(1, 0x4, 1, headerBlock, null);
        byte[] bodyOne = H2Engine.buildFrame(0, 0x0, 1, "{\"ok\":".getBytes(StandardCharsets.UTF_8), null);
        byte[] bodyTwo = H2Engine.buildFrame(0, 0x1, 1, "true}".getBytes(StandardCharsets.UTF_8), null);

        H2ConnectionState state = new H2ConnectionState();
        HpackDecoder decoder = new HpackDecoder();
        List<String> trace = new ArrayList<>();
        state.observe(headers, 0, headers.length, decoder, trace::add);
        state.observe(bodyOne, 0, bodyOne.length, decoder, trace::add);
        state.observe(bodyTwo, 0, bodyTwo.length, decoder, trace::add);

        List<H2ConnectionState.ResponseSnapshot> responses = state.snapshotResponses();
        check(responses.size() == 1, "one response stream should be exposed");
        H2ConnectionState.ResponseSnapshot response = responses.get(0);
        check(response.streamId == 1, "response snapshot should retain stream ID");
        check(response.headersSeen, "response snapshot should indicate decoded headers");
        check(response.headers.stream().anyMatch(h -> h.name.equals(":status") && h.value.equals("200")),
                "response snapshot should contain decoded status");
        check(new String(response.body, StandardCharsets.UTF_8).equals("{\"ok\":true}"),
                "DATA frames should be reassembled in order");
        check(response.totalBodyBytes == response.body.length, "captured and observed body lengths should match");
        check(response.remoteEnded, "END_STREAM on DATA should mark the response complete");

        byte[] paddedPayload = hex("0241420000"); // Pad Length=2, data='AB', two padding bytes.
        byte[] paddedData = H2Engine.buildFrame(0, 0x9, 3, paddedPayload, null);
        state.observe(paddedData, 0, paddedData.length, decoder, ignored -> {});
        H2ConnectionState.ResponseSnapshot padded = state.snapshotResponses().stream()
                .filter(r -> r.streamId == 3).findFirst().orElseThrow();
        check(new String(padded.body, StandardCharsets.UTF_8).equals("AB"),
                "padded DATA body should exclude pad length and padding bytes");
        check(padded.totalBodyBytes == 2, "padded DATA byte count should count only application data");
    }

    private static void testResetStreamSnapshot() {
        byte[] reset = H2Engine.buildFrame(3, 0, 1, hex("00000001"), null);
        H2ConnectionState state = new H2ConnectionState();
        state.observe(reset, 0, reset.length, new HpackDecoder(), ignored -> {});
        List<H2ConnectionState.ResponseSnapshot> responses = state.snapshotResponses();
        check(responses.size() == 1, "RST_STREAM should produce a visible stream result");
        H2ConnectionState.ResponseSnapshot response = responses.get(0);
        check(response.reset, "RST_STREAM result should be marked as reset");
        check(response.resetCode == 1 && response.resetName.equals("PROTOCOL_ERROR"),
                "RST_STREAM result should expose its error code and name");
        check(!response.headersSeen && response.body.length == 0,
                "reset before response headers should not invent an HTTP response");
    }


    private static void testResponseViewerConstruction() {
        System.setProperty("java.awt.headless", "true");
        try {
            javax.swing.SwingUtilities.invokeAndWait(ForgePanel::new);
            check(true, "response viewer Swing UI should construct in headless mode");
        } catch (Exception e) {
            throw new AssertionError("response viewer Swing UI construction failed", e);
        }
    }



    private static void testSideBySideResultLayout() {
        System.setProperty("java.awt.headless", "true");
        try {
            ForgePanel panel = new ForgePanel();
            java.lang.reflect.Method method = ForgePanel.class.getDeclaredMethod("buildWorkArea");
            method.setAccessible(true);
            javax.swing.JSplitPane split = (javax.swing.JSplitPane) method.invoke(panel);
            check(split.getOrientation() == javax.swing.JSplitPane.HORIZONTAL_SPLIT,
                    "frame editor and results should be split left-to-right");
            check(Math.abs(split.getResizeWeight() - 0.42) < 0.001,
                    "the left controls/editor column should have a compact width while results use the larger right pane");
            Field hostRef = ForgePanel.class.getDeclaredField("hostField");
            Field framesRef = ForgePanel.class.getDeclaredField("framesArea");
            Field responseTabsRef = ForgePanel.class.getDeclaredField("resultTabs");
            hostRef.setAccessible(true);
            framesRef.setAccessible(true);
            responseTabsRef.setAccessible(true);
            Component left = split.getLeftComponent();
            Component right = split.getRightComponent();
            check(javax.swing.SwingUtilities.isDescendingFrom((Component) hostRef.get(panel), left),
                    "target/connection controls must be inside the left column");
            check(javax.swing.SwingUtilities.isDescendingFrom((Component) framesRef.get(panel), left),
                    "frame sequence editor must be inside the left column");
            check(javax.swing.SwingUtilities.isDescendingFrom((Component) responseTabsRef.get(panel), right),
                    "results tabs must occupy the right column only");
            check(!javax.swing.SwingUtilities.isDescendingFrom((Component) hostRef.get(panel), right),
                    "connection controls must not consume space in the results column");
            Field avoidBrotliRef = ForgePanel.class.getDeclaredField("avoidBrotliBox");
            avoidBrotliRef.setAccessible(true);
            javax.swing.JCheckBox avoidBrotli = (javax.swing.JCheckBox) avoidBrotliRef.get(panel);
            check(avoidBrotli.isSelected(),
                    "gzip/deflate preference should be enabled by default so generated requests avoid Brotli");
            Field autoWindowRef = ForgePanel.class.getDeclaredField("autoWindowUpdateBox");
            autoWindowRef.setAccessible(true);
            javax.swing.JCheckBox autoWindow = (javax.swing.JCheckBox) autoWindowRef.get(panel);
            check(autoWindow.isSelected(),
                    "automatic receive-side WINDOW_UPDATE should be enabled by default for ordinary response capture");
        } catch (Exception e) {
            throw new AssertionError("side-by-side result layout test failed", e);
        }
    }

    private static void testSniFieldIsVisibleInMainConnectionArea() {
        System.setProperty("java.awt.headless", "true");
        try {
            ForgePanel panel = new ForgePanel();
            Field sniFieldRef = ForgePanel.class.getDeclaredField("sniField");
            Field advancedRef = ForgePanel.class.getDeclaredField("advancedPanel");
            sniFieldRef.setAccessible(true);
            advancedRef.setAccessible(true);
            javax.swing.JTextField sni = (javax.swing.JTextField) sniFieldRef.get(panel);
            javax.swing.JPanel advanced = (javax.swing.JPanel) advancedRef.get(panel);
            check(sni.getParent() != advanced,
                    "TLS SNI field should be outside the collapsed Advanced settings panel");
            sni.setText("alt.example.test");
            check(sni.getText().equals("alt.example.test"), "TLS SNI field should be directly editable");
        } catch (Exception e) {
            throw new AssertionError("SNI control visibility test failed", e);
        }
    }

    private static void testResponseStoreRequestIsolationAndSubscription() {
        HttpRequest first = mockRequest("https://example.test/a", "GET", "GET /a HTTP/2".getBytes(StandardCharsets.UTF_8));
        HttpRequest same = mockRequest("https://example.test/a", "GET", "GET /a HTTP/2".getBytes(StandardCharsets.UTF_8));
        HttpRequest different = mockRequest("https://example.test/a", "GET", "GET /a?x=1 HTTP/2".getBytes(StandardCharsets.UTF_8));
        String firstKey = H2ResponseStore.requestKey(first);
        check(firstKey.equals(H2ResponseStore.requestKey(same)),
                "identical Burp requests should map to the same response result key");
        check(!firstKey.equals(H2ResponseStore.requestKey(different)),
                "different request bytes should not share response results");

        H2ResponseStore store = new H2ResponseStore();
        AtomicInteger notifications = new AtomicInteger();
        java.util.function.Consumer<List<H2ConnectionState.ResponseSnapshot>> listener =
                ignored -> notifications.incrementAndGet();
        store.subscribe(firstKey, listener);
        store.publish(first, List.of());
        check(notifications.get() == 2,
                "response store should notify a subscriber on subscription and result publication");
        store.unsubscribe(firstKey, listener);
        store.publish(first, List.of());
        check(notifications.get() == 2, "unsubscribed response editors should stop receiving updates");
    }

    private static HttpRequest mockRequest(String url, String method, byte[] raw) {
        ByteArray bytes = (ByteArray) Proxy.newProxyInstance(ByteArray.class.getClassLoader(),
                new Class<?>[]{ByteArray.class}, (proxy, methodRef, args) -> {
                    if (methodRef.getName().equals("getBytes")) return Arrays.copyOf(raw, raw.length);
                    if (methodRef.getName().equals("length")) return raw.length;
                    if (methodRef.getName().equals("toString")) return new String(raw, StandardCharsets.UTF_8);
                    return defaultValue(methodRef.getReturnType());
                });
        return (HttpRequest) Proxy.newProxyInstance(HttpRequest.class.getClassLoader(),
                new Class<?>[]{HttpRequest.class}, (proxy, methodRef, args) -> {
                    switch (methodRef.getName()) {
                        case "url": return url;
                        case "method": return method;
                        case "toByteArray": return bytes;
                        case "toString": return new String(raw, StandardCharsets.UTF_8);
                        default: return defaultValue(methodRef.getReturnType());
                    }
                });
    }

    private static Object defaultValue(Class<?> type) {
        if (!type.isPrimitive() || type == void.class) return null;
        if (type == boolean.class) return false;
        if (type == char.class) return '\0';
        if (type == byte.class) return (byte) 0;
        if (type == short.class) return (short) 0;
        if (type == int.class) return 0;
        if (type == long.class) return 0L;
        if (type == float.class) return 0f;
        if (type == double.class) return 0d;
        return null;
    }

    private static void testEndToEndResponseDelivery() {
        try (ServerSocket server = new ServerSocket(0, 1, java.net.InetAddress.getLoopbackAddress())) {
            byte[] requestFrame = H2Engine.buildFrame(1, 0x5, 1, new byte[0], null);
            byte[] responseHeaders = H2Engine.buildFrame(1, 0x4, 1,
                    H2Engine.hpackEncode(List.of(new String[]{":status", "200"},
                            new String[]{"content-type", "text/plain; charset=utf-8"})), null);
            byte[] responseBody = H2Engine.buildFrame(0, 0x1, 1,
                    "integration response".getBytes(StandardCharsets.UTF_8), null);
            int expectedRequestBytes = H2Engine.PREFACE.length + 9 + requestFrame.length;
            AtomicReference<Throwable> serverFailure = new AtomicReference<>();
            Thread peer = new Thread(() -> {
                try (Socket client = server.accept()) {
                    client.setSoTimeout(3000);
                    byte[] received = client.getInputStream().readNBytes(expectedRequestBytes);
                    if (received.length != expectedRequestBytes)
                        throw new IOException("client did not send the complete preface and request frame");
                    client.getOutputStream().write(responseHeaders);
                    client.getOutputStream().write(responseBody);
                    client.getOutputStream().flush();
                    client.shutdownOutput();
                } catch (Throwable t) {
                    serverFailure.set(t);
                }
            }, "h2-frame-forge-selftest-peer");
            peer.setDaemon(true);
            peer.start();

            AtomicReference<List<H2ConnectionState.ResponseSnapshot>> receivedResponses =
                    new AtomicReference<>(List.of());
            List<String> trace = new ArrayList<>();
            H2Engine.run("127.0.0.1", server.getLocalPort(), false, false,
                    true, false, 3000, List.of(requestFrame), trace::add, receivedResponses::set);
            peer.join(4000);
            if (serverFailure.get() != null)
                throw new AssertionError("mock peer failed", serverFailure.get());

            List<H2ConnectionState.ResponseSnapshot> responses = receivedResponses.get();
            check(responses.size() == 1, "transport should publish a response snapshot to the UI callback");
            H2ConnectionState.ResponseSnapshot response = responses.get(0);
            check(response.streamId == 1, "transport response callback should preserve stream ID");
            check(response.headers.stream().anyMatch(h -> h.name.equals(":status") && h.value.equals("200")),
                    "transport response callback should carry decoded response headers");
            check(new String(response.body, StandardCharsets.UTF_8).equals("integration response"),
                    "transport response callback should carry reassembled response body");
            check(response.remoteEnded, "transport response callback should mark END_STREAM");
        } catch (Exception e) {
            throw new AssertionError("end-to-end HTTP/2 response delivery test failed", e);
        }
    }

    private static void testLargeCompressedResponseUsesWindowUpdates() {
        final int chunkSize = 16_384;
        byte[] source = new byte[150_000];
        new java.util.Random(0x48324646L).nextBytes(source);
        byte[] compressed;
        try {
            ByteArrayOutputStream compressedBytes = new ByteArrayOutputStream();
            try (GZIPOutputStream gzip = new GZIPOutputStream(compressedBytes)) { gzip.write(source); }
            compressed = compressedBytes.toByteArray();
        } catch (IOException e) {
            throw new AssertionError("could not create large gzip fixture", e);
        }
        int dataFrames = (compressed.length + chunkSize - 1) / chunkSize;
        int expectedUpdates = dataFrames + (dataFrames - 1); // connection each DATA; stream except END_STREAM

        try (ServerSocket server = new ServerSocket(0, 1, java.net.InetAddress.getLoopbackAddress())) {
            byte[] requestFrame = H2Engine.buildFrame(1, 0x5, 1, new byte[0], null);
            int expectedRequestBytes = H2Engine.PREFACE.length + 9 + requestFrame.length;
            AtomicReference<Throwable> serverFailure = new AtomicReference<>();
            AtomicReference<Integer> receivedUpdates = new AtomicReference<>(0);
            Thread peer = new Thread(() -> {
                try (Socket client = server.accept()) {
                    client.setSoTimeout(5000);
                    byte[] received = client.getInputStream().readNBytes(expectedRequestBytes);
                    if (received.length != expectedRequestBytes)
                        throw new IOException("client did not send the complete preface and request frame");
                    byte[] responseHeaders = H2Engine.buildFrame(1, 0x4, 1,
                            H2Engine.hpackEncode(List.of(new String[]{":status", "200"},
                                    new String[]{"content-type", "application/octet-stream"},
                                    new String[]{"content-encoding", "gzip"})), null);
                    client.getOutputStream().write(responseHeaders);
                    for (int offset = 0; offset < compressed.length; offset += chunkSize) {
                        int length = Math.min(chunkSize, compressed.length - offset);
                        byte[] chunk = Arrays.copyOfRange(compressed, offset, offset + length);
                        int flags = offset + length == compressed.length ? 0x1 : 0;
                        client.getOutputStream().write(H2Engine.buildFrame(0, flags, 1, chunk, null));
                    }
                    client.getOutputStream().flush();
                    client.shutdownOutput();

                    int updateCount = 0;
                    for (int i = 0; i < expectedUpdates; i++) {
                        byte[] update = client.getInputStream().readNBytes(13);
                        if (update.length != 13) throw new IOException("missing automatic WINDOW_UPDATE frame " + i);
                        int payloadLength = ((update[0] & 0xff) << 16)
                                | ((update[1] & 0xff) << 8) | (update[2] & 0xff);
                        int type = update[3] & 0xff;
                        if (payloadLength != 4 || type != 8)
                            throw new IOException("expected a 13-byte WINDOW_UPDATE frame");
                        updateCount++;
                    }
                    receivedUpdates.set(updateCount);
                } catch (Throwable t) {
                    serverFailure.set(t);
                }
            }, "h2-frame-forge-flow-control-peer");
            peer.setDaemon(true);
            peer.start();

            AtomicReference<List<H2ConnectionState.ResponseSnapshot>> receivedResponses =
                    new AtomicReference<>(List.of());
            List<String> trace = new ArrayList<>();
            H2Engine.run("127.0.0.1", "127.0.0.1", server.getLocalPort(), false, false,
                    true, false, 5000, List.of(requestFrame), trace::add, receivedResponses::set, true);
            peer.join(6000);
            if (serverFailure.get() != null)
                throw new AssertionError("flow-control test peer failed", serverFailure.get());
            check(receivedUpdates.get() == expectedUpdates,
                    "client should send connection and stream WINDOW_UPDATE frames while receiving large body data");
            List<H2ConnectionState.ResponseSnapshot> responses = receivedResponses.get();
            check(responses.size() == 1, "large compressed response should produce one stream snapshot");
            H2ConnectionState.ResponseSnapshot response = responses.get(0);
            check(response.remoteEnded && !response.bodyTruncated,
                    "large compressed response should be complete and not hit the capture limit");
            check(Arrays.equals(compressed, response.body),
                    "HTTP/2 DATA frames should be reassembled into the exact compressed body");
            H2ContentDecoder.Result decoded = H2ContentDecoder.decode(response.body, "gzip", response.remoteEnded);
            check(decoded.successful() && Arrays.equals(source, decoded.body),
                    "large gzip response should decode after all DATA frames and END_STREAM arrive");
            check(trace.stream().filter(line -> line.contains("auto receive flow control")).count() == expectedUpdates,
                    "wire trace should record every automatic WINDOW_UPDATE frame");
        } catch (Exception e) {
            throw new AssertionError("large compressed response flow-control regression failed", e);
        }
    }

    private static byte[] hex(String value) {
        return H2Engine.unhex(value);
    }

    private static long stream(byte[] frame) {
        return (((long) (frame[5] & 0x7f)) << 24) | (((long) (frame[6] & 0xff)) << 16)
                | (((long) (frame[7] & 0xff)) << 8) | (frame[8] & 0xffL);
    }

    private static void check(boolean condition, String message) {
        assertions++;
        if (!condition) throw new AssertionError(message);
    }
}
