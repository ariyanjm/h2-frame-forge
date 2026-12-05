package h2forge;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/** Observational HTTP/2 state tracker for frames received from the peer. */
public final class H2ConnectionState {
    private static final long MAX_WINDOW = 0x7fffffffL;
    /** Bound captured bodies so a hostile peer cannot exhaust the Burp JVM heap. */
    public static final int MAX_CAPTURED_BODY_BYTES = 8 * 1024 * 1024;
    public static final int MAX_CAPTURED_CONNECTION_BYTES = 32 * 1024 * 1024;

    private static final class StreamState {
        long peerSendWindow;
        long localReceiveWindow = 65535;
        long dataBytes;
        boolean headersSeen;
        boolean remoteEnded;
        boolean reset;
        long resetCode = -1;
        String resetName = "";
        String decodeError = "";
        boolean bodyTruncated;
        final List<HpackDecoder.HeaderField> headers = new ArrayList<>();
        final ByteArrayOutputStream body = new ByteArrayOutputStream();
        StreamState(long initialPeerSendWindow) { peerSendWindow = initialPeerSendWindow; }
    }

    /** Immutable UI-facing snapshot of one peer response stream. */
    public static final class ResponseSnapshot {
        public final long streamId;
        public final List<HpackDecoder.HeaderField> headers;
        public final byte[] body;
        public final long totalBodyBytes;
        public final boolean bodyTruncated;
        public final boolean headersSeen;
        public final boolean remoteEnded;
        public final boolean reset;
        public final long resetCode;
        public final String resetName;
        public final String decodeError;

        private ResponseSnapshot(long streamId, StreamState state) {
            this.streamId = streamId;
            this.headers = List.copyOf(state.headers);
            this.body = state.body.toByteArray();
            this.totalBodyBytes = state.dataBytes;
            this.bodyTruncated = state.bodyTruncated;
            this.headersSeen = state.headersSeen;
            this.remoteEnded = state.remoteEnded;
            this.reset = state.reset;
            this.resetCode = state.resetCode;
            this.resetName = state.resetName;
            this.decodeError = state.decodeError;
        }
    }

    private final Map<Long, StreamState> streams = new TreeMap<>();
    private final Map<Integer, Long> peerSettings = new LinkedHashMap<>();
    private final Map<Long, ByteArrayOutputStream> headerBlocks = new LinkedHashMap<>();
    private final Map<Long, Boolean> headerBlockIsResponse = new LinkedHashMap<>();
    private long connectionSendWindow = 65535;
    private long connectionReceiveWindow = 65535;
    private long peerInitialStreamSendWindow = 65535;
    private long goAwayLastStream = -1;
    private long settingsReceived;
    private long settingsAckReceived;
    private long windowUpdates;
    private boolean closedByGoAway;
    private long continuationStream = -1;
    private long totalCapturedBodyBytes;
    private long lastPublishedBodyBytes;
    private boolean responseUiDirty;

    public void observe(byte[] frame, int offset, int frameSize, HpackDecoder decoder,
                        H2Engine.Trace trace) {
        int length = u24(frame, offset);
        int type = frame[offset + 3] & 0xff;
        int flags = frame[offset + 4] & 0xff;
        long stream = u31(frame, offset + 5);
        int payload = offset + 9;
        int end = Math.min(offset + frameSize, payload + length);

        switch (type) {
            case 0: // DATA
                observeData(frame, payload, end, flags, stream, length, trace);
                break;
            case 1: // HEADERS
                if (stream == 0) trace.line("[state] protocol anomaly: HEADERS on stream 0");
                else {
                    StreamState state = streamState(stream);
                    state.headersSeen = true;
                    appendHeaderFragment(frame, payload, end, flags, stream, false, decoder, trace);
                    if ((flags & 0x1) != 0) markRemoteEnd(stream, trace);
                }
                break;
            case 3: // RST_STREAM
                if (length >= 4) {
                    long error = u32(frame, payload);
                    StreamState state = streamState(stream);
                    state.reset = true;
                    state.resetCode = error;
                    state.resetName = errorName(error);
                    responseUiDirty = true;
                    trace.line("[state] stream " + stream + " reset by peer (error=" + errorName(error)
                            + ", code=" + error + ")");
                }
                break;
            case 4: // SETTINGS
                observeSettings(frame, payload, end, flags, trace);
                break;
            case 5: // PUSH_PROMISE
                appendHeaderFragment(frame, payload, end, flags, stream, true, decoder, trace);
                break;
            case 8: // WINDOW_UPDATE
                if (length == 4) {
                    long increment = u31(frame, payload);
                    windowUpdates++;
                    if (increment == 0) {
                        trace.line("[state] protocol anomaly: WINDOW_UPDATE increment is zero");
                    } else if (stream == 0) {
                        connectionSendWindow = addWindow(connectionSendWindow, increment,
                                "client send connection", trace);
                    } else {
                        StreamState state = streamState(stream);
                        state.peerSendWindow = addWindow(state.peerSendWindow, increment,
                                "client send stream " + stream, trace);
                    }
                }
                break;
            case 7: // GOAWAY
                if (length >= 8) {
                    goAwayLastStream = u31(frame, payload);
                    long error = u32(frame, payload + 4);
                    closedByGoAway = true;
                    String debug = length > 8
                            ? new String(frame, payload + 8, length - 8, StandardCharsets.ISO_8859_1) : "";
                    trace.line("[state] GOAWAY: last-stream=" + goAwayLastStream + ", error="
                            + errorName(error) + " (" + error + ")"
                            + (debug.isEmpty() ? "" : ", debug=\"" + safe(debug) + "\""));
                }
                break;
            case 9: // CONTINUATION
                appendHeaderFragment(frame, payload, end, flags, stream, false, decoder, trace);
                break;
            default:
                break;
        }
    }

    private void observeData(byte[] frame, int payload, int end, int flags, long stream,
                             int frameLength, H2Engine.Trace trace) {
        int dataStart = payload;
        int padding = 0;
        if ((flags & 0x8) != 0) {
            if (dataStart >= end) {
                trace.line("[state] malformed padded DATA frame on stream " + stream);
                return;
            }
            padding = frame[dataStart++] & 0xff;
        }
        int dataEnd = end - padding;
        if (dataEnd < dataStart) {
            trace.line("[state] malformed DATA padding length on stream " + stream);
            return;
        }
        int dataLength = dataEnd - dataStart;
        StreamState state = streamState(stream);
        state.dataBytes += dataLength;
        int remainingStreamCapture = MAX_CAPTURED_BODY_BYTES - state.body.size();
        long remainingConnectionCapture = MAX_CAPTURED_CONNECTION_BYTES - totalCapturedBodyBytes;
        int captureLength = (int) Math.min(dataLength,
                Math.max(0L, Math.min(remainingStreamCapture, remainingConnectionCapture)));
        if (captureLength > 0) {
            state.body.write(frame, dataStart, captureLength);
            totalCapturedBodyBytes += captureLength;
        }
        if (captureLength < dataLength) state.bodyTruncated = true;
        // Inbound DATA consumes the receive windows advertised by this client.
        // These are distinct from the send windows changed by peer SETTINGS/WINDOW_UPDATE.
        connectionReceiveWindow -= frameLength;
        state.localReceiveWindow -= frameLength;
        if (connectionReceiveWindow < 0)
            trace.line("[state] flow-control anomaly: local connection receive window is " + connectionReceiveWindow);
        if (state.localReceiveWindow < 0)
            trace.line("[state] flow-control anomaly: local stream " + stream + " receive window is "
                    + state.localReceiveWindow);
        if ((flags & 0x1) != 0) markRemoteEnd(stream, trace);
    }

    private void observeSettings(byte[] frame, int payload, int end, int flags, H2Engine.Trace trace) {
        if ((flags & 0x1) != 0) {
            settingsAckReceived++;
            trace.line("[state] SETTINGS ACK received (total=" + settingsAckReceived + ")");
            return;
        }
        if ((end - payload) % 6 != 0) {
            trace.line("[state] protocol anomaly: SETTINGS payload length is not a multiple of 6");
            return;
        }
        settingsReceived++;
        for (int p = payload; p + 6 <= end; p += 6) {
            int id = ((frame[p] & 0xff) << 8) | (frame[p + 1] & 0xff);
            long value = u32(frame, p + 2);
            peerSettings.put(id, value);
            trace.line("[state] peer SETTINGS " + settingName(id) + " (0x"
                    + String.format("%04x", id) + ") = " + value);
            if (id == 4) {
                if (value > MAX_WINDOW) {
                    trace.line("[state] protocol anomaly: INITIAL_WINDOW_SIZE exceeds 2^31-1");
                } else {
                    long delta = value - peerInitialStreamSendWindow;
                    peerInitialStreamSendWindow = value;
                    for (StreamState state : streams.values()) state.peerSendWindow += delta;
                }
            }
        }
    }

    private void appendHeaderFragment(byte[] frame, int payload, int end, int flags, long stream,
                                      boolean pushPromise, HpackDecoder decoder, H2Engine.Trace trace) {
        int cursor = payload;
        int padding = 0;
        if ((flags & 0x8) != 0) {
            if (cursor >= end) {
                trace.line("[state] malformed padded header frame");
                return;
            }
            padding = frame[cursor++] & 0xff;
        }
        if (pushPromise) {
            if (cursor + 4 > end) {
                trace.line("[state] malformed PUSH_PROMISE frame");
                return;
            }
            long promised = u31(frame, cursor);
            cursor += 4;
            trace.line("[state] PUSH_PROMISE for promised stream " + promised);
        }
        int frameType = frame[payload - 6] & 0xff;
        if (frameType == 1 && (flags & 0x20) != 0) {
            if (cursor + 5 > end) {
                trace.line("[state] malformed HEADERS priority section");
                return;
            }
            cursor += 5;
        }
        int fragmentEnd = end - padding;
        if (fragmentEnd < cursor) {
            trace.line("[state] malformed header padding length");
            return;
        }

        if (frameType == 9) {
            if (continuationStream != stream || !headerBlocks.containsKey(stream)) {
                trace.line("[state] protocol anomaly: unexpected CONTINUATION on stream " + stream);
                return;
            }
        } else {
            if (continuationStream != -1) {
                trace.line("[state] protocol anomaly: new header block started before CONTINUATION sequence completed");
            }
            headerBlocks.put(stream, new ByteArrayOutputStream());
            headerBlockIsResponse.put(stream, !pushPromise);
            continuationStream = stream;
        }
        ByteArrayOutputStream block = headerBlocks.computeIfAbsent(stream, k -> new ByteArrayOutputStream());
        block.write(frame, cursor, fragmentEnd - cursor);
        if ((flags & 0x4) != 0) {
            headerBlocks.remove(stream);
            boolean responseBlock = headerBlockIsResponse.getOrDefault(stream, Boolean.TRUE);
            headerBlockIsResponse.remove(stream);
            continuationStream = -1;
            decodeHeaderBlock(block.toByteArray(), stream, responseBlock, decoder, trace);
        }
    }

    private void decodeHeaderBlock(byte[] block, long stream, boolean responseBlock,
                                   HpackDecoder decoder, H2Engine.Trace trace) {
        try {
            List<HpackDecoder.HeaderField> headers = decoder.decode(block);
            if (responseBlock) {
                StreamState state = streamState(stream);
                state.headersSeen = true;
                state.headers.addAll(headers);
                responseUiDirty = true;
                trace.line("[hpack] decoded response headers for stream " + stream + " (" + headers.size() + "):");
            } else {
                trace.line("[hpack] decoded pushed-request headers for stream " + stream + " (" + headers.size() + "):");
            }
            for (HpackDecoder.HeaderField header : headers)
                trace.line("[hpack]   " + HpackDecoder.display(header.name) + ": "
                        + safe(HpackDecoder.display(header.value)));
        } catch (Exception e) {
            if (responseBlock) {
                streamState(stream).decodeError = e.getMessage();
                responseUiDirty = true;
            }
            trace.line("[hpack] decode error on stream " + stream + ": " + e.getMessage());
        }
    }

    /**
     * Signals when a UI refresh is worthwhile. Avoids repeatedly copying multi-megabyte
     * bodies for every small DATA frame; body progress is published every 256 KiB and
     * immediately when headers, resets, or END_STREAM change the response state.
     */
    public boolean responseSnapshotDue() {
        if (responseUiDirty || totalCapturedBodyBytes - lastPublishedBodyBytes >= 256 * 1024) {
            responseUiDirty = false;
            lastPublishedBodyBytes = totalCapturedBodyBytes;
            return true;
        }
        return false;
    }

    /** Record flow-control credit returned to the peer by this client. */
    public void noteWindowUpdateSent(long stream, long increment, H2Engine.Trace trace) {
        if (increment <= 0 || increment > MAX_WINDOW) return;
        if (stream == 0) {
            connectionReceiveWindow = addWindow(connectionReceiveWindow, increment,
                    "local receive connection", trace);
        } else {
            StreamState state = streamState(stream);
            state.localReceiveWindow = addWindow(state.localReceiveWindow, increment,
                    "local receive stream " + stream, trace);
        }
    }

    /** Returns stable snapshots of every response stream observed so far. */
    public List<ResponseSnapshot> snapshotResponses() {
        List<ResponseSnapshot> snapshots = new ArrayList<>();
        for (Map.Entry<Long, StreamState> entry : streams.entrySet()) {
            StreamState state = entry.getValue();
            if (state.headersSeen || state.body.size() > 0 || state.reset) {
                snapshots.add(new ResponseSnapshot(entry.getKey(), state));
            }
        }
        return snapshots;
    }


    private StreamState streamState(long stream) {
        return streams.computeIfAbsent(stream, k -> new StreamState(peerInitialStreamSendWindow));
    }

    private void markRemoteEnd(long stream, H2Engine.Trace trace) {
        StreamState state = streamState(stream);
        state.remoteEnded = true;
        responseUiDirty = true;
        trace.line("[state] stream " + stream + " remote side closed");
    }

    private long addWindow(long current, long increment, String label, H2Engine.Trace trace) {
        if (current + increment > MAX_WINDOW) {
            trace.line("[state] flow-control anomaly: " + label + " WINDOW_UPDATE overflows 2^31-1");
            return current;
        }
        long updated = current + increment;
        trace.line("[state] " + label + " window = " + updated);
        return updated;
    }

    public String summary() {
        long open = streams.values().stream().filter(s -> !s.remoteEnded && !s.reset).count();
        long ended = streams.values().stream().filter(s -> s.remoteEnded).count();
        long reset = streams.values().stream().filter(s -> s.reset).count();
        return "[state] summary: streams=" + streams.size() + ", open=" + open + ", remote-ended="
                + ended + ", reset=" + reset + ", peer-settings=" + settingsReceived
                + ", settings-acks=" + settingsAckReceived + ", window-updates=" + windowUpdates
                + ", client-send-window=" + connectionSendWindow
                + ", local-receive-window=" + connectionReceiveWindow
                + (closedByGoAway ? ", GOAWAY last-stream=" + goAwayLastStream : "");
    }

    private static int u24(byte[] b, int p) {
        return ((b[p] & 0xff) << 16) | ((b[p + 1] & 0xff) << 8) | (b[p + 2] & 0xff);
    }
    private static long u31(byte[] b, int p) {
        return (((long) (b[p] & 0x7f)) << 24) | (((long) (b[p + 1] & 0xff)) << 16)
                | (((long) (b[p + 2] & 0xff)) << 8) | (b[p + 3] & 0xffL);
    }
    private static long u32(byte[] b, int p) {
        return (((long) (b[p] & 0xff)) << 24) | (((long) (b[p + 1] & 0xff)) << 16)
                | (((long) (b[p + 2] & 0xff)) << 8) | (b[p + 3] & 0xffL);
    }
    private static String settingName(int id) {
        switch (id) {
            case 1: return "HEADER_TABLE_SIZE";
            case 2: return "ENABLE_PUSH";
            case 3: return "MAX_CONCURRENT_STREAMS";
            case 4: return "INITIAL_WINDOW_SIZE";
            case 5: return "MAX_FRAME_SIZE";
            case 6: return "MAX_HEADER_LIST_SIZE";
            case 8: return "ENABLE_CONNECT_PROTOCOL";
            default: return "UNKNOWN_SETTING_" + id;
        }
    }
    private static String errorName(long code) {
        String[] names = {"NO_ERROR", "PROTOCOL_ERROR", "INTERNAL_ERROR", "FLOW_CONTROL_ERROR",
                "SETTINGS_TIMEOUT", "STREAM_CLOSED", "FRAME_SIZE_ERROR", "REFUSED_STREAM",
                "CANCEL", "COMPRESSION_ERROR", "CONNECT_ERROR", "ENHANCE_YOUR_CALM",
                "INADEQUATE_SECURITY", "HTTP_1_1_REQUIRED"};
        return code >= 0 && code < names.length ? names[(int) code] : "UNKNOWN";
    }
    private static String safe(String value) {
        return value.replace("\r", "\\r").replace("\n", "\\n");
    }
}
