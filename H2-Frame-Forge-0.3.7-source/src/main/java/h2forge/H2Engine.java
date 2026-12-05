package h2forge;

import javax.net.ssl.*;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.util.*;

/**
 * Core HTTP/2 framing engine for H2 Frame Forge.
 *
 * Pure byte-level: builds/parses raw frames, a minimal HPACK encoder (literal,
 * no indexing, no Huffman), the CLI-style directive parser, and a small client
 * that writes crafted frames over its own (optionally TLS) socket and decodes
 * whatever comes back. This deliberately does NOT go through Burp's HTTP/2
 * engine, because that engine normalizes everything and would discard your
 * custom Type / Flags / Length / Stream values.
 */
public final class H2Engine {

    public static final byte[] PREFACE =
            "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1);

    public static final Map<String, Integer> TYPES = new HashMap<>();
    public static final Map<Integer, String> TYPE_NAMES = new HashMap<>();
    public static final Map<String, Integer> FLAG_BITS = new HashMap<>();

    private static final Set<String> CONNECTION_SPECIFIC_HEADERS = Set.of(
            "connection", "keep-alive", "proxy-connection", "transfer-encoding",
            "upgrade", "host");

    /**
     * Build one valid request header list from Burp's normalized request fields.
     * Montoya may expose HTTP/2 pseudo-headers through req.headers() as well as
     * through req.method()/path(); copy the canonical pseudo-fields exactly once
     * and retain only ordinary end-to-end headers from the original list.
     */
    public static List<String[]> buildRequestHeaderFields(String method, String path,
                                                            String scheme, String fallbackAuthority,
                                                            List<String[]> sourceHeaders) {
        String authority = selectRequestAuthority(fallbackAuthority, sourceHeaders);
        List<String[]> result = new ArrayList<>();
        result.add(new String[]{":method", safeHeaderPart(method)});
        result.add(new String[]{":scheme", safeHeaderPart(scheme)});
        result.add(new String[]{":authority", authority});
        result.add(new String[]{":path", safeHeaderPart(path)});

        if (sourceHeaders != null) {
            for (String[] header : sourceHeaders) {
                if (header == null || header.length < 2 || header[0] == null) continue;
                String name = header[0].trim().toLowerCase(Locale.ROOT);
                String value = header[1] == null ? "" : header[1];
                // Pseudo-headers are generated above; forwarding them here caused
                // duplicate :method/:path/:scheme/:authority fields and PROTOCOL_ERROR.
                if (name.isEmpty() || name.startsWith(":") || CONNECTION_SPECIFIC_HEADERS.contains(name))
                    continue;
                // RFC 9113 permits TE only with the value "trailers".
                if (name.equals("te") && !value.trim().equalsIgnoreCase("trailers")) continue;
                result.add(new String[]{name, value});
            }
        }
        return result;
    }

    /**
     * Return a copy of request headers with Brotli removed from Accept-Encoding.
     * H2 Frame Forge currently decodes gzip and deflate locally, so this lets the
     * response viewer receive a representation it can render as text without
     * silently changing the caller's original header list.
     */
    public static List<String[]> withoutBrotliAcceptEncoding(List<String[]> sourceHeaders) {
        List<String[]> result = new ArrayList<>();
        if (sourceHeaders == null) return result;
        for (String[] header : sourceHeaders) {
            if (header == null || header.length < 2 || header[0] == null) continue;
            String name = header[0].trim();
            String value = header[1] == null ? "" : header[1];
            if (!name.equalsIgnoreCase("accept-encoding")) {
                result.add(new String[]{name, value});
                continue;
            }
            List<String> supported = new ArrayList<>();
            for (String item : value.split(",")) {
                String token = item.trim();
                String coding = token.split(";", 2)[0].trim();
                if (!coding.equalsIgnoreCase("br") && !coding.isEmpty()) supported.add(token);
            }
            if (!supported.isEmpty()) result.add(new String[]{name, String.join(", ", supported)});
        }
        return result;
    }

    /** Prefer the request's original :authority, then Host, then Burp's service host. */
    public static String selectRequestAuthority(String fallbackAuthority, List<String[]> sourceHeaders) {
        String pseudoAuthority = null;
        String hostHeader = null;
        if (sourceHeaders != null) {
            for (String[] header : sourceHeaders) {
                if (header == null || header.length < 2 || header[0] == null || header[1] == null) continue;
                String name = header[0].trim().toLowerCase(Locale.ROOT);
                String value = header[1].trim();
                if (value.isEmpty()) continue;
                if (name.equals(":authority") && pseudoAuthority == null) pseudoAuthority = value;
                else if (name.equals("host") && hostHeader == null) hostHeader = value;
            }
        }
        if (pseudoAuthority != null) return pseudoAuthority;
        if (hostHeader != null) return hostHeader;
        return fallbackAuthority == null ? "" : fallbackAuthority.trim();
    }

    /** Extract the host component of an HTTP authority for TCP SNI/verification use. */
    public static String hostFromAuthority(String authority) {
        if (authority == null) return "";
        String value = authority.trim();
        if (value.startsWith("[")) {
            int end = value.indexOf(']');
            if (end > 0) return value.substring(1, end);
            return value;
        }
        int firstColon = value.indexOf(':');
        int lastColon = value.lastIndexOf(':');
        if (firstColon >= 0 && firstColon == lastColon) {
            String suffix = value.substring(firstColon + 1);
            if (suffix.matches("\\d+")) return value.substring(0, firstColon);
        }
        return value;
    }

    private static String safeHeaderPart(String value) {
        return value == null ? "" : value;
    }

    private static boolean isIpLiteral(String host) {
        if (host == null || host.isBlank()) return true;
        String value = host.trim();
        if (value.indexOf(':') >= 0) return true; // IPv6 literal
        return value.matches("\\d{1,3}(?:\\.\\d{1,3}){3}"); // IPv4 literal
    }

    static {
        String[] names = {"DATA", "HEADERS", "PRIORITY", "RST_STREAM", "SETTINGS",
                "PUSH_PROMISE", "PING", "GOAWAY", "WINDOW_UPDATE", "CONTINUATION"};
        for (int i = 0; i < names.length; i++) {
            TYPES.put(names[i], i);
            TYPE_NAMES.put(i, names[i]);
        }
        TYPES.put("HEADER", 1); // alias
        FLAG_BITS.put("END_STREAM", 0x1);
        FLAG_BITS.put("ACK", 0x1);
        FLAG_BITS.put("END_HEADERS", 0x4);
        FLAG_BITS.put("PADDED", 0x8);
        FLAG_BITS.put("PRIORITY", 0x20);
    }

    private H2Engine() {}

    // ---------------------------------------------------------------- hex util
    public static byte[] unhex(String s) {
        s = s.trim().replace(" ", "").replace(":", "").replace("\n", "").replace("\r", "");
        if (s.startsWith("0x") || s.startsWith("0X")) s = s.substring(2);
        if ((s.length() & 1) == 1) throw new IllegalArgumentException("odd-length hex: " + s);
        byte[] out = new byte[s.length() / 2];
        for (int i = 0; i < out.length; i++)
            out[i] = (byte) Integer.parseInt(s.substring(2 * i, 2 * i + 2), 16);
        return out;
    }

    public static String hex(byte[] b, int off, int len) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < len; i++) sb.append(String.format("%02x", b[off + i] & 0xff));
        return sb.toString();
    }

    // ------------------------------------------------------------ frame build
    /** Build an HTTP/2 WINDOW_UPDATE with a validated 31-bit increment. */
    public static byte[] buildWindowUpdateFrame(long stream, long increment) {
        if (increment <= 0 || increment > 0x7fffffffL)
            throw new IllegalArgumentException("WINDOW_UPDATE increment must be between 1 and 2^31-1");
        byte[] payload = new byte[]{
                (byte) ((increment >>> 24) & 0x7f),
                (byte) ((increment >>> 16) & 0xff),
                (byte) ((increment >>> 8) & 0xff),
                (byte) (increment & 0xff)
        };
        return buildFrame(TYPES.get("WINDOW_UPDATE"), 0, stream, payload, null);
    }

    public static byte[] buildFrame(int type, int flags, long stream, byte[] payload, Integer lenOverride) {
        int length = (lenOverride != null) ? lenOverride : payload.length;
        if (length < 0 || length > 0xFFFFFF)
            throw new IllegalArgumentException("length field must be 0..16777215");
        byte[] out = new byte[9 + payload.length];
        out[0] = (byte) ((length >> 16) & 0xff);
        out[1] = (byte) ((length >> 8) & 0xff);
        out[2] = (byte) (length & 0xff);
        out[3] = (byte) (type & 0xff);
        out[4] = (byte) (flags & 0xff);
        long sid = stream & 0x7fffffffL;
        out[5] = (byte) ((sid >> 24) & 0xff);
        out[6] = (byte) ((sid >> 16) & 0xff);
        out[7] = (byte) ((sid >> 8) & 0xff);
        out[8] = (byte) (sid & 0xff);
        System.arraycopy(payload, 0, out, 9, payload.length);
        return out;
    }

    public static int parseType(String s) {
        s = s.trim().toUpperCase();
        if (TYPES.containsKey(s)) return TYPES.get(s);
        return Integer.decode(s) & 0xff;
    }

    public static int parseFlags(String spec) {
        if (spec == null || spec.isEmpty()) return 0;
        spec = spec.trim();
        if (spec.toLowerCase().startsWith("0x")) return Integer.parseInt(spec.substring(2), 16) & 0xff;
        if (spec.matches("\\d+")) return Integer.parseInt(spec) & 0xff;
        int v = 0;
        for (String part : spec.split("[|,]")) {
            part = part.trim().toUpperCase();
            if (part.isEmpty()) continue;
            Integer bit = FLAG_BITS.get(part);
            if (bit == null) throw new IllegalArgumentException("unknown flag: " + part);
            v |= bit;
        }
        return v & 0xff;
    }

    // ---------------------------------------------- minimal HPACK encoder
    /** Encodes each header as a literal field without indexing + new name, no Huffman. */
    public static byte[] hpackEncode(List<String[]> headers) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (String[] kv : headers) {
            out.write(0x00); // 0000_0000: literal, without indexing, new name
            writeHpackString(out, kv[0].getBytes(StandardCharsets.UTF_8));
            writeHpackString(out, kv[1].getBytes(StandardCharsets.UTF_8));
        }
        return out.toByteArray();
    }

    private static void writeHpackString(ByteArrayOutputStream out, byte[] s) {
        writeHpackInt(out, s.length, 7, 0x00); // high bit (Huffman) = 0
        out.write(s, 0, s.length);
    }

    private static void writeHpackInt(ByteArrayOutputStream out, int value, int prefixBits, int msb) {
        int max = (1 << prefixBits) - 1;
        if (value < max) {
            out.write(msb | value);
        } else {
            out.write(msb | max);
            value -= max;
            while (value >= 128) {
                out.write((value & 0x7f) | 0x80);
                value >>>= 7;
            }
            out.write(value);
        }
    }

    // -------------------------------------------------- directive parsing
    public static List<byte[]> parseDirectives(List<String> lines, long defaultStream) {
        return parseDirectives(lines, defaultStream, false);
    }

    /** Auto-assigns odd stream IDs to new HEADERS/PUSH_PROMISE frames. */
    public static List<byte[]> parseDirectives(List<String> lines, long defaultStream, boolean autoStreamIds) {
        List<byte[]> frames = new ArrayList<>();
        DirectiveState state = new DirectiveState(defaultStream);
        for (String raw : lines) {
            String t = raw.trim();
            if (t.isEmpty() || t.startsWith("#")) continue;
            frames.add(directiveToBytes(t, defaultStream, autoStreamIds, state));
        }
        return frames;
    }

    public static byte[] directiveToBytes(String t, long defaultStream) {
        return directiveToBytes(t, defaultStream, false, new DirectiveState(defaultStream));
    }

    private static byte[] directiveToBytes(String t, long defaultStream, boolean autoStreamIds,
                                           DirectiveState state) {
        String up = t.toUpperCase(Locale.ROOT);
        if (up.equals("PREFACE") || up.equals("PREFACE=1")) return PREFACE;

        if (up.startsWith("BUILD/")) {
            Map<String, String> f = new HashMap<>();
            String[] parts = t.split("/");
            for (int i = 1; i < parts.length; i++) {
                int eq = parts[i].indexOf('=');
                if (eq < 0) continue;
                f.put(parts[i].substring(0, eq).trim().toLowerCase(Locale.ROOT), parts[i].substring(eq + 1));
            }
            int type = parseType(f.getOrDefault("type", "0"));
            int flags = parseFlags(f.get("flags"));
            String streamSpec = f.get("stream");
            long stream;
            if (streamSpec == null) {
                stream = autoStreamIds ? state.streamFor(type) : defaultStream;
            } else if (streamSpec.trim().equalsIgnoreCase("AUTO")) {
                stream = state.streamFor(type);
            } else if (streamSpec.trim().equalsIgnoreCase("NEXT")) {
                stream = state.allocate();
            } else {
                stream = Long.decode(streamSpec.trim());
                state.observeExplicit(type, stream);
            }
            byte[] payload = (f.containsKey("payload") && !f.get("payload").isEmpty())
                    ? unhex(f.get("payload")) : new byte[0];
            Integer len = f.containsKey("len") ? (int) (long) Long.decode(f.get("len").trim()) : null;
            return buildFrame(type, flags, stream, payload, len);
        }

        int eq = t.indexOf('=');
        if (eq < 0) throw new IllegalArgumentException("unrecognized directive: " + t);
        String name = t.substring(0, eq).trim().toUpperCase(Locale.ROOT);
        String val = t.substring(eq + 1);
        if (name.equals("RAW")) return unhex(val);

        if (TYPES.containsKey(name)) {
            byte[] data = unhex(val);
            if (data.length >= 9) {
                int declared = ((data[0] & 0xff) << 16) | ((data[1] & 0xff) << 8) | (data[2] & 0xff);
                if (declared == data.length - 9) return data;
            }
            String tn = name.equals("HEADER") ? "HEADERS" : name;
            int type = TYPES.get(name);
            long stream = (tn.equals("SETTINGS") || tn.equals("PING") || tn.equals("GOAWAY"))
                    ? 0 : (autoStreamIds ? state.streamFor(type) : defaultStream);
            return buildFrame(type, 0, stream, data, null);
        }
        throw new IllegalArgumentException("unknown directive key: " + name);
    }

    private static final class DirectiveState {
        private long nextStream;
        private long currentStream;
        DirectiveState(long startingStream) {
            long start = startingStream > 0 ? startingStream : 1;
            if ((start & 1L) == 0) start++;
            nextStream = start;
            currentStream = startingStream;
        }
        long allocate() {
            if (nextStream > 0x7fffffffL)
                throw new IllegalArgumentException("no client-initiated stream IDs remain");
            long result = nextStream;
            nextStream += 2;
            currentStream = result;
            return result;
        }
        long streamFor(int type) {
            if (type == 4 || type == 6 || type == 7) return 0; // SETTINGS, PING, GOAWAY
            if (type == 1 || type == 5) return allocate();
            if (currentStream > 0) return currentStream;
            return allocate();
        }
        void observeExplicit(int type, long stream) {
            if (stream > 0) {
                currentStream = stream;
                if ((type == 1 || type == 5) && (stream & 1L) == 1 && stream >= nextStream)
                    nextStream = stream + 2;
            }
        }
    }

    /** Generates bounded frame mutations; generated cases are never sent automatically. */
    public static List<byte[]> fuzzVariants(byte[] original, String category) {
        if (original == null || original.length < 9)
            throw new IllegalArgumentException("select a complete HTTP/2 frame (at least 9 bytes)");
        String mode = category == null ? "" : category.trim().toLowerCase(Locale.ROOT);
        List<byte[]> out = new ArrayList<>();
        if (mode.equals("flags")) {
            addMutation(out, original, 4, (original[4] ^ 0x01) & 0xff);
            addMutation(out, original, 4, (original[4] ^ 0x04) & 0xff);
            addMutation(out, original, 4, (original[4] ^ 0x20) & 0xff);
            addMutation(out, original, 4, 0xff);
        } else if (mode.equals("length")) {
            int actual = original.length - 9;
            addLengthMutation(out, original, 0);
            addLengthMutation(out, original, Math.max(0, actual - 1));
            addLengthMutation(out, original, Math.min(0xffffff, actual + 1));
            addLengthMutation(out, original, 0xffffff);
        } else if (mode.equals("stream id")) {
            addStreamMutation(out, original, 0);
            addStreamMutation(out, original, 1);
            addStreamMutation(out, original, 3);
            addStreamMutation(out, original, 0x7fffffffL);
        } else if (mode.equals("type")) {
            addMutation(out, original, 3, 0x0b);
            addMutation(out, original, 3, 0x0c);
            addMutation(out, original, 3, 0xff);
        } else {
            throw new IllegalArgumentException("unknown fuzz category: " + category);
        }
        return out;
    }

    private static void addMutation(List<byte[]> out, byte[] original, int offset, int value) {
        byte[] copy = Arrays.copyOf(original, original.length);
        copy[offset] = (byte) value;
        out.add(copy);
    }
    private static void addLengthMutation(List<byte[]> out, byte[] original, int length) {
        byte[] copy = Arrays.copyOf(original, original.length);
        copy[0] = (byte) ((length >>> 16) & 0xff);
        copy[1] = (byte) ((length >>> 8) & 0xff);
        copy[2] = (byte) (length & 0xff);
        out.add(copy);
    }
    private static void addStreamMutation(List<byte[]> out, byte[] original, long stream) {
        byte[] copy = Arrays.copyOf(original, original.length);
        copy[5] = (byte) ((stream >>> 24) & 0x7f);
        copy[6] = (byte) ((stream >>> 16) & 0xff);
        copy[7] = (byte) ((stream >>> 8) & 0xff);
        copy[8] = (byte) (stream & 0xff);
        out.add(copy);
    }

    // ------------------------------------------------------ pretty printing
    public static String describeFrame(byte[] f, int off, int avail) {
        int length = ((f[off] & 0xff) << 16) | ((f[off + 1] & 0xff) << 8) | (f[off + 2] & 0xff);
        int type = f[off + 3] & 0xff;
        int flags = f[off + 4] & 0xff;
        long stream = (((long) (f[off + 5] & 0x7f)) << 24) | ((f[off + 6] & 0xff) << 16)
                | ((f[off + 7] & 0xff) << 8) | (f[off + 8] & 0xff);
        String tn = TYPE_NAMES.getOrDefault(type, "UNKNOWN(" + type + ")");
        int realPayload = Math.max(0, Math.min(length, avail - 9));
        int show = Math.min(realPayload, 48);
        String ph = (show > 0) ? hex(f, off + 9, show) : "";
        if (realPayload > show) ph += "...(" + realPayload + "B)";
        return String.format("type=%-13s flags=0x%02x%s stream=%d len=%d payload=%s",
                tn, flags, flagNames(type, flags), stream, length, ph.isEmpty() ? "<empty>" : ph);
    }

    private static String flagNames(int type, int flags) {
        if (flags == 0) return "";
        List<String> ns = new ArrayList<>();
        switch (type) {
            case 0: // DATA
                if ((flags & 0x1) != 0) ns.add("END_STREAM");
                if ((flags & 0x8) != 0) ns.add("PADDED");
                break;
            case 1: // HEADERS
                if ((flags & 0x1) != 0) ns.add("END_STREAM");
                if ((flags & 0x4) != 0) ns.add("END_HEADERS");
                if ((flags & 0x8) != 0) ns.add("PADDED");
                if ((flags & 0x20) != 0) ns.add("PRIORITY");
                break;
            case 4: case 6: // SETTINGS, PING
                if ((flags & 0x1) != 0) ns.add("ACK");
                break;
            case 5: // PUSH_PROMISE
                if ((flags & 0x4) != 0) ns.add("END_HEADERS");
                if ((flags & 0x8) != 0) ns.add("PADDED");
                break;
            case 9: // CONTINUATION
                if ((flags & 0x4) != 0) ns.add("END_HEADERS");
                break;
            default:
        }
        return ns.isEmpty() ? "" : " " + String.join("|", ns);
    }

    static boolean startsWithPreface(byte[] f) {
        if (f.length < PREFACE.length) return false;
        for (int i = 0; i < PREFACE.length; i++) if (f[i] != PREFACE[i]) return false;
        return true;
    }


    /** Apply any client SETTINGS_HEADER_TABLE_SIZE values to the response decoder. */
    private static void applyAdvertisedHeaderTableSize(List<byte[]> outgoing, HpackDecoder decoder, Trace tr) {
        for (byte[] bytes : outgoing) {
            int offset = startsWithPreface(bytes) ? PREFACE.length : 0;
            while (bytes.length - offset >= 9) {
                int length = ((bytes[offset] & 0xff) << 16)
                        | ((bytes[offset + 1] & 0xff) << 8) | (bytes[offset + 2] & 0xff);
                if (bytes.length - offset < 9 + length) break;
                int type = bytes[offset + 3] & 0xff;
                int flags = bytes[offset + 4] & 0xff;
                long stream = (((long) (bytes[offset + 5] & 0x7f)) << 24)
                        | (((long) (bytes[offset + 6] & 0xff)) << 16)
                        | (((long) (bytes[offset + 7] & 0xff)) << 8) | (bytes[offset + 8] & 0xffL);
                if (type == 4 && stream == 0 && (flags & 0x1) == 0 && length % 6 == 0) {
                    for (int p = offset + 9; p + 6 <= offset + 9 + length; p += 6) {
                        int id = ((bytes[p] & 0xff) << 8) | (bytes[p + 1] & 0xff);
                        long value = (((long) (bytes[p + 2] & 0xff)) << 24)
                                | (((long) (bytes[p + 3] & 0xff)) << 16)
                                | (((long) (bytes[p + 4] & 0xff)) << 8) | (bytes[p + 5] & 0xffL);
                        if (id == 1) {
                            if (value > 16_777_216L) {
                                tr.line("[hpack] advertised HEADER_TABLE_SIZE exceeds local decoder safety limit; decode may fail");
                            } else {
                                decoder.setMaxDynamicTableSize((int) value);
                                tr.line("[hpack] response decoder table limit set to " + value + " bytes");
                            }
                        }
                    }
                }
                offset += 9 + length;
            }
        }
    }

    // --------------------------------------------------------------- client
    public interface Trace {
        void line(String s);
    }

    public interface ResponseListener {
        void update(List<H2ConnectionState.ResponseSnapshot> responses);
    }

    /** Backwards-compatible entry point for callers that only need the wire trace. */
    public static void run(String host, int port, boolean tls, boolean trustAll,
                           boolean autoPreface, boolean autoAck, int timeoutMs,
                           List<byte[]> frames, Trace tr) throws Exception {
        run(host, port, tls, trustAll, autoPreface, autoAck, timeoutMs, frames, tr, responses -> {});
    }

    /** Opens a connection, sends crafted frames, and streams response snapshots to the UI. */
    public static void run(String host, int port, boolean tls, boolean trustAll,
                           boolean autoPreface, boolean autoAck, int timeoutMs,
                           List<byte[]> frames, Trace tr, ResponseListener responseListener) throws Exception {
        run(host, host, port, tls, trustAll, autoPreface, autoAck, timeoutMs, frames, tr, responseListener);
    }

    /**
     * Connect to connectHost while using tlsPeerHost for TLS SNI and HTTPS
     * endpoint identification. This supports Burp requests whose network target
     * is an IP address while the original :authority is a DNS hostname.
     */
    public static void run(String connectHost, String tlsPeerHost, int port, boolean tls, boolean trustAll,
                           boolean autoPreface, boolean autoAck, int timeoutMs,
                           List<byte[]> frames, Trace tr, ResponseListener responseListener) throws Exception {
        run(connectHost, tlsPeerHost, port, tls, trustAll, autoPreface, autoAck, timeoutMs,
                frames, tr, responseListener, true);
    }

    /** Full transport entry point with optional automatic receive-side flow control. */
    public static void run(String connectHost, String tlsPeerHost, int port, boolean tls, boolean trustAll,
                           boolean autoPreface, boolean autoAck, int timeoutMs,
                           List<byte[]> frames, Trace tr, ResponseListener responseListener,
                           boolean autoWindowUpdate) throws Exception {
        Socket sock;
        if (tls) {
            SSLContext ctx = SSLContext.getInstance("TLS");
            if (trustAll) {
                ctx.init(null, new TrustManager[]{new X509TrustManager() {
                    public void checkClientTrusted(X509Certificate[] c, String a) {}
                    public void checkServerTrusted(X509Certificate[] c, String a) {}
                    public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
                }}, new SecureRandom());
            } else {
                ctx.init(null, null, null);
            }
            String peerHost = tlsPeerHost == null || tlsPeerHost.isBlank() ? connectHost : tlsPeerHost.trim();
            Socket tcp = new Socket();
            tcp.connect(new InetSocketAddress(connectHost, port), timeoutMs);
            tr.line("[tcp] connected target=" + connectHost + ":" + port
                    + (peerHost.equalsIgnoreCase(connectHost) ? "" : "; TLS peer/SNI=" + peerHost));
            // The peer host supplied here is used for HTTPS hostname verification.
            // The underlying TCP socket remains connected to connectHost.
            SSLSocket ss = (SSLSocket) ctx.getSocketFactory().createSocket(tcp, peerHost, port, true);
            try {
                ss.setSoTimeout(timeoutMs);
                SSLParameters p = ss.getSSLParameters();
                p.setApplicationProtocols(new String[]{"h2"});
                if (!trustAll) p.setEndpointIdentificationAlgorithm("HTTPS");
                if (!isIpLiteral(peerHost)) {
                    try {
                        p.setServerNames(List.of(new SNIHostName(peerHost)));
                    } catch (IllegalArgumentException invalidSni) {
                        throw new SSLException("invalid TLS SNI hostname '" + peerHost + "': " + invalidSni.getMessage());
                    }
                }
                ss.setSSLParameters(p);
                ss.startHandshake();
                String negotiated = ss.getApplicationProtocol();
                tr.line("[tls] connected, peer=" + peerHost + ", ALPN = " + negotiated);
                if (!"h2".equals(negotiated)) {
                    throw new SSLException("server did not negotiate HTTP/2 via ALPN (negotiated: "
                            + (negotiated == null || negotiated.isEmpty() ? "none" : negotiated) + ")");
                }
                sock = ss;
            } catch (Exception e) {
                try { ss.close(); } catch (Exception ignore) {}
                throw e;
            }
        } else {
            sock = new Socket();
            sock.connect(new InetSocketAddress(connectHost, port), timeoutMs);
            tr.line("[tcp] connected target=" + connectHost + ":" + port + " (cleartext / h2c)");
        }
        sock.setSoTimeout(timeoutMs);
        OutputStream os = sock.getOutputStream();
        InputStream is = sock.getInputStream();

        H2PingTracker pingTracker = new H2PingTracker();
        boolean pingOnlyProbe = H2PingTracker.isPingOnlyProbe(frames);
        boolean hasPreface = !frames.isEmpty() && startsWithPreface(frames.get(0));
        if (autoPreface && !hasPreface) {
            os.write(PREFACE);
            os.write(buildFrame(TYPES.get("SETTINGS"), 0, 0, new byte[0], null));
            tr.line(">> PREFACE + empty SETTINGS (auto)");
        }
        for (byte[] fr : frames) {
            // Register before writing so even an immediate peer ACK can be matched.
            pingTracker.recordOutgoingFrames(fr, System.nanoTime());
            os.write(fr);
            if (startsWithPreface(fr)) tr.line(">> PREFACE");
            else tr.line(">> " + describeFrame(fr, 0, fr.length));
        }
        os.flush();

        byte[] buf = new byte[65536];
        ByteArrayOutputStream acc = new ByteArrayOutputStream();
        HpackDecoder responseHpack = new HpackDecoder();
        applyAdvertisedHeaderTableSize(frames, responseHpack, tr);
        H2ConnectionState connectionState = new H2ConnectionState();
        responseListener.update(connectionState.snapshotResponses());
        // The configured timeout is an inactivity timeout for socket reads. A healthy
        // response may take longer than one timeout interval if DATA keeps arriving.
        // Keep a generous hard ceiling as a final safety bound for endless streams.
        long hardDeadline = System.currentTimeMillis() + Math.max(120_000L, timeoutMs * 10L);
        int settingsType = TYPES.get("SETTINGS");
        int goAwayType = TYPES.get("GOAWAY");
        boolean readTimedOut = false;
        try {
            while (System.currentTimeMillis() < hardDeadline) {
                int n;
                try {
                    n = is.read(buf);
                } catch (SocketTimeoutException e) {
                    readTimedOut = true;
                    tr.line("[read] timed out waiting for additional HTTP/2 frames; any response shown may be partial");
                    break;
                } catch (SocketException e) {
                    tr.line("[network] " + e.getClass().getSimpleName() + ": " + e.getMessage()
                            + " (the peer or an intermediary closed/reset the connection)");
                    break;
                }
                if (n < 0) {
                    tr.line("[peer closed connection]");
                    break;
                }
                if ((long) acc.size() + n > 16_777_224L) {
                    tr.line("[!] response frame buffer limit exceeded (maximum HTTP/2 frame size is 16,777,215 bytes)");
                    break;
                }
                acc.write(buf, 0, n);
                byte[] data = acc.toByteArray();
                int consumed = 0;
                boolean stop = false;
                while (data.length - consumed >= 9) {
                    int length = ((data[consumed] & 0xff) << 16)
                            | ((data[consumed + 1] & 0xff) << 8) | (data[consumed + 2] & 0xff);
                    if (data.length - consumed < 9 + length) break; // wait for more
                    int type = data[consumed + 3] & 0xff;
                    int flags = data[consumed + 4] & 0xff;
                    tr.line("<< " + describeFrame(data, consumed, 9 + length));
                    connectionState.observe(data, consumed, 9 + length, responseHpack, tr::line);
                    if (type == 6) {
                        pingTracker.observeIncomingFrame(data, consumed, 9 + length,
                                System.nanoTime(), tr::line);
                        if (pingOnlyProbe && pingTracker.allAcknowledged()) stop = true;
                    }
                    if (connectionState.responseSnapshotDue())
                        responseListener.update(connectionState.snapshotResponses());
                    if (autoWindowUpdate && type == 0 && length > 0) {
                        long streamId = (((long) (data[consumed + 5] & 0x7f)) << 24)
                                | (((long) (data[consumed + 6] & 0xff)) << 16)
                                | (((long) (data[consumed + 7] & 0xff)) << 8)
                                | (data[consumed + 8] & 0xffL);
                        // HTTP/2 DATA flow control counts the entire DATA payload, including
                        // Pad Length and padding bytes. Restore connection credit every time;
                        // restore stream credit unless END_STREAM has closed the stream.
                        byte[] connectionUpdate = buildWindowUpdateFrame(0, length);
                        os.write(connectionUpdate);
                        connectionState.noteWindowUpdateSent(0, length, tr::line);
                        tr.line(">> WINDOW_UPDATE stream=0 increment=" + length + " (auto receive flow control)");
                        if (streamId != 0 && (flags & 0x1) == 0) {
                            byte[] streamUpdate = buildWindowUpdateFrame(streamId, length);
                            os.write(streamUpdate);
                            connectionState.noteWindowUpdateSent(streamId, length, tr::line);
                            tr.line(">> WINDOW_UPDATE stream=" + streamId + " increment=" + length
                                    + " (auto receive flow control)");
                        }
                        os.flush();
                    }
                    if (autoAck && type == settingsType && (flags & 0x1) == 0) {
                        os.write(buildFrame(settingsType, 0x1, 0, new byte[0], null));
                        os.flush();
                        tr.line(">> SETTINGS ACK (auto)");
                    }
                    if (type == goAwayType) stop = true;
                    consumed += 9 + length;
                }
                byte[] rem = Arrays.copyOfRange(data, consumed, data.length);
                acc.reset();
                acc.write(rem, 0, rem.length);
                if (stop) break;
            }
            if (!readTimedOut && System.currentTimeMillis() >= hardDeadline)
                tr.line("[read] hard response duration limit reached; remaining streams may be partial");
            if (acc.size() > 0)
                tr.line("[read] " + acc.size() + " trailing byte(s) did not form a complete HTTP/2 frame");
        } finally {
            try { sock.close(); } catch (Exception ignore) {}
            responseListener.update(connectionState.snapshotResponses());
        }
        if (pingOnlyProbe && pingTracker.allAcknowledged()) {
            tr.line("[ping] probe completed; all " + pingTracker.acknowledgedCount()
                    + " PING ACK(s) received. No HTTP response is expected for a PING-only sequence.");
        }
        pingTracker.reportSummary(System.nanoTime(), tr::line);
        tr.line(connectionState.summary());
        tr.line("[done]");
    }

}
