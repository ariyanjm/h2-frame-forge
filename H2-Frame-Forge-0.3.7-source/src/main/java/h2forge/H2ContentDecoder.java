package h2forge;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.zip.GZIPInputStream;
import java.util.zip.Inflater;
import java.util.zip.InflaterInputStream;

/** Decodes common HTTP Content-Encoding values without changing the captured wire bytes. */
public final class H2ContentDecoder {
    public static final int DEFAULT_MAX_DECODED_BYTES = 32 * 1024 * 1024;

    public static final class Result {
        public final byte[] body;
        public final boolean decoded;
        public final String encodings;
        public final String error;
        /** True when a compressed stream is still in flight and must not be decoded yet. */
        public final boolean pending;

        private Result(byte[] body, boolean decoded, String encodings, String error) {
            this(body, decoded, encodings, error, false);
        }

        private Result(byte[] body, boolean decoded, String encodings, String error, boolean pending) {
            this.body = body;
            this.decoded = decoded;
            this.encodings = encodings;
            this.error = error;
            this.pending = pending;
        }

        public boolean successful() {
            return error == null;
        }
    }

    private H2ContentDecoder() {}

    /**
     * Decode an HTTP Content-Encoding header. Multiple codings are undone in reverse
     * application order, as required by HTTP semantics. The original bytes are returned
     * unchanged when decoding is unsupported or fails, so the raw capture is never lost.
     */
    public static Result decode(byte[] input, String contentEncoding) {
        return decode(input, contentEncoding, DEFAULT_MAX_DECODED_BYTES);
    }

    /**
     * Decode only after the HTTP/2 response body is complete. GZIPInputStream and
     * InflaterInputStream correctly report EOF for a still-arriving DATA sequence;
     * treating that as a corrupt response caused false errors on partial snapshots.
     */
    public static Result decode(byte[] input, String contentEncoding, boolean responseComplete) {
        byte[] original = input == null ? new byte[0] : input;
        boolean compressed = contentEncoding != null && !contentEncoding.isBlank()
                && !contentEncoding.trim().equalsIgnoreCase("identity");
        if (compressed && !responseComplete) {
            return new Result(original, false, contentEncoding.trim(), null, true);
        }
        return decode(original, contentEncoding, DEFAULT_MAX_DECODED_BYTES);
    }

    public static Result decode(byte[] input, String contentEncoding, int maxDecodedBytes) {
        byte[] original = input == null ? new byte[0] : input;
        if (contentEncoding == null || contentEncoding.isBlank()
                || contentEncoding.trim().equalsIgnoreCase("identity")) {
            return new Result(original, false, "identity", null);
        }

        int limit = maxDecodedBytes > 0 ? maxDecodedBytes : DEFAULT_MAX_DECODED_BYTES;
        List<String> codings = new ArrayList<>();
        for (String token : contentEncoding.split(",")) {
            String coding = token.trim().toLowerCase(Locale.ROOT);
            if (!coding.isEmpty() && !coding.equals("identity")) codings.add(coding);
        }
        if (codings.isEmpty()) return new Result(original, false, "identity", null);

        byte[] current = original;
        try {
            for (int i = codings.size() - 1; i >= 0; i--) {
                String coding = codings.get(i);
                switch (coding) {
                    case "gzip":
                    case "x-gzip":
                        current = readBounded(new GZIPInputStream(new ByteArrayInputStream(current)), limit);
                        break;
                    case "deflate":
                        current = inflate(current, limit);
                        break;
                    case "br":
                        return new Result(original, false, String.join(", ", codings),
                                "The server used Brotli (br), which this build cannot decode. "
                                + "For an automatically generated request, enable "
                                + "'Prefer gzip/deflate (avoid Brotli)' and reload the request. "
                                + "The original compressed bytes remain available in Raw/Hex.");
                    default:
                        return new Result(original, false, String.join(", ", codings),
                                "Unsupported Content-Encoding: " + coding
                                + ". The original response bytes remain available in Raw/Hex.");
                }
            }
            return new Result(current, true, String.join(", ", codings), null);
        } catch (IOException | RuntimeException e) {
            String message = e.getMessage();
            if (message == null || message.isBlank()) message = e.getClass().getSimpleName();
            return new Result(original, false, String.join(", ", codings),
                    "Could not decode Content-Encoding '" + String.join(", ", codings) + "': " + message
                    + ". The original response bytes remain available in Raw/Hex.");
        }
    }

    private static byte[] inflate(byte[] input, int limit) throws IOException {
        IOException zlibFailure;
        try {
            return readBounded(new InflaterInputStream(new ByteArrayInputStream(input)), limit);
        } catch (IOException e) {
            zlibFailure = e;
        }
        // A few servers send raw DEFLATE despite the historical ambiguity in the format.
        try (InflaterInputStream stream = new InflaterInputStream(
                new ByteArrayInputStream(input), new Inflater(true))) {
            return readBounded(stream, limit);
        } catch (IOException rawFailure) {
            rawFailure.addSuppressed(zlibFailure);
            throw rawFailure;
        }
    }

    private static byte[] readBounded(InputStream input, int limit) throws IOException {
        try (InputStream in = input; ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            byte[] buffer = new byte[8192];
            int total = 0;
            int count;
            while ((count = in.read(buffer)) != -1) {
                if (count == 0) continue;
                if (total > limit - count) {
                    throw new IOException("decoded body exceeds the " + limit + " byte safety limit");
                }
                out.write(buffer, 0, count);
                total += count;
            }
            return out.toByteArray();
        }
    }
}
