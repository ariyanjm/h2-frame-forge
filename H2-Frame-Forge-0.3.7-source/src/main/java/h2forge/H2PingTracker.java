package h2forge;

import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;

/** Tracks outgoing HTTP/2 PING probes and matches their ACKs by the 8-byte opaque payload. */
public final class H2PingTracker {
    private static final class PendingPing {
        final String payload;
        final long sentAtNanos;

        PendingPing(String payload, long sentAtNanos) {
            this.payload = payload;
            this.sentAtNanos = sentAtNanos;
        }
    }

    private final List<PendingPing> pending = new ArrayList<>();
    private long sentCount;
    private long acknowledgedCount;
    private long unmatchedAckCount;
    private double minRttMs = Double.POSITIVE_INFINITY;
    private double maxRttMs;
    private double totalRttMs;
    private String latestAckSummary;

    /**
     * Register valid client PING requests contained in a byte sequence.
     * A PING is tracked only when it has stream 0, an 8-byte payload, and ACK clear.
     */
    public synchronized int recordOutgoingFrames(byte[] bytes, long sentAtNanos) {
        if (bytes == null || bytes.length == 0) return 0;
        int offset = H2Engine.startsWithPreface(bytes) ? H2Engine.PREFACE.length : 0;
        int registered = 0;
        while (bytes.length - offset >= 9) {
            int length = u24(bytes, offset);
            if (bytes.length - offset < 9 + length) break;
            int type = bytes[offset + 3] & 0xff;
            int flags = bytes[offset + 4] & 0xff;
            long stream = u31(bytes, offset + 5);
            if (type == 6 && (flags & 0x1) == 0 && stream == 0 && length == 8) {
                String payload = H2Engine.hex(bytes, offset + 9, 8);
                pending.add(new PendingPing(payload, sentAtNanos));
                sentCount++;
                registered++;
            }
            offset += 9 + length;
        }
        return registered;
    }

    /**
     * Observe one complete incoming frame. Returns true when it matched a pending
     * PING probe and its ACK was recorded.
     */
    public synchronized boolean observeIncomingFrame(byte[] frame, int offset, int frameSize,
                                                      long receivedAtNanos, H2Engine.Trace trace) {
        if (frame == null || frameSize < 9 || offset < 0 || offset + frameSize > frame.length)
            return false;
        int length = u24(frame, offset);
        int type = frame[offset + 3] & 0xff;
        if (type != 6) return false;

        int flags = frame[offset + 4] & 0xff;
        long stream = u31(frame, offset + 5);
        if (length != 8 || frameSize < 17 || stream != 0) {
            trace.line("[ping] malformed PING frame received (expected stream=0 and payload length=8)");
            return false;
        }

        String payload = H2Engine.hex(frame, offset + 9, 8);
        if ((flags & 0x1) == 0) {
            trace.line("[ping] peer sent a PING request payload=" + payload
                    + "; automatic peer-PING acknowledgment is not enabled");
            return false;
        }

        for (Iterator<PendingPing> it = pending.iterator(); it.hasNext();) {
            PendingPing probe = it.next();
            if (!probe.payload.equals(payload)) continue;
            it.remove();
            double rttMs = Math.max(0L, receivedAtNanos - probe.sentAtNanos) / 1_000_000.0;
            acknowledgedCount++;
            minRttMs = Math.min(minRttMs, rttMs);
            maxRttMs = Math.max(maxRttMs, rttMs);
            totalRttMs += rttMs;
            latestAckSummary = String.format(Locale.ROOT,
                    "PING ACK received · RTT %.3f ms · payload=%s", rttMs, payload);
            trace.line(String.format(Locale.ROOT,
                    "[ping] ACK received payload=%s RTT=%.3f ms (%d/%d acknowledged)",
                    payload, rttMs, acknowledgedCount, sentCount));
            return true;
        }

        unmatchedAckCount++;
        trace.line("[ping] unmatched ACK received payload=" + payload
                + " (no outstanding client PING has this payload)");
        return false;
    }

    public synchronized boolean hasProbes() {
        return sentCount > 0;
    }

    public synchronized boolean allAcknowledged() {
        return sentCount > 0 && pending.isEmpty() && acknowledgedCount == sentCount;
    }

    public synchronized long sentCount() {
        return sentCount;
    }

    public synchronized long acknowledgedCount() {
        return acknowledgedCount;
    }

    public synchronized int pendingCount() {
        return pending.size();
    }

    public synchronized String latestAckSummary() {
        return latestAckSummary;
    }

    /** Emit per-probe missing-ACK diagnostics and aggregate timing statistics. */
    public synchronized void reportSummary(long finishedAtNanos, H2Engine.Trace trace) {
        if (sentCount == 0) return;
        for (PendingPing probe : pending) {
            double elapsedMs = Math.max(0L, finishedAtNanos - probe.sentAtNanos) / 1_000_000.0;
            trace.line(String.format(Locale.ROOT,
                    "[ping] no ACK received for payload=%s (elapsed %.3f ms)", probe.payload, elapsedMs));
        }
        if (acknowledgedCount > 0) {
            double average = totalRttMs / acknowledgedCount;
            trace.line(String.format(Locale.ROOT,
                    "[ping] summary: sent=%d, acknowledged=%d, pending=%d, unmatched-ACKs=%d, RTT min/avg/max=%.3f/%.3f/%.3f ms",
                    sentCount, acknowledgedCount, pending.size(), unmatchedAckCount,
                    minRttMs, average, maxRttMs));
        } else {
            trace.line(String.format(Locale.ROOT,
                    "[ping] summary: sent=%d, acknowledged=0, pending=%d, unmatched-ACKs=%d",
                    sentCount, pending.size(), unmatchedAckCount));
        }
    }

    /** True when a sequence probes PING but does not open or carry an HTTP stream. */
    public static boolean isPingOnlyProbe(List<byte[]> frames) {
        boolean hasPingRequest = false;
        boolean hasApplicationStreamFrame = false;
        if (frames == null) return false;
        for (byte[] bytes : frames) {
            if (bytes == null) continue;
            int offset = H2Engine.startsWithPreface(bytes) ? H2Engine.PREFACE.length : 0;
            while (bytes.length - offset >= 9) {
                int length = u24(bytes, offset);
                if (bytes.length - offset < 9 + length) break;
                int type = bytes[offset + 3] & 0xff;
                int flags = bytes[offset + 4] & 0xff;
                long stream = u31(bytes, offset + 5);
                if (type == 6 && stream == 0 && length == 8 && (flags & 0x1) == 0)
                    hasPingRequest = true;
                if (stream != 0 && (type == 0 || type == 1 || type == 5 || type == 9))
                    hasApplicationStreamFrame = true;
                offset += 9 + length;
            }
        }
        return hasPingRequest && !hasApplicationStreamFrame;
    }

    private static int u24(byte[] bytes, int offset) {
        return ((bytes[offset] & 0xff) << 16)
                | ((bytes[offset + 1] & 0xff) << 8)
                | (bytes[offset + 2] & 0xff);
    }

    private static long u31(byte[] bytes, int offset) {
        return (((long) (bytes[offset] & 0x7f)) << 24)
                | (((long) (bytes[offset + 1] & 0xff)) << 16)
                | (((long) (bytes[offset + 2] & 0xff)) << 8)
                | (bytes[offset + 3] & 0xffL);
    }
}
