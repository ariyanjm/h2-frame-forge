package h2forge;

import burp.api.montoya.http.message.requests.HttpRequest;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Consumer;

/**
 * Shares raw-socket H2 Frame Forge results with the response-editor tab in Burp.
 * Results are keyed by the exact request supplied by Burp, not just by URL, so
 * separate Repeater requests to the same endpoint do not overwrite one another.
 */
public final class H2ResponseStore {
    private static final int MAX_ENTRIES = 12;
    private static final long MAX_STORED_BODY_BYTES = 32L * 1024L * 1024L;

    private final Map<String, List<H2ConnectionState.ResponseSnapshot>> results =
            new LinkedHashMap<>(16, 0.75f, true);
    private final Map<String, Long> entryBytes = new LinkedHashMap<>();
    private final Map<String, CopyOnWriteArrayList<Consumer<List<H2ConnectionState.ResponseSnapshot>>>> listeners =
            new ConcurrentHashMap<>();
    private long storedBodyBytes;

    public static String requestKey(HttpRequest request) {
        if (request == null) return "";
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            digest.update(request.url().getBytes(StandardCharsets.UTF_8));
            digest.update((byte) 0);
            digest.update(request.method().getBytes(StandardCharsets.UTF_8));
            digest.update((byte) 0);
            digest.update(request.toByteArray().getBytes());
            byte[] hash = digest.digest();
            StringBuilder key = new StringBuilder(hash.length * 2);
            for (byte b : hash) key.append(String.format("%02x", b & 0xff));
            return key.toString();
        } catch (NoSuchAlgorithmException impossible) {
            throw new IllegalStateException("SHA-256 is unavailable", impossible);
        }
    }

    public void publish(HttpRequest request, List<H2ConnectionState.ResponseSnapshot> snapshots) {
        if (request == null) return;
        String key = requestKey(request);
        List<H2ConnectionState.ResponseSnapshot> immutable = snapshots == null
                ? List.of() : List.copyOf(snapshots);
        long bytes = bodyBytes(immutable);
        synchronized (results) {
            Long oldBytes = entryBytes.put(key, bytes);
            if (oldBytes != null) storedBodyBytes -= oldBytes;
            results.put(key, immutable);
            storedBodyBytes += bytes;
            evictOldEntries();
        }
        CopyOnWriteArrayList<Consumer<List<H2ConnectionState.ResponseSnapshot>>> subscribers = listeners.get(key);
        if (subscribers != null) {
            for (Consumer<List<H2ConnectionState.ResponseSnapshot>> subscriber : subscribers) {
                try { subscriber.accept(immutable); } catch (RuntimeException ignored) {}
            }
        }
    }

    public List<H2ConnectionState.ResponseSnapshot> get(String key) {
        synchronized (results) {
            List<H2ConnectionState.ResponseSnapshot> value = results.get(key);
            return value == null ? List.of() : value;
        }
    }

    public void subscribe(String key, Consumer<List<H2ConnectionState.ResponseSnapshot>> listener) {
        if (key == null || key.isBlank() || listener == null) return;
        listeners.computeIfAbsent(key, ignored -> new CopyOnWriteArrayList<>()).addIfAbsent(listener);
        listener.accept(get(key));
    }

    public void unsubscribe(String key, Consumer<List<H2ConnectionState.ResponseSnapshot>> listener) {
        if (key == null || listener == null) return;
        CopyOnWriteArrayList<Consumer<List<H2ConnectionState.ResponseSnapshot>>> subscribers = listeners.get(key);
        if (subscribers == null) return;
        subscribers.remove(listener);
        if (subscribers.isEmpty()) listeners.remove(key, subscribers);
    }

    private void evictOldEntries() {
        while (results.size() > MAX_ENTRIES || storedBodyBytes > MAX_STORED_BODY_BYTES) {
            String eldest = results.keySet().iterator().next();
            results.remove(eldest);
            Long bytes = entryBytes.remove(eldest);
            if (bytes != null) storedBodyBytes -= bytes;
        }
    }

    private static long bodyBytes(List<H2ConnectionState.ResponseSnapshot> snapshots) {
        long total = 0;
        for (H2ConnectionState.ResponseSnapshot snapshot : snapshots) {
            total += snapshot.body.length;
        }
        return total;
    }
}
