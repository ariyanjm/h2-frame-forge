package h2forge;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/** Lightweight regression checks; run with ./test.sh. */
public final class SelfTest {
    private static int assertions;

    public static void main(String[] args) {
        testHpackHuffmanAndDynamicTable();
        testAutomaticStreamIds();
        testFuzzVariants();
        testConnectionStateAndHeaderDecoding();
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
