package h2forge;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Stateful RFC 7541 HPACK decoder for response header blocks.
 * Supports the static table, dynamic table, all literal representations,
 * dynamic table size updates, and the complete HPACK Huffman alphabet.
 */
public final class HpackDecoder {
    private static final String[][] STATIC_TABLE = {
        {":authority", ""}, {":method", "GET"}, {":method", "POST"},
        {":path", "/"}, {":path", "/index.html"}, {":scheme", "http"},
        {":scheme", "https"}, {":status", "200"}, {":status", "204"},
        {":status", "206"}, {":status", "304"}, {":status", "400"},
        {":status", "404"}, {":status", "500"}, {"accept-charset", ""},
        {"accept-encoding", "gzip, deflate"}, {"accept-language", ""},
        {"accept-ranges", ""}, {"accept", ""}, {"access-control-allow-origin", ""},
        {"age", ""}, {"allow", ""}, {"authorization", ""}, {"cache-control", ""},
        {"content-disposition", ""}, {"content-encoding", ""}, {"content-language", ""},
        {"content-length", ""}, {"content-location", ""}, {"content-range", ""},
        {"content-type", ""}, {"cookie", ""}, {"date", ""}, {"etag", ""},
        {"expect", ""}, {"expires", ""}, {"from", ""}, {"host", ""},
        {"if-match", ""}, {"if-modified-since", ""}, {"if-none-match", ""},
        {"if-range", ""}, {"if-unmodified-since", ""}, {"last-modified", ""},
        {"link", ""}, {"location", ""}, {"max-forwards", ""}, {"proxy-authenticate", ""},
        {"proxy-authorization", ""}, {"range", ""}, {"referer", ""}, {"refresh", ""},
        {"retry-after", ""}, {"server", ""}, {"set-cookie", ""}, {"strict-transport-security", ""},
        {"transfer-encoding", ""}, {"user-agent", ""}, {"vary", ""}, {"via", ""},
        {"www-authenticate", ""}
    };

    // HPACK Huffman code table defined by RFC 7541 Appendix B.
    private static final int[] HUFFMAN_CODES = { 0x00001ff8, 0x007fffd8, 0x0fffffe2, 0x0fffffe3, 0x0fffffe4, 0x0fffffe5, 0x0fffffe6, 0x0fffffe7, 0x0fffffe8, 0x00ffffea, 0x3ffffffc, 0x0fffffe9, 0x0fffffea, 0x3ffffffd, 0x0fffffeb, 0x0fffffec, 0x0fffffed, 0x0fffffee, 0x0fffffef, 0x0ffffff0, 0x0ffffff1, 0x0ffffff2, 0x3ffffffe, 0x0ffffff3, 0x0ffffff4, 0x0ffffff5, 0x0ffffff6, 0x0ffffff7, 0x0ffffff8, 0x0ffffff9, 0x0ffffffa, 0x0ffffffb, 0x00000014, 0x000003f8, 0x000003f9, 0x00000ffa, 0x00001ff9, 0x00000015, 0x000000f8, 0x000007fa, 0x000003fa, 0x000003fb, 0x000000f9, 0x000007fb, 0x000000fa, 0x00000016, 0x00000017, 0x00000018, 0x00000000, 0x00000001, 0x00000002, 0x00000019, 0x0000001a, 0x0000001b, 0x0000001c, 0x0000001d, 0x0000001e, 0x0000001f, 0x0000005c, 0x000000fb, 0x00007ffc, 0x00000020, 0x00000ffb, 0x000003fc, 0x00001ffa, 0x00000021, 0x0000005d, 0x0000005e, 0x0000005f, 0x00000060, 0x00000061, 0x00000062, 0x00000063, 0x00000064, 0x00000065, 0x00000066, 0x00000067, 0x00000068, 0x00000069, 0x0000006a, 0x0000006b, 0x0000006c, 0x0000006d, 0x0000006e, 0x0000006f, 0x00000070, 0x00000071, 0x00000072, 0x000000fc, 0x00000073, 0x000000fd, 0x00001ffb, 0x0007fff0, 0x00001ffc, 0x00003ffc, 0x00000022, 0x00007ffd, 0x00000003, 0x00000023, 0x00000004, 0x00000024, 0x00000005, 0x00000025, 0x00000026, 0x00000027, 0x00000006, 0x00000074, 0x00000075, 0x00000028, 0x00000029, 0x0000002a, 0x00000007, 0x0000002b, 0x00000076, 0x0000002c, 0x00000008, 0x00000009, 0x0000002d, 0x00000077, 0x00000078, 0x00000079, 0x0000007a, 0x0000007b, 0x00007ffe, 0x000007fc, 0x00003ffd, 0x00001ffd, 0x0ffffffc, 0x000fffe6, 0x003fffd2, 0x000fffe7, 0x000fffe8, 0x003fffd3, 0x003fffd4, 0x003fffd5, 0x007fffd9, 0x003fffd6, 0x007fffda, 0x007fffdb, 0x007fffdc, 0x007fffdd, 0x007fffde, 0x00ffffeb, 0x007fffdf, 0x00ffffec, 0x00ffffed, 0x003fffd7, 0x007fffe0, 0x00ffffee, 0x007fffe1, 0x007fffe2, 0x007fffe3, 0x007fffe4, 0x001fffdc, 0x003fffd8, 0x007fffe5, 0x003fffd9, 0x007fffe6, 0x007fffe7, 0x00ffffef, 0x003fffda, 0x001fffdd, 0x000fffe9, 0x003fffdb, 0x003fffdc, 0x007fffe8, 0x007fffe9, 0x001fffde, 0x007fffea, 0x003fffdd, 0x003fffde, 0x00fffff0, 0x001fffdf, 0x003fffdf, 0x007fffeb, 0x007fffec, 0x001fffe0, 0x001fffe1, 0x003fffe0, 0x001fffe2, 0x007fffed, 0x003fffe1, 0x007fffee, 0x007fffef, 0x000fffea, 0x003fffe2, 0x003fffe3, 0x003fffe4, 0x007ffff0, 0x003fffe5, 0x003fffe6, 0x007ffff1, 0x03ffffe0, 0x03ffffe1, 0x000fffeb, 0x0007fff1, 0x003fffe7, 0x007ffff2, 0x003fffe8, 0x01ffffec, 0x03ffffe2, 0x03ffffe3, 0x03ffffe4, 0x07ffffde, 0x07ffffdf, 0x03ffffe5, 0x00fffff1, 0x01ffffed, 0x0007fff2, 0x001fffe3, 0x03ffffe6, 0x07ffffe0, 0x07ffffe1, 0x03ffffe7, 0x07ffffe2, 0x00fffff2, 0x001fffe4, 0x001fffe5, 0x03ffffe8, 0x03ffffe9, 0x0ffffffd, 0x07ffffe3, 0x07ffffe4, 0x07ffffe5, 0x000fffec, 0x00fffff3, 0x000fffed, 0x001fffe6, 0x003fffe9, 0x001fffe7, 0x001fffe8, 0x007ffff3, 0x003fffea, 0x003fffeb, 0x01ffffee, 0x01ffffef, 0x00fffff4, 0x00fffff5, 0x03ffffea, 0x007ffff4, 0x03ffffeb, 0x07ffffe6, 0x03ffffec, 0x03ffffed, 0x07ffffe7, 0x07ffffe8, 0x07ffffe9, 0x07ffffea, 0x07ffffeb, 0x0ffffffe, 0x07ffffec, 0x07ffffed, 0x07ffffee, 0x07ffffef, 0x07fffff0, 0x03ffffee, 0x3fffffff };
    private static final byte[] HUFFMAN_LENGTHS = { 13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 28, 6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6, 5, 5, 5, 6, 6, 6, 6, 6, 6, 6, 7, 8, 15, 6, 12, 10, 13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6, 15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6, 6, 5, 6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15, 11, 14, 13, 28, 20, 22, 20, 20, 22, 22, 22, 23, 22, 23, 23, 23, 23, 23, 24, 23, 24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24, 22, 21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23, 21, 21, 22, 21, 23, 22, 23, 23, 20, 22, 22, 22, 23, 22, 22, 23, 26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25, 19, 21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27, 20, 24, 20, 21, 22, 21, 21, 23, 22, 22, 25, 25, 24, 24, 26, 23, 26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26, 30 };
    private static final HuffmanNode HUFFMAN_ROOT = buildHuffmanTree();

    private static final class Entry {
        final String name;
        final String value;
        final int size;
        Entry(String name, String value) {
            this.name = name;
            this.value = value;
            this.size = 32 + name.getBytes(StandardCharsets.ISO_8859_1).length
                    + value.getBytes(StandardCharsets.ISO_8859_1).length;
        }
    }

    public static final class HeaderField {
        public final String name;
        public final String value;
        HeaderField(String name, String value) { this.name = name; this.value = value; }
        @Override public String toString() { return name + ": " + value; }
    }

    private static final class HuffmanNode {
        HuffmanNode zero;
        HuffmanNode one;
        int symbol = -1;
    }

    private final List<Entry> dynamicTable = new ArrayList<>(); // newest first
    private int dynamicTableSize;
    private int dynamicTableCapacity = 4096;
    private int allowedMaxDynamicTableSize = 4096;

    /** Sets the maximum capacity permitted by the peer settings sent by this client. */
    public void setMaxDynamicTableSize(int value) {
        if (value < 0 || value > 16_777_216)
            throw new IllegalArgumentException("HPACK table size must be 0..16777216 (local safety limit)");
        allowedMaxDynamicTableSize = value;
        if (dynamicTableCapacity > value) dynamicTableCapacity = value;
        evict();
    }

    public List<HeaderField> decode(byte[] block) {
        Cursor c = new Cursor(block);
        List<HeaderField> headers = new ArrayList<>();
        boolean sawHeader = false;
        while (c.remaining() > 0) {
            int first = c.peek();
            if ((first & 0x80) != 0) { // indexed field representation
                int index = c.readInt(7);
                Entry e = entry(index);
                headers.add(new HeaderField(e.name, e.value));
                sawHeader = true;
            } else if ((first & 0x40) != 0) { // literal with incremental indexing
                int nameIndex = c.readInt(6);
                String name = nameIndex == 0 ? c.readString() : entry(nameIndex).name;
                String value = c.readString();
                Entry e = new Entry(name, value);
                add(e);
                headers.add(new HeaderField(name, value));
                sawHeader = true;
            } else if ((first & 0x20) != 0) { // dynamic table size update
                if (sawHeader)
                    throw new IllegalArgumentException("HPACK table size update after a header field");
                int size = c.readInt(5);
                if (size > allowedMaxDynamicTableSize)
                    throw new IllegalArgumentException("HPACK table size update exceeds allowed maximum: " + size);
                dynamicTableCapacity = size;
                evict();
            } else { // literal without indexing / never indexed
                int nameIndex = c.readInt(4);
                String name = nameIndex == 0 ? c.readString() : entry(nameIndex).name;
                String value = c.readString();
                headers.add(new HeaderField(name, value));
                sawHeader = true;
            }
        }
        return headers;
    }

    private Entry entry(int index) {
        if (index <= 0) throw new IllegalArgumentException("invalid HPACK index 0");
        if (index <= STATIC_TABLE.length) {
            String[] e = STATIC_TABLE[index - 1];
            return new Entry(e[0], e[1]);
        }
        int dynamicIndex = index - STATIC_TABLE.length - 1;
        if (dynamicIndex < 0 || dynamicIndex >= dynamicTable.size())
            throw new IllegalArgumentException("HPACK index out of range: " + index);
        return dynamicTable.get(dynamicIndex);
    }

    private void add(Entry entry) {
        if (entry.size > dynamicTableCapacity) {
            dynamicTable.clear();
            dynamicTableSize = 0;
            return;
        }
        dynamicTable.add(0, entry);
        dynamicTableSize += entry.size;
        evict();
    }

    private void evict() {
        while (dynamicTableSize > dynamicTableCapacity && !dynamicTable.isEmpty()) {
            Entry removed = dynamicTable.remove(dynamicTable.size() - 1);
            dynamicTableSize -= removed.size;
        }
    }

    private static final class Cursor {
        final byte[] data;
        int pos;
        Cursor(byte[] data) { this.data = data; }
        int remaining() { return data.length - pos; }
        int peek() {
            if (remaining() < 1) throw new IllegalArgumentException("truncated HPACK block");
            return data[pos] & 0xff;
        }
        int read() {
            int v = peek();
            pos++;
            return v;
        }
        int readInt(int prefixBits) {
            int mask = (1 << prefixBits) - 1;
            int value = read() & mask;
            if (value < mask) return value;
            long result = value;
            int shift = 0;
            while (true) {
                int b = read();
                long part = ((long) (b & 0x7f)) << shift;
                if (part > Integer.MAX_VALUE - result)
                    throw new IllegalArgumentException("HPACK integer overflow");
                result += part;
                if ((b & 0x80) == 0) return (int) result;
                shift += 7;
                if (shift > 28) throw new IllegalArgumentException("HPACK integer overflow");
            }
        }
        String readString() {
            int first = peek();
            boolean huffman = (first & 0x80) != 0;
            int length = readInt(7);
            if (length < 0 || length > remaining())
                throw new IllegalArgumentException("truncated HPACK string (length=" + length + ")");
            byte[] value = new byte[length];
            System.arraycopy(data, pos, value, 0, length);
            pos += length;
            byte[] decoded = huffman ? decodeHuffman(value) : value;
            // HPACK strings are octet sequences, not inherently UTF-8 text. Keep a
            // one-byte-to-one-character representation internally so dynamic-table
            // size accounting remains exact even for non-UTF-8 header octets.
            return new String(decoded, StandardCharsets.ISO_8859_1);
        }
    }

    /** Best-effort UTF-8 display while retaining exact octets internally. */
    public static String display(String wireValue) {
        byte[] bytes = wireValue.getBytes(StandardCharsets.ISO_8859_1);
        try {
            return StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(java.nio.charset.CodingErrorAction.REPORT)
                    .onUnmappableCharacter(java.nio.charset.CodingErrorAction.REPORT)
                    .decode(java.nio.ByteBuffer.wrap(bytes)).toString();
        } catch (java.nio.charset.CharacterCodingException ignored) {
            return wireValue;
        }
    }

    private static HuffmanNode buildHuffmanTree() {
        HuffmanNode root = new HuffmanNode();
        for (int symbol = 0; symbol < HUFFMAN_CODES.length; symbol++) {
            int code = HUFFMAN_CODES[symbol];
            int bits = HUFFMAN_LENGTHS[symbol] & 0xff;
            HuffmanNode node = root;
            for (int i = bits - 1; i >= 0; i--) {
                boolean one = ((code >>> i) & 1) != 0;
                if (one) {
                    if (node.one == null) node.one = new HuffmanNode();
                    node = node.one;
                } else {
                    if (node.zero == null) node.zero = new HuffmanNode();
                    node = node.zero;
                }
            }
            node.symbol = symbol;
        }
        return root;
    }

    private static byte[] decodeHuffman(byte[] encoded) {
        ByteArrayOutputStream out = new ByteArrayOutputStream(encoded.length * 2);
        HuffmanNode node = HUFFMAN_ROOT;
        int tailBits = 0;
        int tailValue = 0;
        for (byte b : encoded) {
            int value = b & 0xff;
            for (int bit = 7; bit >= 0; bit--) {
                int next = (value >>> bit) & 1;
                node = next == 0 ? node.zero : node.one;
                if (node == null) throw new IllegalArgumentException("invalid HPACK Huffman code");
                tailBits++;
                tailValue = ((tailValue << 1) | next) & 0xff;
                if (node.symbol >= 0) {
                    if (node.symbol == 256)
                        throw new IllegalArgumentException("HPACK Huffman EOS symbol is not valid in a string");
                    out.write(node.symbol);
                    node = HUFFMAN_ROOT;
                    tailBits = 0;
                    tailValue = 0;
                }
            }
        }
        // RFC 7541: padding is at most 7 one-bits, i.e. a prefix of EOS.
        if (tailBits > 7 || (tailBits > 0 && tailValue != ((1 << tailBits) - 1)))
            throw new IllegalArgumentException("invalid HPACK Huffman padding");
        return out.toByteArray();
    }
}
