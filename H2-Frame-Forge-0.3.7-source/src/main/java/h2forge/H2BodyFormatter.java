package h2forge;

/** Dependency-free structured response formatter used by the response Pretty tab. */
public final class H2BodyFormatter {
    private H2BodyFormatter() {}

    /**
     * Pretty-print common structured response formats for display only. The caller
     * retains the original response bytes for Raw/Hex and export operations.
     */
    public static String pretty(String source, String contentType) {
        if (source == null || source.isBlank()) return source == null ? "" : source;
        String type = contentType == null ? "" : contentType.toLowerCase(java.util.Locale.ROOT);
        String candidate = source.startsWith("\uFEFF") ? source.substring(1) : source;
        String trimmed = candidate.stripLeading();

        if (type.contains("json") || trimmed.startsWith("{") || trimmed.startsWith("[")) {
            String formatted = prettyJson(candidate);
            return formatted;
        }
        if (type.contains("html") || looksLikeHtml(trimmed)) {
            return prettyHtml(candidate);
        }
        if (type.contains("xml") || trimmed.startsWith("<?xml")) {
            return prettyXml(candidate);
        }
        if (type.contains("text/css") || type.endsWith("/css")) {
            return prettyCss(candidate);
        }
        if (type.contains("application/x-www-form-urlencoded")) {
            return prettyForm(candidate);
        }
        return source;
    }

    private static boolean looksLikeHtml(String text) {
        String lower = text.length() > 512 ? text.substring(0, 512).toLowerCase(java.util.Locale.ROOT)
                : text.toLowerCase(java.util.Locale.ROOT);
        return lower.startsWith("<!doctype html") || lower.startsWith("<html")
                || lower.startsWith("<head") || lower.startsWith("<body");
    }

    private static String prettyXml(String source) {
        try {
            javax.xml.parsers.DocumentBuilderFactory factory = javax.xml.parsers.DocumentBuilderFactory.newInstance();
            factory.setNamespaceAware(true);
            factory.setXIncludeAware(false);
            factory.setExpandEntityReferences(false);
            factory.setFeature(javax.xml.XMLConstants.FEATURE_SECURE_PROCESSING, true);
            factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
            factory.setFeature("http://xml.org/sax/features/external-general-entities", false);
            factory.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
            factory.setAttribute(javax.xml.XMLConstants.ACCESS_EXTERNAL_DTD, "");
            factory.setAttribute(javax.xml.XMLConstants.ACCESS_EXTERNAL_SCHEMA, "");
            org.w3c.dom.Document document = factory.newDocumentBuilder().parse(
                    new org.xml.sax.InputSource(new java.io.StringReader(source)));

            javax.xml.transform.TransformerFactory transformers = javax.xml.transform.TransformerFactory.newInstance();
            transformers.setFeature(javax.xml.XMLConstants.FEATURE_SECURE_PROCESSING, true);
            transformers.setAttribute(javax.xml.XMLConstants.ACCESS_EXTERNAL_DTD, "");
            transformers.setAttribute(javax.xml.XMLConstants.ACCESS_EXTERNAL_STYLESHEET, "");
            javax.xml.transform.Transformer transformer = transformers.newTransformer();
            transformer.setOutputProperty(javax.xml.transform.OutputKeys.INDENT, "yes");
            transformer.setOutputProperty(javax.xml.transform.OutputKeys.ENCODING, "UTF-8");
            transformer.setOutputProperty(javax.xml.transform.OutputKeys.OMIT_XML_DECLARATION,
                    source.stripLeading().startsWith("<?xml") ? "no" : "yes");
            transformer.setOutputProperty("{http://xml.apache.org/xslt}indent-amount", "2");
            java.io.StringWriter writer = new java.io.StringWriter();
            transformer.transform(new javax.xml.transform.dom.DOMSource(document),
                    new javax.xml.transform.stream.StreamResult(writer));
            return writer.toString();
        } catch (Exception ignored) {
            return source;
        }
    }

    /** Basic display formatter for HTML. It separates markup tokens while preserving text content. */
    private static String prettyHtml(String source) {
        StringBuilder out = new StringBuilder(source.length() + 64);
        int index = 0;
        int depth = 0;
        while (index < source.length()) {
            if (source.startsWith("<!--", index)) {
                int end = source.indexOf("-->", index + 4);
                end = end < 0 ? source.length() : end + 3;
                appendIndented(out, source.substring(index, end).trim(), depth);
                index = end;
                continue;
            }
            char current = source.charAt(index);
            if (current != '<') {
                int next = source.indexOf('<', index);
                if (next < 0) next = source.length();
                String text = source.substring(index, next);
                if (!text.isBlank()) appendIndented(out, text.trim(), depth);
                index = next;
                continue;
            }

            int end = findTagEnd(source, index);
            if (end < 0) {
                appendIndented(out, source.substring(index).trim(), depth);
                break;
            }
            String tag = source.substring(index, end + 1).trim();
            String lower = tag.toLowerCase(java.util.Locale.ROOT);
            boolean closing = lower.matches("(?s)^</\\s*[a-z][^>]*>$");
            String name = tagName(lower);
            if (closing) depth = Math.max(0, depth - 1);
            appendIndented(out, tag, depth);

            boolean selfClosing = lower.endsWith("/>") || isVoidHtmlTag(name)
                    || lower.startsWith("<!") || lower.startsWith("<?");
            index = end + 1;
            if (!closing && !selfClosing) {
                depth++;
                if ("script".equals(name) || "style".equals(name)) {
                    int close = indexOfIgnoreCase(source, "</" + name, index);
                    if (close > index) {
                        String raw = source.substring(index, close);
                        if (!raw.isBlank()) appendIndented(out, raw.trim(), depth);
                        index = close;
                    }
                }
            }
        }
        return out.toString();
    }

    private static int findTagEnd(String source, int start) {
        char quote = 0;
        for (int i = start + 1; i < source.length(); i++) {
            char ch = source.charAt(i);
            if (quote != 0) {
                if (ch == quote) quote = 0;
            } else if (ch == '\'' || ch == '"') {
                quote = ch;
            } else if (ch == '>') {
                return i;
            }
        }
        return -1;
    }

    private static String tagName(String tag) {
        int start = 1;
        while (start < tag.length() && (tag.charAt(start) == '/' || Character.isWhitespace(tag.charAt(start)))) start++;
        int end = start;
        while (end < tag.length() && (Character.isLetterOrDigit(tag.charAt(end)) || tag.charAt(end) == ':' || tag.charAt(end) == '-')) end++;
        return tag.substring(start, end);
    }

    private static boolean isVoidHtmlTag(String name) {
        return java.util.Set.of("area", "base", "br", "col", "embed", "hr", "img", "input", "link",
                "meta", "param", "source", "track", "wbr").contains(name);
    }

    private static int indexOfIgnoreCase(String source, String value, int from) {
        return source.toLowerCase(java.util.Locale.ROOT).indexOf(value.toLowerCase(java.util.Locale.ROOT), from);
    }

    private static void appendIndented(StringBuilder out, String text, int depth) {
        if (text == null || text.isEmpty()) return;
        if (out.length() > 0 && out.charAt(out.length() - 1) != '\n') out.append('\n');
        out.append("  ".repeat(Math.max(0, Math.min(depth, 80)))).append(text).append('\n');
    }

    private static String prettyCss(String source) {
        StringBuilder out = new StringBuilder(source.length() + 32);
        int depth = 0;
        char quote = 0;
        boolean comment = false;
        boolean pendingSpace = false;
        for (int i = 0; i < source.length(); i++) {
            char ch = source.charAt(i);
            char next = i + 1 < source.length() ? source.charAt(i + 1) : 0;
            if (comment) {
                out.append(ch);
                if (ch == '*' && next == '/') { out.append('/'); i++; comment = false; }
                continue;
            }
            if (quote != 0) {
                out.append(ch);
                if (ch == '\\' && i + 1 < source.length()) out.append(source.charAt(++i));
                else if (ch == quote) quote = 0;
                continue;
            }
            if (ch == '/' && next == '*') { flushCssSpace(out, pendingSpace); pendingSpace = false; out.append("/*"); i++; comment = true; continue; }
            if (ch == '\'' || ch == '"') { flushCssSpace(out, pendingSpace); pendingSpace = false; quote = ch; out.append(ch); continue; }
            if (Character.isWhitespace(ch)) { pendingSpace = true; continue; }
            if (ch == '{') {
                trimTrailingSpace(out); out.append(" {\n"); depth++; appendCssIndent(out, depth);
            } else if (ch == '}') {
                trimTrailingSpace(out);
                if (out.length() > 0) {
                    char last = out.charAt(out.length() - 1);
                    if (last != '{' && last != ';' && last != '\n' && last != '}') out.append(';');
                }
                out.append('\n'); depth = Math.max(0, depth - 1); appendCssIndent(out, depth); out.append('}').append('\n');
                if (i + 1 < source.length() && !source.substring(i + 1).isBlank()) appendCssIndent(out, depth);
            } else if (ch == ';') {
                trimTrailingSpace(out); out.append(';').append('\n'); appendCssIndent(out, depth);
            } else if (ch == ':') {
                trimTrailingSpace(out);
                out.append(':');
                if (!isCssSelectorColon(source, i)) out.append(' ');
                pendingSpace = false;
            } else {
                flushCssSpace(out, pendingSpace); pendingSpace = false; out.append(ch);
            }
        }
        return out.toString().stripTrailing();
    }

    private static boolean isCssSelectorColon(String source, int index) {
        int semicolon = source.indexOf(';', index + 1);
        int brace = source.indexOf('{', index + 1);
        int close = source.indexOf('}', index + 1);
        int nextRule = brace < 0 ? Integer.MAX_VALUE : brace;
        int nextDeclaration = semicolon < 0 ? Integer.MAX_VALUE : semicolon;
        int nextClose = close < 0 ? Integer.MAX_VALUE : close;
        return nextRule < nextDeclaration && nextRule < nextClose;
    }

    private static void flushCssSpace(StringBuilder out, boolean pending) {
        if (pending && out.length() > 0 && out.charAt(out.length() - 1) != ' ' && out.charAt(out.length() - 1) != '\n') out.append(' ');
    }

    private static void trimTrailingSpace(StringBuilder out) {
        while (out.length() > 0 && out.charAt(out.length() - 1) == ' ') out.setLength(out.length() - 1);
    }

    private static void appendCssIndent(StringBuilder out, int depth) {
        out.append("  ".repeat(Math.max(0, Math.min(depth, 80))));
    }

    private static String prettyForm(String source) {
        String[] parts = source.split("&", -1);
        return String.join("\n", parts);
    }

    /**
     * Format a JSON document with two-space indentation. If the input is not valid
     * JSON, return it unchanged so the viewer never damages or hides response content.
     */
    public static String prettyJson(String source) {
        if (source == null || source.isBlank()) return source == null ? "" : source;
        try {
            Parser parser = new Parser(source);
            String formatted = parser.document();
            return formatted == null ? source : formatted;
        } catch (IllegalArgumentException ignored) {
            return source;
        }
    }

    private static final class Parser {
        private final String input;
        private final StringBuilder output = new StringBuilder();
        private int index;

        private Parser(String input) {
            this.input = input;
        }

        private String document() {
            whitespace();
            value(0);
            whitespace();
            if (index != input.length()) throw invalid();
            return output.toString();
        }

        private void value(int depth) {
            whitespace();
            if (index >= input.length()) throw invalid();
            char ch = input.charAt(index);
            if (ch == '{') object(depth);
            else if (ch == '[') array(depth);
            else if (ch == '"') string();
            else primitive();
        }

        private void object(int depth) {
            output.append('{');
            index++;
            whitespace();
            if (take('}')) {
                output.append('}');
                return;
            }
            newline(depth + 1);
            while (true) {
                whitespace();
                if (index >= input.length() || input.charAt(index) != '"') throw invalid();
                string();
                whitespace();
                require(':');
                output.append(": ");
                value(depth + 1);
                whitespace();
                if (take('}')) {
                    newline(depth);
                    output.append('}');
                    return;
                }
                require(',');
                output.append(',');
                newline(depth + 1);
            }
        }

        private void array(int depth) {
            output.append('[');
            index++;
            whitespace();
            if (take(']')) {
                output.append(']');
                return;
            }
            newline(depth + 1);
            while (true) {
                value(depth + 1);
                whitespace();
                if (take(']')) {
                    newline(depth);
                    output.append(']');
                    return;
                }
                require(',');
                output.append(',');
                newline(depth + 1);
            }
        }

        private void string() {
            require('"');
            output.append('"');
            while (index < input.length()) {
                char ch = input.charAt(index++);
                output.append(ch);
                if (ch == '"') return;
                if (ch < 0x20) throw invalid();
                if (ch == '\\') {
                    if (index >= input.length()) throw invalid();
                    char escaped = input.charAt(index++);
                    output.append(escaped);
                    if (escaped == 'u') {
                        for (int i = 0; i < 4; i++) {
                            if (index >= input.length() || Character.digit(input.charAt(index), 16) < 0)
                                throw invalid();
                            output.append(input.charAt(index++));
                        }
                    } else if ("\"\\/bfnrt".indexOf(escaped) < 0) {
                        throw invalid();
                    }
                }
            }
            throw invalid();
        }

        private void primitive() {
            int start = index;
            while (index < input.length()) {
                char ch = input.charAt(index);
                if (ch == ',' || ch == ']' || ch == '}' || Character.isWhitespace(ch)) break;
                index++;
            }
            if (start == index) throw invalid();
            String token = input.substring(start, index);
            if (!token.equals("true") && !token.equals("false") && !token.equals("null")
                    && !token.matches("-?(0|[1-9][0-9]*)(\\.[0-9]+)?([eE][+-]?[0-9]+)?")) {
                throw invalid();
            }
            output.append(token);
        }

        private void whitespace() {
            while (index < input.length() && Character.isWhitespace(input.charAt(index))) index++;
        }

        private void newline(int depth) {
            output.append('\n').append("  ".repeat(Math.max(0, depth)));
        }

        private boolean take(char expected) {
            if (index < input.length() && input.charAt(index) == expected) {
                index++;
                return true;
            }
            return false;
        }

        private void require(char expected) {
            if (!take(expected)) throw invalid();
        }

        private IllegalArgumentException invalid() {
            return new IllegalArgumentException("Invalid JSON at offset " + index);
        }
    }
}
