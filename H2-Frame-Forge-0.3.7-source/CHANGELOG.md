## 0.3.7

- Added PING probe tracking: valid outgoing client PING frames are timestamped and matched to peer PING ACK frames by their exact eight-byte opaque payload.
- Added per-probe RTT reporting and aggregate sent/acknowledged/pending/unmatched counts with minimum, average, and maximum RTT.
- Added explicit diagnostics for unmatched ACKs and PING probes that finish without an acknowledgment.
- PING-only sequences now finish after all expected PING ACKs arrive, without waiting for an HTTP response or emitting a misleading additional-frame timeout.
- Added visible PING ACK / RTT status in the Response toolbar and a clear explanation when no HTTP response body is expected.
- Added regression coverage for payload matching, RTT calculation, unmatched ACKs, PING-only detection, and the end-to-end PING/SETTINGS exchange.

## 0.3.6

- Expanded the response **Pretty** formatter to indent JSON, XML, HTML, CSS, and URL-encoded form bodies. JSON and common HTML documents are also detected when Content-Type is missing; invalid/unsupported content remains unchanged.
- Applied the same response formatter in both the standalone response viewer and Burp's H2 Response editor.
- Reorganized **Advanced connection settings** into three borderless horizontal columns per row. The gzip/deflate preference is now grouped with the other advanced options.
- Added regression checks for all new formatters and the three-column advanced settings layout.

## 0.3.5

- Added a dedicated **Pretty** response-body tab. Valid JSON is automatically detected and formatted with indentation; invalid JSON is kept unchanged. The **Raw** tab displays the captured body bytes using a byte-preserving ISO-8859-1 mapping, and **Hex** shows the same original bytes in hexadecimal. Content-Encoding decoding is applied only in Pretty.
- Changed the frame-sequence editor to wrap long directives to the available left-pane width, with vertical scrolling and no horizontal scrollbar.
- Made connection controls, SNI/compression rows, and sequence action toolbars wrap onto additional rows when the left pane is narrow.
- Wrapped request context details and explanatory labels to prevent long hostnames/paths or help text from forcing horizontal overflow.
- Kept the results panel exclusively on the right, with a slightly narrower initial controls column to give the response viewer more space.
- Added regression coverage for JSON pretty-printing, invalid-JSON preservation, Pretty/Raw/Hex tabs, and vertical-only frame editor scrolling.

# Changelog

## 0.3.4

- Moved all request, target, TLS/SNI, advanced connection, sequence, and frame-editing controls into the left column; the Results tabs now occupy the full right column and full available height.
- Added automatic receive-side connection and stream WINDOW_UPDATE frames after incoming DATA. Enabled by default, with an advanced option to disable it for deliberate flow-control testing.
- Separated peer-authorized client send windows from local receive windows in connection-state tracking.
- Deferred gzip/deflate decoding until END_STREAM and a non-truncated capture are available. Partial, reset, timed-out, and capture-limited compressed bodies are now marked as pending instead of producing misleading `Unexpected end of ZLIB input stream` errors.
- Changed the response timeout to an inactivity timeout (15 seconds by default), allowing responses that continue arriving to exceed one timeout interval, with a 120-second minimum hard duration limit.
- Added regression coverage for partial gzip handling, WINDOW_UPDATE encoding, left/right component placement, and end-to-end capture and decoding of a large gzip response across multiple DATA frames.

## 0.3.3

- Changed the main editor/results split to a side-by-side layout, with frame sequence on the left and Results on the right at an even initial split.
- Added automatic decoding of gzip, x-gzip, and zlib-wrapped or raw deflate response bodies in the Body/Pretty views.
- Kept Raw and Hex views byte-for-byte faithful to the compressed response payload captured from HTTP/2 DATA frames.
- Added a 32 MiB decompressed-body cap to limit decompression expansion.
- Added **Prefer gzip/deflate (avoid Brotli)** to generated request prefill. It is enabled by default and removes only `br` from `Accept-Encoding`, allowing the built-in decoder to render common compressed text responses.
- Added clear diagnostics when an unsupported content coding such as Brotli is received, rather than displaying compressed bytes as corrupted text.
- Added regression coverage for gzip, deflate, raw deflate, unsupported encodings, decompression limits, the default compression preference, and the horizontal editor/results layout.

## 0.3.2

- Moved TLS SNI / certificate-verification hostname into the main connection area so it is always visible and editable.
- Added a **Use target** shortcut and clarified that SNI is independent of the TCP destination and HTTP/2 `:authority`.
- Registered an **H2 Response** editor tab in Burp's response-editor area using Montoya's response-editor provider, with dedicated Pretty/Raw/Hex views.
- Linked H2 Frame Forge response results to the originating Burp request so the correct result appears when switching between Repeater requests.
- Added per-stream selection and clear status indicators in the Burp H2 Response tab.
- Preserved response headers and DATA bytes in the Burp editor, and exposed partial/reset state as `x-h2-frame-forge-*` display headers.
- Bounded the shared response-result cache to 12 requests and 32 MiB of captured response bodies.
- Used a standalone Swing response view rather than nesting Burp's own `HttpResponseEditor` inside an extension-provided response editor, following PortSwigger's guidance.
- Clarified that the extension adds a response-editor tab; Burp's built-in Response tab remains reserved for Burp's normal Send operation.

## 0.3.1

- Fixed Burp request conversion to avoid duplicating HTTP/2 pseudo-headers.
- Preserved the original request `:authority` rather than replacing it with a resolved service IP.
- Filtered connection-specific HTTP/1 headers and invalid `TE` values from generated HTTP/2 header blocks.
- Added separate TCP target and TLS SNI / certificate-verification hostname handling.
- Added regression coverage for pseudo-header uniqueness, authority selection, IPv6 authority parsing, and allowed `TE: trailers`.

## 0.3.0

- Added a dedicated per-stream HTTP/2 response viewer.
- Added decoded response headers and reassembled DATA bodies.
- Added Body and Hex views, plus saving captured response-body bytes.
- Added distinct Response, Frame trace, and Connection log tabs.
- Added visible RST_STREAM status and explicit partial-response state.
- Added response capture limits of 8 MiB per stream and 32 MiB per connection.
- Added response snapshot throttling to avoid copying large response bodies for every DATA frame.
- Added tests for body reassembly, padded DATA, reset handling, UI construction, and end-to-end response delivery.
