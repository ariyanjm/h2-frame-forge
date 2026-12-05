# H2 Frame Forge

**Current release: v0.3.7**

**Forge the frames. Test the protocol.**

H2 Frame Forge is a Burp Suite extension for low-level HTTP/2 frame crafting, manipulation, and security testing. It lets penetration testers work below Burp's normal HTTP message abstraction and control frame **type, flags, stream ID, declared length, and payload**.

The extension provides a frame-sequence editor, a standalone HTTP/2 transport, a per-stream response viewer with HPACK-decoded headers and reassembled DATA bodies, connection-state observations, and bounded frame-header fuzz-case generation.

## h2-frame-forge in real life:

### Burpsuite custom

<p align="center">
  <img src="images/1.png" width="800">
</p>

### Burpsuite integration

<p align="center">
  <img src="images/2.png" width="800">
</p>

## Why another HTTP/2 tool?

Burp's normal request workflow represents an HTTP/2 exchange as an HTTP message. That is useful for application testing, but it does not provide direct control over arbitrary HTTP/2 frame headers or non-request frames.

H2 Frame Forge creates a separate TCP or TLS connection and writes the frame bytes produced by its editor. This allows testing cases such as unexpected frame types, flag combinations, stream-ID handling, declared-length mismatches, and protocol-state behavior.

> **Important transport detail:** H2 Frame Forge does not send through Burp Repeater's normal Send operation. It uses its own socket. Burp's upstream proxy settings, interception flow, cookies, and other proxy behavior are therefore not automatically inherited.

## Features

### Frame crafting

- Build HTTP/2 frames with custom type, flags, stream ID, declared length, and payload.
- Send raw hexadecimal bytes or complete frame bytes verbatim.
- Support common frame types, including DATA, HEADERS, PRIORITY, RST_STREAM, SETTINGS, PUSH_PROMISE, PING, GOAWAY, WINDOW_UPDATE, and CONTINUATION.
- Send the HTTP/2 client preface and an initial SETTINGS frame automatically, or include them manually.
- Optionally acknowledge peer SETTINGS frames.
- Track outgoing PING probes and match peer ACKs by the exact eight-byte opaque payload.
- Report per-probe round-trip time (RTT), unmatched ACKs, outstanding probes, and min/average/max RTT statistics.
- Finish a PING-only probe as soon as all expected ACKs arrive, instead of waiting for an unrelated HTTP response or producing a misleading read-timeout message.

### Frame sequence editor

The editor accepts one directive per line and includes controls to:

- Move the selected line up or down.
- Duplicate or remove the selected line.
- Validate and preview parsed directives without sending them.
- Load and save reusable sequence files.

### Automatic stream IDs

Enable **Auto stream IDs** to allocate increasing odd-numbered client stream IDs for new HEADERS and PUSH_PROMISE frames. DATA and CONTINUATION frames inherit the most recently allocated stream ID.

You can also control allocation per directive:

- `stream=AUTO` allocates an ID for HEADERS/PUSH_PROMISE or reuses the current ID for other stream frames.
- `stream=NEXT` explicitly allocates the next odd client stream ID.
- A numeric stream ID remains an explicit override.

Connection-level frames such as SETTINGS, PING, and GOAWAY use stream ID zero when the extension selects the stream automatically.

### PING probe reporting

Use a PING directive to measure the round-trip time between H2 Frame Forge and the HTTP/2 peer:

```text
BUILD/type=PING/flags=0/stream=0/payload=1122334455667788
```

A valid client PING has stream ID `0`, an eight-byte opaque payload, and the ACK flag clear. H2 Frame Forge records the send timestamp and matches an incoming PING with ACK set against the outstanding probe using the exact payload. A successful exchange is reported in **Connection log** and the Response toolbar, for example:

```text
[ping] ACK received payload=1122334455667788 RTT=3.421 ms (1/1 acknowledged)
[ping] probe completed; all 1 PING ACK(s) received. No HTTP response is expected for a PING-only sequence.
[ping] summary: sent=1, acknowledged=1, pending=0, unmatched-ACKs=0, RTT min/avg/max=3.421/3.421/3.421 ms
```

The measured RTT is the elapsed time between writing the client PING and receiving the matching peer ACK. For a sequence containing only connection-level frames and PING probes, the sender stops reading once all expected PING ACKs have arrived. This avoids waiting for an HTTP response: PING is a connection-level frame and does not create an HTTP response stream. When a PING is mixed with request-bearing HEADERS/DATA frames, normal response collection continues.

If the connection finishes without a matching ACK, the Connection log reports each outstanding payload and elapsed time. An ACK whose payload does not match an outstanding probe is reported as unmatched. Peer-initiated PING requests are identified but are not automatically acknowledged by this build; the automatic ACK option currently applies to peer SETTINGS only.

### Response HPACK decoding

Received HEADERS and CONTINUATION blocks are reassembled and decoded. The decoder supports:

- The RFC 7541 static table.
- Per-connection dynamic table state across response header blocks.
- Indexed fields and all literal representations.
- Dynamic table size updates.
- HPACK Huffman-coded strings.

Decoded fields are shown in the Response view and summarized in the Connection log. Decoding is best-effort: malformed or incomplete blocks are reported as decode errors rather than silently presented as valid headers.

### Response viewer

The entire H2 Frame Forge workspace is arranged in two columns. **All controls** (request information, TCP target, TLS/SNI, connection options, sequence actions, and the frame editor) stay in the left column. **Results occupy the full right column** and use the available vertical space. The divider is draggable and can be collapsed with its one-touch control.

The Results panel is divided into three tabs:

- **Response:** Select a stream, inspect its decoded response headers, and view the reassembled DATA body in **Pretty**, **Raw**, or **Hex** mode. Pretty mode formats valid JSON, XML, HTML, CSS, and URL-encoded form bodies using the response Content-Type (and detects JSON/HTML when the header is absent); invalid or unsupported text remains unchanged. Raw shows the original captured body bytes using a byte-preserving ISO-8859-1 display, while Hex shows the same bytes as a hexadecimal dump. Both remain before Content-Encoding decoding. You can also save the captured body to a file.
- **Frame trace:** Inspect outgoing and incoming HTTP/2 frame summaries, including frame type, flags, stream ID, declared length, and payload preview.
- **Connection log:** Inspect TLS/ALPN negotiation, HPACK diagnostics, peer SETTINGS, stream-state events, reset codes, timeouts, and network errors.

In addition, H2 Frame Forge registers an **H2 Response** editor tab in Burp's Repeater/Proxy response area. It uses a dedicated Pretty/Raw/Hex result view and is keyed to the selected request, so results for different requests remain separate. The tab displays per-stream decoded headers and captured body bytes.

The Montoya API allows extensions to add a response-editor tab, not replace or write into Burp's built-in Response tab. Burp's native Response continues to show the result of Burp's normal Send action, while **H2 Response** shows the separate H2 Frame Forge socket result. The custom tab uses its own Swing views; it does not nest a second Burp `HttpResponseEditor` inside an extension-provided response editor. An `RST_STREAM` is displayed as a reset result even when the peer sends no HTTP response headers. A stream that has not received `END_STREAM` is marked partial; a reset response is also marked partial.

Response DATA bytes are reassembled in frame order. Pretty decodes `gzip`, `x-gzip`, and both zlib-wrapped and raw `deflate` content codings before rendering text with the declared charset when available. Pretty mode formats JSON, XML, HTML, CSS, and URL-encoded form bodies for readability; it also auto-detects JSON and common HTML documents when Content-Type is absent. Invalid structured content remains unchanged. Raw is a byte-preserving ISO-8859-1 text mapping of the body bytes captured from HTTP/2 DATA frames before Content-Encoding decoding. Hex shows those same captured bytes as a hexadecimal dump. Decompression is capped at 32 MiB to limit expansion attacks. **Decompression is deferred until the response stream receives `END_STREAM` and the capture is not truncated.** This avoids reporting `Unexpected end of ZLIB input stream` while additional DATA frames are still arriving. An incomplete, reset, timed-out, or capture-limited compressed response is explicitly marked as pending/partial; a decoding error after `END_STREAM` means the completed captured bytes are actually invalid or truncated. Brotli (`br`) is not currently decoded by this build. To make the response readable without changing a manually crafted sequence, the Burp request-prefill UI has **Prefer gzip/deflate (avoid Brotli)** enabled by default; it removes `br` from the generated `Accept-Encoding` header and leaves other encodings intact. Uncheck it to preserve the original header exactly. If you change this preference for a request already loaded, click **Reload from Burp request** to regenerate its frame directives.

### Response flow control

**Auto-WINDOW_UPDATE (receive flow control)** is enabled by default in Advanced connection options. HTTP/2 has a 65,535-byte initial connection receive window. When DATA arrives, the extension automatically returns the consumed connection-level credit and, while the stream remains open, stream-level credit. This lets ordinary responses continue beyond the initial flow-control window. Disable it only when deliberately testing server behavior under exhausted receive-window conditions. The read timeout is an inactivity timeout (default 15 seconds), so a response can take longer than one timeout interval as long as data continues to arrive; a 120-second minimum hard duration limit prevents an endless stream from running forever.

### HTTP/2 connection-state observations

The trace tracks selected state from frames received from the peer, including:

- Peer SETTINGS values and SETTINGS acknowledgments.
- PING probe acknowledgments, payload matching, and round-trip timing.
- Stream creation, remote END_STREAM, and RST_STREAM observations.
- GOAWAY last-stream ID and error code.
- Peer-authorized client send windows and the client's receive windows, tracked separately.
- Automatic receive-side WINDOW_UPDATE frames sent as DATA is consumed (when enabled).
- HEADERS/CONTINUATION sequencing anomalies.

This is an observational aid, not a complete HTTP/2 client state machine or a protocol-conformance validator. It does not fully track the state of frames sent by the user.

### Frame-level fuzz-case generation

Select a frame directive and generate bounded mutations for one field at a time:

| Mutation category | Generated cases |
|---|---|
| Flags | Toggle END_STREAM, END_HEADERS, PRIORITY, and set all flag bits |
| Length | Declared length 0, actual length − 1, actual length + 1, and `0xffffff` |
| Stream ID | 0, 1, 3, and `0x7fffffff` |
| Type | `0x0b`, `0x0c`, and `0xff` |

Generated cases are appended to the editor as `RAW` directives. They are **not transmitted automatically**. Review the generated sequence before sending. When sent, directives in the editor are transmitted on the same connection and in their listed order; a malformed frame may cause the peer to close the connection before later cases are processed.

## Burp Suite integration

H2 Frame Forge is designed to be used from the HTTP request editor in Burp, rather than as a separate application you must configure for every request.

### Recommended workflow: Proxy or Repeater

1. In **Proxy → HTTP history** or **Repeater**, select an HTTP/2 request.
2. Open the **HTTP/2 Frames** editor tab beside Burp's normal request editor tabs.
3. H2 Frame Forge automatically fills in the target host, port, TLS setting, request headers, and body. It converts the request into editable HEADERS and, when needed, DATA frame directives.
4. Edit the frame sequence. Use **Insert** to add a common frame template, or use the sequence controls to validate, duplicate, move, remove, save, or load directives.
5. Click **Validate** to parse the sequence and inspect the directive summary in **Connection log**.
6. Click **Send frames** to transmit the sequence. The Results panel opens on **Response** and updates as peer frames arrive. Use **Frame trace** for frame-level details and **Connection log** for TLS, HPACK, timeout, reset, and state diagnostics.

The frame editor preserves local edits if Burp refreshes the selected request. Click **Reload from Burp request** when you explicitly want to discard those edits and rebuild the sequence from the latest request. Long frame directives wrap to the available editor width; the editor scrolls vertically and does not require horizontal scrolling. The connection controls and sequence toolbar wrap onto additional rows when the left pane is narrow.

### Standalone suite tab

The **H2 Frame Forge** suite tab is useful when you want to craft frames without first selecting a request. Enter the target host and port, insert frame templates or type directives manually, validate, and send. You can also use the request context menu item **Load request into H2 Frame Forge** to prefill the suite tab from a selected request.

### Important transport behavior

The **Send frames** button opens H2 Frame Forge's own TCP/TLS connection. It does not invoke Burp Repeater's normal Send action, and it does not automatically use Burp's upstream proxy, SOCKS proxy, interception rules, or per-project connection settings. The normal Repeater Send button does not transmit the custom frame sequence.

The selected request's headers are copied into the generated HEADERS block. This includes sensitive headers such as `Cookie` and `Authorization` when they are present. Treat saved `.h2f` sequences as potentially sensitive and do not commit real session tokens or credentials to a public repository.

## Usage

### Connection settings

The main toolbar keeps the network target host, port, TLS toggle, advanced settings, and **Send frames** action visible. The editable **TLS SNI / verify host** field appears directly below the main connection row, rather than being hidden in Advanced settings. When opened from a Burp HTTP/2 request, the network target, SNI, and TLS settings are populated automatically. The SNI field is derived from the request's original `:authority`; it can be edited independently. The TCP target can remain the IP address Burp connected to while TLS SNI and certificate verification use a different DNS hostname. This does not rewrite the request's `:authority` pseudo-header.

Click **Advanced connection options** to show less frequently changed options. They are arranged as three borderless option cells per horizontal row so they stay compact in the Repeater editor:

| Setting | Description |
|---|---|
| Timeout (ms) | Socket connect/read timeout in milliseconds |
| Default stream ID | Stream used when a directive does not specify one and automatic allocation is disabled |
| Allocate stream IDs automatically | Allocate odd client stream IDs for new HEADERS/PUSH_PROMISE directives |
| Send client preface + SETTINGS | Send the HTTP/2 connection preface and an empty SETTINGS frame if not already present |
| Auto-ACK peer SETTINGS | Send a SETTINGS ACK when a non-ACK peer SETTINGS frame is received |
| Auto WINDOW_UPDATE | Return receive-side connection and stream flow-control credit after DATA frames |
| Trust any certificate | Disable TLS certificate-chain and hostname validation; off by default |
| Prefer gzip/deflate (avoid Brotli) | Remove `br` from generated `Accept-Encoding` when converting a Burp request |

For TLS connections, the extension requires ALPN to negotiate `h2`. With certificate validation enabled, certificate-chain validation and HTTPS hostname verification use the TLS SNI / verify host. The TCP connection still goes to Target. Cleartext mode uses HTTP/2 prior knowledge (h2c); it does not perform an HTTP/1.1 Upgrade exchange.

When converting a Burp request, H2 Frame Forge creates `:method`, `:scheme`, `:authority`, and `:path` exactly once. Pseudo-headers exposed by Burp's header collection are not copied as ordinary headers. This avoids duplicate pseudo-headers that can cause the peer to reset the stream with `PROTOCOL_ERROR`. The original `:authority` is preferred over a resolved IP address when available.

### Frame directives

Use one directive per line. Blank lines and lines beginning with `#` are ignored.

#### Connection preface

```text
PREFACE
```

#### Raw bytes

```text
RAW=505249202a20485454502f322e300d0a0d0a534d0d0a0d0a
```

#### Frame shorthand

```text
HEADERS=828684
DATA=48656c6c6f
PING=0011223344556677
```

For a shorthand directive, if the supplied bytes already contain a complete frame whose declared length matches the payload size, the bytes are transmitted verbatim. Otherwise, the bytes are treated as the frame payload and H2 Frame Forge constructs the nine-byte frame header.

#### Explicit frame construction

```text
BUILD/type=HEADERS/flags=END_STREAM,END_HEADERS/stream=1/payload=828684
```

Available fields:

| Field | Description |
|---|---|
| `type` | Frame name or numeric type value |
| `flags` | Flag names separated by commas/pipes, a decimal number, or hexadecimal such as `0x05` |
| `stream` | Numeric stream ID, `AUTO`, or `NEXT` |
| `len` | Optional declared length override; defaults to the actual payload length |
| `payload` | Frame payload in hexadecimal |

`len` changes only the 24-bit length field in the frame header. It does not resize, truncate, or pad the payload.

### Examples

**HEADERS frame:**

```text
BUILD/type=HEADERS/flags=END_STREAM,END_HEADERS/stream=1/payload=828684
```

**DATA frame:**

```text
BUILD/type=DATA/flags=END_STREAM/stream=1/payload=48656c6c6f
```

**PING frame:**

```text
BUILD/type=PING/flags=0x00/stream=0/payload=0011223344556677
```

**RST_STREAM frame:**

```text
BUILD/type=RST_STREAM/flags=0x00/stream=1/payload=00000008
```

**Deliberately inconsistent length:**

```text
BUILD/type=HEADERS/flags=END_HEADERS/stream=1/len=0xffffff/payload=8286
```

**Automatic stream allocation:**

```text
BUILD/type=HEADERS/flags=END_HEADERS/stream=AUTO/payload=8286
BUILD/type=DATA/flags=END_STREAM/stream=AUTO/payload=48656c6c6f
BUILD/type=HEADERS/flags=END_HEADERS/stream=NEXT/payload=8286
```

## Build

### Requirements

- JDK 17 or newer.
- Gradle 7+ (Gradle build only), or `curl` for the standalone build script.
- Network access to Maven Central on the first standalone build, to download the Montoya API compile dependency.

The Montoya API is a compile-time dependency supplied by Burp at runtime. It is not bundled into the extension JAR or committed to the repository.

### Build with Gradle

```bash
gradle jar
```

Output:

```text
build/libs/h2-frame-forge.jar
```

### Build without Gradle

```bash
chmod +x build.sh
./build.sh
```

The script downloads the Montoya API into the ignored `build/deps/` directory, compiles Java 17 bytecode, and writes the extension to `build/libs/h2-frame-forge.jar`.

### Run regression checks

```bash
./test.sh
```

The lightweight self-test covers HPACK Huffman/dynamic-table decoding, automatic stream allocation, fuzz-case generation, response header decoding, DATA body reassembly, padded DATA extraction, RST_STREAM response snapshots, the visible/editable SNI control, and request-keyed response-result notifications.

## Install in Burp Suite

1. Open **Extensions → Installed**.
2. Select **Add**.
3. Choose **Java** as the extension type.
4. Select `build/libs/h2-frame-forge.jar`.
5. Confirm that the **H2 Frame Forge** suite tab is available. Open an HTTP/2 request in Proxy or Repeater and look for the **HTTP/2 Frames** message-editor tab.

## Technical notes and current limitations

- H2 Frame Forge uses its own TCP/TLS socket and does not inherit Burp's upstream proxy or interception settings.
- The built-in request-side HPACK encoder uses literal fields without indexing and without Huffman encoding. The response-side decoder supports Huffman and dynamic table state.
- The extension does not implement a complete HTTP/2 flow-control engine. State information in the trace is observational and may diverge when deliberately malformed frames are used.
- The extension sends the supplied sequence in order. It does not automatically repair protocol state or make malformed frame sequences valid.
- Response frames are parsed as they arrive until the read timeout, peer closure, or GOAWAY. A partial trailing frame at timeout is not decoded as a complete frame.
- The response viewer captures at most 8 MiB per stream and 32 MiB per connection. Gzip and deflate are decoded for Pretty text rendering, while Raw/Hex preserve the captured bytes. Brotli (`br`) is not decoded; generated requests omit it from `Accept-Encoding` by default, with a visible option to preserve the original header.
- Frame fuzzing currently mutates the frame header only; it does not perform payload mutation, concurrency testing, or automated rate-controlled fuzz campaigns.
- Burp's normalized request model is used when pre-populating the editor. The body bytes are copied from Montoya's `ByteArray#getBytes()` without converting them through a platform-default text encoding.

## Security notice

Use H2 Frame Forge only against systems you own or have explicit permission to assess. Malformed frames can trigger unexpected server behavior, connection termination, resource consumption, or service instability.

**Trust any cert** disables TLS certificate and hostname validation. Keep it disabled unless testing a controlled environment that requires it.

## Contributing

Bug reports, feature requests, and pull requests are welcome. Include the Burp version, Java version, target protocol mode (TLS or h2c), and a sanitized frame sequence when reporting protocol-specific behavior.

## Release updates

The source repository contains the complete Java source, regression tests, build scripts, README, changelog, and Apache-2.0 license. Download the compiled extension JAR from the corresponding GitHub Release. To update an existing checkout, replace the tracked project files with the contents of the new source archive, run `./test.sh`, commit the changes, and publish the matching version tag as a GitHub Release.

## License

H2 Frame Forge is licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE) for the full text.
