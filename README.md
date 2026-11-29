# H2 Frame Forge

**Forge the frames. Test the protocol.**

H2 Frame Forge is a Burp Suite extension for crafting, editing, and sending HTTP/2 frames during authorized security testing. It gives you control over frame-level fields that are normally handled by Burp's HTTP/2 implementation, including **frame type, flags, stream ID, declared length, and payload**.

The extension includes a frame-sequence editor, a separate HTTP/2 TCP/TLS transport, response HPACK decoding, connection-state observations, and bounded frame-header fuzz-case generation.

> **Important:** H2 Frame Forge opens its own connection to the target. It does not send through Burp Repeater's normal **Send** operation and does not automatically inherit Burp's upstream proxy, interception, cookie handling, or other proxy behavior. Use the extension's **Send frames** button to transmit a sequence.

## h2-frame-forge in real life:

### Burpsuite custom

<p align="center">
  <img src="images/1.png" width="800">
</p>

### Burpsuite integration

<p align="center">
  <img src="images/2.png" width="800">
</p>

## Features

### Frame crafting and transmission

- Construct HTTP/2 frames with custom type, flags, stream ID, declared length, and payload.
- Send raw hexadecimal bytes or complete frame bytes verbatim.
- Work with standard frame types, including DATA, HEADERS, PRIORITY, RST_STREAM, SETTINGS, PUSH_PROMISE, PING, GOAWAY, WINDOW_UPDATE, and CONTINUATION.
- Use named or numeric frame types and flags.
- Automatically send the HTTP/2 client preface and an empty SETTINGS frame, or include them manually.
- Optionally acknowledge non-ACK SETTINGS frames received from the peer.
- Inspect transmitted and received frame headers and payload bytes in the wire trace.

### Burp Suite integration

- **HTTP/2 Frames editor tab:** appears in Burp's HTTP request editor for requests identified as HTTP/2. It converts the selected request into editable HEADERS and DATA directives.
- **H2 Frame Forge suite tab:** provides a standalone frame-sequence editor for crafting traffic without an existing request.
- **Context-menu integration:** send a selected request to the standalone H2 Frame Forge tab for editing.

The request editor does not modify the request Burp itself sends. It only pre-populates the extension's separate frame editor.

### Frame-sequence editor

- Move directives up or down.
- Duplicate or remove the selected directive.
- Validate and preview a sequence without sending it.
- Save a sequence to a file and load it later.

### Automatic stream IDs

Enable **Auto stream IDs** to allocate increasing odd-numbered client stream IDs for new HEADERS and PUSH_PROMISE frames. DATA and CONTINUATION directives use the current stream.

You can also control stream allocation in an individual `BUILD` directive:

- `stream=AUTO` allocates an ID for HEADERS/PUSH_PROMISE, or reuses the current stream for other stream frames.
- `stream=NEXT` explicitly allocates the next odd client stream ID.
- A numeric stream ID sets an explicit value.

Connection-level frames such as SETTINGS, PING, and GOAWAY use stream ID zero when the extension selects the stream automatically.

### Response HPACK decoding

Received HEADERS and CONTINUATION fragments are reassembled and decoded. The response decoder supports:

- The HPACK static table.
- Dynamic-table state across response header blocks.
- Indexed fields and literal representations.
- Dynamic-table size updates.
- HPACK Huffman-coded strings.

Decoded fields are included in the wire trace. Decoding is best-effort; malformed or incomplete blocks are reported as decode errors.

### HTTP/2 connection-state observations

The trace reports selected state observed in frames received from the peer, including:

- Peer SETTINGS values and SETTINGS acknowledgments.
- Stream creation, remote END_STREAM, and RST_STREAM observations.
- GOAWAY last-stream ID and error code.
- Connection and stream send-window observations from DATA and WINDOW_UPDATE.
- HEADERS/CONTINUATION sequencing anomalies.

This is an observational aid, not a complete HTTP/2 client state machine or protocol-conformance validator. It does not fully track the state of frames sent by the user.

### Frame-header fuzz-case generation

Select a frame directive and generate bounded mutations for one header field at a time:

| Field | Generated mutations |
|---|---|
| Flags | Toggle END_STREAM, END_HEADERS, and PRIORITY bits; set all flag bits |
| Length | 0, actual payload length − 1, actual payload length + 1, and `0xffffff` |
| Stream ID | 0, 1, 3, and `0x7fffffff` |
| Type | `0x0b`, `0x0c`, and `0xff` |

Generated cases are added to the editor as `RAW` directives. **They are not transmitted automatically.** Review the sequence before sending. A malformed frame may cause the peer to close the connection before later cases are processed.

## Installation

### Option 1: Download a prebuilt JAR

1. Open the repository's **Releases** page.
2. Download the H2 Frame Forge JAR attached to the release.
3. In Burp Suite, open **Extensions → Installed → Add**.
4. Select **Java** as the extension type.
5. Choose the downloaded JAR.
6. Confirm that the **H2 Frame Forge** suite tab is available.

### Option 2: Build from source

#### Requirements

- JDK 17 or newer.
- Gradle 7 or newer for the Gradle build, or `curl` for the standalone build script.
- Network access to Maven Central on the first standalone build, to download the Montoya API compile-time dependency.

The Montoya API is supplied by Burp at runtime. It is not bundled into the extension JAR or committed to this repository. Use a Burp Suite version compatible with the Montoya API version used to build the extension.

#### Build with Gradle

```bash
gradle jar
```

The JAR is created at:

```text
build/libs/h2-frame-forge.jar
```

#### Build without Gradle

```bash
chmod +x build.sh
./build.sh
```

The script downloads the Montoya API into the ignored `build/deps/` directory, compiles Java 17 bytecode, and creates:

```text
build/libs/h2-frame-forge.jar
```

#### Run regression checks

```bash
chmod +x test.sh
./test.sh
```

The self-test covers HPACK Huffman and dynamic-table decoding, automatic stream allocation, fuzz-case generation, and response-header trace output.

## Usage

### Connection settings

| Setting | Description |
|---|---|
| Host | Target hostname or IP address |
| Port | Target TCP port |
| TLS | Connect using TLS and negotiate HTTP/2 with ALPN |
| Trust any cert | Disable TLS certificate-chain and hostname validation; off by default |
| Stream | Default stream ID used when automatic allocation is off |
| Auto stream IDs | Allocate odd client stream IDs for new HEADERS/PUSH_PROMISE directives |
| Timeout | Socket connect/read timeout in milliseconds |
| Auto preface | Send the HTTP/2 client preface and an empty SETTINGS frame unless the sequence already begins with the preface |
| Auto SETTINGS ACK | Send a SETTINGS ACK when a non-ACK SETTINGS frame is received |

For TLS connections, the extension requires ALPN to negotiate `h2`. With certificate validation enabled, certificate-chain and hostname checks are applied. Cleartext mode uses HTTP/2 prior knowledge (`h2c`); it does not perform an HTTP/1.1 Upgrade exchange.

### Frame directives

Enter one directive per line. Blank lines and lines beginning with `#` are ignored.

#### 1. Connection preface

```text
PREFACE
```

#### 2. Raw bytes

Send arbitrary bytes as hexadecimal:

```text
RAW=505249202a20485454502f322e300d0a0d0a534d0d0a0d0a
```

#### 3. Frame shorthand

```text
HEADERS=828684
DATA=48656c6c6f
PING=0011223344556677
```

For a shorthand directive, if the supplied bytes contain a complete frame whose declared length matches the payload size, the bytes are transmitted verbatim. Otherwise, the bytes are treated as the payload and H2 Frame Forge constructs the nine-byte frame header.

#### 4. Explicit frame construction

Use `BUILD` for direct control over each frame field:

```text
BUILD/type=HEADERS/flags=END_STREAM,END_HEADERS/stream=1/payload=828684
```

Available fields:

| Field | Description |
|---|---|
| `type` | Frame name or numeric type value |
| `flags` | Flag names separated by commas or pipes, a decimal value, or hexadecimal such as `0x05` |
| `stream` | Numeric stream ID, `AUTO`, or `NEXT` |
| `len` | Optional declared length override; defaults to the actual payload length |
| `payload` | Frame payload in hexadecimal |

The `len` field changes only the 24-bit length value in the frame header. It does not resize, truncate, or pad the payload.

### Examples

**HEADERS frame**

```text
BUILD/type=HEADERS/flags=END_STREAM,END_HEADERS/stream=1/payload=828684
```

**DATA frame**

```text
BUILD/type=DATA/flags=END_STREAM/stream=1/payload=48656c6c6f
```

**PING frame**

```text
BUILD/type=PING/flags=0x00/stream=0/payload=0011223344556677
```

**RST_STREAM frame**

```text
BUILD/type=RST_STREAM/flags=0x00/stream=1/payload=00000008
```

**Deliberately inconsistent declared length**

```text
BUILD/type=HEADERS/flags=END_HEADERS/stream=1/len=0xffffff/payload=8286
```

**Automatic stream allocation**

```text
BUILD/type=HEADERS/flags=END_HEADERS/stream=AUTO/payload=8286
BUILD/type=DATA/flags=END_STREAM/stream=AUTO/payload=48656c6c6f
BUILD/type=HEADERS/flags=END_HEADERS/stream=NEXT/payload=8286
```

## Technical notes and limitations

- H2 Frame Forge uses its own TCP/TLS socket. Burp's upstream proxy and interception settings are not automatically used.
- The request-side HPACK encoder uses literal fields without indexing and without Huffman encoding. The response-side decoder supports Huffman and dynamic-table state.
- The extension does not implement a complete HTTP/2 flow-control engine. State shown in the trace is observational and may diverge when deliberately malformed frames are used.
- Directives are sent in the order shown. The extension does not automatically repair protocol state or make malformed frame sequences valid.
- Response parsing stops on read timeout, peer closure, or GOAWAY. The response frame accumulator enforces the HTTP/2 maximum frame-size limit; an incomplete trailing frame is not decoded as a complete frame.
- Fuzz generation currently mutates frame-header fields only. It does not perform payload mutation, concurrency testing, or automated rate-controlled fuzz campaigns.
- When pre-populating the editor from a Burp request, the body is copied using Montoya's `ByteArray#getBytes()` rather than converted through the platform's default text encoding.

## Security notice

Use H2 Frame Forge only against systems you own or have explicit permission to assess. Malformed frames can trigger unexpected server behavior, resource consumption, connection termination, or service instability.

The **Trust any cert** option disables TLS certificate-chain and hostname validation. Keep it disabled unless you are working in a controlled test environment that specifically requires it.

## License

This project is licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE) for the full text.
