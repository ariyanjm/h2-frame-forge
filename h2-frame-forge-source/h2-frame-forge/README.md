# H2 Frame Forge

**Forge the frames. Test the protocol.**

H2 Frame Forge is a Burp Suite extension for low-level HTTP/2 frame crafting, manipulation, and security testing. It lets penetration testers work below Burp's normal HTTP message abstraction and control frame **type, flags, stream ID, declared length, and payload**.

The extension provides a frame-sequence editor, a standalone HTTP/2 transport, response HPACK decoding, connection-state observations, and bounded frame-header fuzz-case generation.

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

### Response HPACK decoding

Received HEADERS and CONTINUATION blocks are reassembled and decoded. The decoder supports:

- The RFC 7541 static table.
- Per-connection dynamic table state across response header blocks.
- Indexed fields and all literal representations.
- Dynamic table size updates.
- HPACK Huffman-coded strings.

Decoded fields are printed in the wire trace. Decoding is best-effort: malformed or incomplete blocks are reported as decode errors rather than silently presented as valid headers.

### HTTP/2 connection-state observations

The trace tracks selected state from frames received from the peer, including:

- Peer SETTINGS values and SETTINGS acknowledgments.
- Stream creation, remote END_STREAM, and RST_STREAM observations.
- GOAWAY last-stream ID and error code.
- Connection and stream send-window observations from DATA and WINDOW_UPDATE.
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

H2 Frame Forge provides two interfaces:

1. **HTTP/2 Frames editor tab:** appears alongside the message editor for requests identified as HTTP/2. It converts the selected request into editable HEADERS and DATA directives.
2. **H2 Frame Forge suite tab:** allows frame sequences to be written and sent independently of an existing Burp request.

A context-menu item, **Send to H2 Frame Forge (suite tab)**, can prefill the standalone tab from a selected request.

The request editor does not modify the request Burp itself sends. Use H2 Frame Forge's own **Send frames** button to transmit the crafted sequence.

## Usage

### Connection settings

| Setting | Description |
|---|---|
| Host | Target hostname or IP address |
| Port | Target TCP port |
| TLS | Connect using TLS and negotiate HTTP/2 with ALPN |
| Trust any cert | Disable certificate-chain and hostname validation; off by default |
| Stream | Default stream ID used when automatic allocation is off |
| Auto stream IDs | Allocate odd client stream IDs for new HEADERS/PUSH_PROMISE directives |
| Timeout | Socket read/connect timeout in milliseconds |
| Auto preface | Send the HTTP/2 connection preface and an empty SETTINGS frame if not already present |
| Auto SETTINGS ACK | Send a SETTINGS ACK when a non-ACK peer SETTINGS frame is received |

For TLS connections, the extension requires ALPN to negotiate `h2`. With certificate validation enabled, normal certificate-chain and HTTPS hostname checks are applied. Cleartext mode uses HTTP/2 prior knowledge (h2c); it does not perform an HTTP/1.1 Upgrade exchange.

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

The lightweight self-test covers HPACK Huffman/dynamic-table decoding, automatic stream allocation, fuzz-case generation, and response-header trace output.

## Install in Burp Suite

1. Open **Extensions → Installed**.
2. Select **Add**.
3. Choose **Java** as the extension type.
4. Select `build/libs/h2-frame-forge.jar`.
5. Confirm that the **H2 Frame Forge** suite tab is available.

## Technical notes and current limitations

- H2 Frame Forge uses its own TCP/TLS socket and does not inherit Burp's upstream proxy or interception settings.
- The built-in request-side HPACK encoder uses literal fields without indexing and without Huffman encoding. The response-side decoder supports Huffman and dynamic table state.
- The extension does not implement a complete HTTP/2 flow-control engine. State information in the trace is observational and may diverge when deliberately malformed frames are used.
- The extension sends the supplied sequence in order. It does not automatically repair protocol state or make malformed frame sequences valid.
- Response frames are parsed as they arrive until the read timeout, peer closure, or GOAWAY. A partial trailing frame at timeout is not decoded as a complete frame.
- Frame fuzzing currently mutates the frame header only; it does not perform payload mutation, concurrency testing, or automated rate-controlled fuzz campaigns.
- Burp's normalized request model is used when pre-populating the editor. The body bytes are copied from Montoya's `ByteArray#getBytes()` without converting them through a platform-default text encoding.

## Security notice

Use H2 Frame Forge only against systems you own or have explicit permission to assess. Malformed frames can trigger unexpected server behavior, connection termination, resource consumption, or service instability.

**Trust any cert** disables TLS certificate and hostname validation. Keep it disabled unless testing a controlled environment that requires it.

## Contributing

Bug reports, feature requests, and pull requests are welcome. Include the Burp version, Java version, target protocol mode (TLS or h2c), and a sanitized frame sequence when reporting protocol-specific behavior.

## License

No license has been selected for this repository yet. Add a license before publishing if you want to grant permission for reuse, modification, or redistribution.
