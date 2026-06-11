// Wire-format used by the C++ shim to stream a structured trace of every
// PassThru call to the Rust `meru-analyzer` backend.
//
// Frames are length-prefixed and sent over a Windows named pipe
// `\\.\pipe\meru_j2534` (default; override via env
// `MERU_J2534_PIPE`).
//
//     Layout (little-endian):
//
//     u32  magic         = 0x4A325044 ('J2PD' — J2534 PassThru Data)
//     u8   version       = 1
//     u8   kind          (1=ReadMsg, 2=WriteMsg, 3=PeriodicMsg, 4=Ioctl, 5=Filter,
//                         6=Open, 7=Close, 8=Connect, 9=Disconnect, 10=Error,
//                         11=Hello — sent once on connection,
//                         12=FileOpen, 13=FileRead, 14=LibraryLoad,
//                         15=RegRead, 16=ProcessStart, 17=DoipUdp,
//                         18=HttpRequest, 19=HttpResponse)
//     u8   direction     (0=client→ECU, 1=ECU→client)
//     u8   reserved
//     u64  timestamp_us  (Windows GetSystemTimePreciseAsFileTime → micros since
//                         UNIX epoch)
//     u32  device_id
//     u32  channel_id
//     u32  protocol_id
//     u32  rx_status
//     u32  tx_flags
//     u32  data_len      (max 4128)
//     u8   data[data_len]
//
// The shim is *non-blocking on the bus*: if the pipe is congested or absent,
// it silently drops the trace frame and continues forwarding the J2534 call.

#ifndef MERU_WIRE_H
#define MERU_WIRE_H

#include "j2534.h"

#include <cstddef>
#include <cstdint>

namespace meru::j2534::wire {

constexpr std::uint32_t MAGIC = 0x4432504A; // little-endian view of 'J2PD'
constexpr std::uint8_t VERSION = 1;
constexpr std::size_t HEADER_SIZE = 32;

// Marker `protocol_id` carried by host-side observability frames (file /
// registry / DLL / process events). Chosen so it cannot collide with any
// documented J2534 protocol id. Mirrors `meru_analyzer::wire::HOST_EVENT_PID`.
constexpr std::uint32_t HOST_EVENT_PID = 0xCA59A8E0u;

// Upper bound on the payload a single frame may carry (matches the analyzer's
// expectation and bounds trace volume for large reads / long paths).
constexpr std::uint32_t MAX_DATA_LEN = 4128;

enum class Kind : std::uint8_t {
    // ---- diagnostic-bus events (kinds 1..11) ----
    ReadMsg = 1,
    WriteMsg = 2,
    PeriodicMsg = 3,
    Ioctl = 4,
    StartFilter = 5,
    Open = 6,
    Close = 7,
    Connect = 8,
    Disconnect = 9,
    Error = 10,
    Hello = 11,
    // ---- host-side observability events (kinds 12..) ----
    /// `CreateFileW` / `CreateFileA` / `NtCreateFile` invocation.
    /// `data` = UTF-8 absolute path.
    FileOpen = 12,
    /// `ReadFile` / `NtReadFile` invocation summary.
    /// `channel_id` = lower 32 bits of file handle. `data` = first N read bytes
    /// (truncated; full length in `tx_flags`).
    FileRead = 13,
    /// `LoadLibraryW` / `LoadLibraryExW` invocation.
    /// `data` = UTF-8 DLL name or absolute path.
    LibraryLoad = 14,
    /// `RegOpenKeyEx` + `RegQueryValueEx` invocation.
    /// `data` = UTF-8 `<key>\0<value>` pair.
    RegRead = 15,
    /// `CreateProcessW` invocation.
    /// `data` = UTF-8 command line.
    ProcessStart = 16,
    /// DoIP UDP/13400 datagram (Vehicle Identification Request / Announcement).
    /// `data` = full UDP payload (DoIP header + body).
    DoipUdp = 17,
    /// `WinHttpSendRequest` / `HttpSendRequestW/A` (and request body via
    /// `WinHttpWriteData`) observed at the API boundary — i.e. the *plaintext*
    /// the application hands to the HTTP stack, before TLS encryption.
    /// `channel_id` = lower 32 bits of the request handle (correlates with the
    /// matching response). `tx_flags` = total request-body length. `data` =
    /// UTF-8 `"<VERB> <URL>\r\n<headers>\r\n\r\n"` optionally followed by a body
    /// sample (truncated to [`MAX_DATA_LEN`]).
    HttpRequest = 18,
    /// `WinHttpQueryHeaders` (raw response headers) and `WinHttp/InternetReadData`
    /// body observed at the API boundary — the *plaintext* the HTTP stack
    /// returns, after TLS decryption. `channel_id` = request handle. `tx_flags`
    /// = total body length. `data` = UTF-8 `"<status-line>\r\n<headers>\r\n\r\n"`
    /// optionally followed by a body sample (truncated to [`MAX_DATA_LEN`]).
    HttpResponse = 19,
};

enum class Direction : std::uint8_t {
    ClientToEcu = 0,
    EcuToClient = 1,
};

// Tag prefixes used inside `Kind::Ioctl` payloads. The analyzer dispatches on
// these to recover the structured input/output (SCONFIG_LIST, SBYTE_ARRAY,
// scalar). One byte at offset 0 of `data`. Mirrors
// `meru_analyzer::wire::parse_ioctl_payload`.
constexpr std::uint8_t IOCTL_PAYLOAD_NONE = 0;
constexpr std::uint8_t IOCTL_PAYLOAD_SCONFIG_LIST = 1;
constexpr std::uint8_t IOCTL_PAYLOAD_SBYTE_ARRAY = 2;
constexpr std::uint8_t IOCTL_PAYLOAD_U32 = 3;

// Send one trace frame. Best effort, never throws.
void send_frame(Kind kind, Direction dir, std::uint32_t device_id,
                std::uint32_t channel_id, PASSTHRU_MSG const* msg);

// Send an opaque event with no PASSTHRU_MSG payload (open/close/connect/...).
void send_event(Kind kind, std::uint32_t device_id, std::uint32_t channel_id,
                std::uint32_t protocol_id, char const* utf8_text);

// Send a host-side observability event (FileOpen / FileRead / LibraryLoad /
// RegRead / ProcessStart). The frame carries the [`HOST_EVENT_PID`] marker in
// `protocol_id`. `channel_id` and `tx_flags` are forwarded verbatim (FileRead
// uses them for the file handle and total byte count respectively); all other
// kinds pass 0. `data` is an arbitrary byte payload (UTF-8 text, a NUL-joined
// key/value pair, or a binary read sample) and is truncated to
// [`MAX_DATA_LEN`]. Best effort, never throws.
void send_host_event(Kind kind, std::uint32_t channel_id, std::uint32_t tx_flags,
                     void const* data, std::uint32_t data_len);

// Emit a single `Kind::Ioctl` trace frame carrying a structured payload.
// * `channel_id` — J2534 channel id (or device id for SetProgrammingVoltage).
// * `ioctl_id`   — J2534 IOCTL id, copied into the frame's `tx_flags` slot so
//                  the analyzer can dispatch on it without a separate field.
// * `dir`        — ClientToEcu for the input snapshot, EcuToClient for output.
// * `payload`    — already-tagged bytes (caller writes IOCTL_PAYLOAD_* + body),
//                  truncated to [`MAX_DATA_LEN`]. Best effort, never throws.
void send_ioctl_event(std::uint32_t channel_id, std::uint32_t ioctl_id,
                      Direction dir, void const* payload, std::uint32_t payload_len);

// Lazy-init the pipe handle on first use. Idempotent.
void ensure_open();

// Close the pipe (called from DllMain on PROCESS_DETACH).
void shutdown();

} // namespace meru::j2534::wire

#endif // MERU_WIRE_H
