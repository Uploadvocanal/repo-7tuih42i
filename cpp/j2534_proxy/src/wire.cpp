// Named-pipe writer for J2534 trace frames.

#include "wire.h"

#if defined(_WIN32)
#include <windows.h>

#include <atomic>
#include <cstring>
#include <mutex>

namespace meru::j2534::wire {

namespace {

constexpr wchar_t const* kDefaultPipeName = L"\\\\.\\pipe\\meru_j2534";

HANDLE g_pipe = INVALID_HANDLE_VALUE;
std::mutex g_pipe_mu;
std::atomic<bool> g_disabled{false};

std::uint64_t now_micros_unix() {
    FILETIME ft;
    GetSystemTimePreciseAsFileTime(&ft);
    ULARGE_INTEGER u;
    u.HighPart = ft.dwHighDateTime;
    u.LowPart = ft.dwLowDateTime;
    // FILETIME is 100-ns intervals since 1601-01-01 UTC; UNIX epoch offset is
    // 11644473600 seconds = 116444736000000000 100-ns ticks.
    auto unix_ticks = u.QuadPart - 116444736000000000ULL;
    return unix_ticks / 10ULL;
}

void write_all_locked(void const* buf, std::size_t n) {
    if (g_pipe == INVALID_HANDLE_VALUE) {
        return;
    }
    DWORD written = 0;
    if (!WriteFile(g_pipe, buf, static_cast<DWORD>(n), &written, nullptr) || written != n) {
        // Pipe likely closed by the analyzer. Drop the handle; future calls
        // will try to re-open.
        CloseHandle(g_pipe);
        g_pipe = INVALID_HANDLE_VALUE;
    }
}

void try_open_locked() {
    if (g_pipe != INVALID_HANDLE_VALUE || g_disabled.load(std::memory_order_acquire)) {
        return;
    }
    wchar_t buf[256] = {0};
    DWORD n = GetEnvironmentVariableW(L"MERU_J2534_PIPE", buf,
                                      static_cast<DWORD>(sizeof(buf) / sizeof(buf[0])));
    wchar_t const* name = (n > 0 && n < 256) ? buf : kDefaultPipeName;
    g_pipe = CreateFileW(name, GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
    if (g_pipe == INVALID_HANDLE_VALUE) {
        // Analyzer isn't listening — fine, we just drop trace frames. We will
        // retry the next call.
    }
}

void encode_header(std::uint8_t* out, Kind kind, Direction dir, std::uint32_t device_id,
                   std::uint32_t channel_id, std::uint32_t protocol_id,
                   std::uint32_t rx_status, std::uint32_t tx_flags, std::uint32_t data_len) {
    auto u32 = [out](std::size_t offset, std::uint32_t v) {
        out[offset + 0] = static_cast<std::uint8_t>(v);
        out[offset + 1] = static_cast<std::uint8_t>(v >> 8);
        out[offset + 2] = static_cast<std::uint8_t>(v >> 16);
        out[offset + 3] = static_cast<std::uint8_t>(v >> 24);
    };
    auto u64 = [out](std::size_t offset, std::uint64_t v) {
        for (std::size_t i = 0; i < 8; ++i) {
            out[offset + i] = static_cast<std::uint8_t>(v >> (8 * i));
        }
    };
    u32(0, MAGIC);
    out[4] = VERSION;
    out[5] = static_cast<std::uint8_t>(kind);
    out[6] = static_cast<std::uint8_t>(dir);
    out[7] = 0;
    u64(8, now_micros_unix());
    u32(16, device_id);
    u32(20, channel_id);
    u32(24, protocol_id);
    u32(28, rx_status);
    // Frame is split across two 32-byte halves for tx_flags+data_len.
    (void)tx_flags;
    (void)data_len;
}

} // namespace

void ensure_open() {
    std::lock_guard<std::mutex> lk(g_pipe_mu);
    try_open_locked();
}

void send_frame(Kind kind, Direction dir, std::uint32_t device_id, std::uint32_t channel_id,
                PASSTHRU_MSG const* msg) {
    if (g_disabled.load(std::memory_order_acquire)) {
        return;
    }
    std::lock_guard<std::mutex> lk(g_pipe_mu);
    try_open_locked();
    if (g_pipe == INVALID_HANDLE_VALUE) {
        return;
    }

    std::uint8_t header[HEADER_SIZE + 8];
    std::memset(header, 0, sizeof(header));
    encode_header(header, kind, dir, device_id, channel_id,
                  msg ? static_cast<std::uint32_t>(msg->ProtocolID) : 0,
                  msg ? static_cast<std::uint32_t>(msg->RxStatus) : 0,
                  msg ? static_cast<std::uint32_t>(msg->TxFlags) : 0,
                  msg ? static_cast<std::uint32_t>(msg->DataSize) : 0);
    // tx_flags + data_len follow the 32-byte fixed header.
    std::uint32_t tx_flags = msg ? static_cast<std::uint32_t>(msg->TxFlags) : 0;
    std::uint32_t data_len = msg ? static_cast<std::uint32_t>(msg->DataSize) : 0;
    if (data_len > sizeof(msg->Data)) {
        data_len = static_cast<std::uint32_t>(sizeof(msg->Data));
    }
    header[HEADER_SIZE + 0] = static_cast<std::uint8_t>(tx_flags);
    header[HEADER_SIZE + 1] = static_cast<std::uint8_t>(tx_flags >> 8);
    header[HEADER_SIZE + 2] = static_cast<std::uint8_t>(tx_flags >> 16);
    header[HEADER_SIZE + 3] = static_cast<std::uint8_t>(tx_flags >> 24);
    header[HEADER_SIZE + 4] = static_cast<std::uint8_t>(data_len);
    header[HEADER_SIZE + 5] = static_cast<std::uint8_t>(data_len >> 8);
    header[HEADER_SIZE + 6] = static_cast<std::uint8_t>(data_len >> 16);
    header[HEADER_SIZE + 7] = static_cast<std::uint8_t>(data_len >> 24);

    write_all_locked(header, sizeof(header));
    if (msg && data_len > 0) {
        write_all_locked(msg->Data, data_len);
    }
}

void send_event(Kind kind, std::uint32_t device_id, std::uint32_t channel_id,
                std::uint32_t protocol_id, char const* utf8_text) {
    if (g_disabled.load(std::memory_order_acquire)) {
        return;
    }
    std::lock_guard<std::mutex> lk(g_pipe_mu);
    try_open_locked();
    if (g_pipe == INVALID_HANDLE_VALUE) {
        return;
    }
    std::uint8_t header[HEADER_SIZE + 8];
    std::memset(header, 0, sizeof(header));
    encode_header(header, kind, Direction::ClientToEcu, device_id, channel_id, protocol_id, 0, 0,
                  0);
    std::uint32_t data_len =
        utf8_text ? static_cast<std::uint32_t>(std::strlen(utf8_text)) : 0;
    header[HEADER_SIZE + 4] = static_cast<std::uint8_t>(data_len);
    header[HEADER_SIZE + 5] = static_cast<std::uint8_t>(data_len >> 8);
    header[HEADER_SIZE + 6] = static_cast<std::uint8_t>(data_len >> 16);
    header[HEADER_SIZE + 7] = static_cast<std::uint8_t>(data_len >> 24);
    write_all_locked(header, sizeof(header));
    if (data_len > 0 && utf8_text) {
        write_all_locked(utf8_text, data_len);
    }
}

void send_host_event(Kind kind, std::uint32_t channel_id, std::uint32_t tx_flags,
                     void const* data, std::uint32_t data_len) {
    if (g_disabled.load(std::memory_order_acquire)) {
        return;
    }
    std::lock_guard<std::mutex> lk(g_pipe_mu);
    try_open_locked();
    if (g_pipe == INVALID_HANDLE_VALUE) {
        return;
    }
    if (data == nullptr) {
        data_len = 0;
    }
    if (data_len > MAX_DATA_LEN) {
        data_len = MAX_DATA_LEN;
    }
    std::uint8_t header[HEADER_SIZE + 8];
    std::memset(header, 0, sizeof(header));
    encode_header(header, kind, Direction::ClientToEcu, 0, channel_id, HOST_EVENT_PID, 0, 0, 0);
    header[HEADER_SIZE + 0] = static_cast<std::uint8_t>(tx_flags);
    header[HEADER_SIZE + 1] = static_cast<std::uint8_t>(tx_flags >> 8);
    header[HEADER_SIZE + 2] = static_cast<std::uint8_t>(tx_flags >> 16);
    header[HEADER_SIZE + 3] = static_cast<std::uint8_t>(tx_flags >> 24);
    header[HEADER_SIZE + 4] = static_cast<std::uint8_t>(data_len);
    header[HEADER_SIZE + 5] = static_cast<std::uint8_t>(data_len >> 8);
    header[HEADER_SIZE + 6] = static_cast<std::uint8_t>(data_len >> 16);
    header[HEADER_SIZE + 7] = static_cast<std::uint8_t>(data_len >> 24);
    write_all_locked(header, sizeof(header));
    if (data_len > 0) {
        write_all_locked(data, data_len);
    }
}

void send_ioctl_event(std::uint32_t channel_id, std::uint32_t ioctl_id, Direction dir,
                      void const* payload, std::uint32_t payload_len) {
    if (g_disabled.load(std::memory_order_acquire)) {
        return;
    }
    std::lock_guard<std::mutex> lk(g_pipe_mu);
    try_open_locked();
    if (g_pipe == INVALID_HANDLE_VALUE) {
        return;
    }
    if (payload == nullptr) {
        payload_len = 0;
    }
    if (payload_len > MAX_DATA_LEN) {
        payload_len = MAX_DATA_LEN;
    }
    std::uint8_t header[HEADER_SIZE + 8];
    std::memset(header, 0, sizeof(header));
    // protocol_id intentionally 0 — Ioctl frames carry no protocol context; the
    // ioctl_id rides in tx_flags so the analyzer can dispatch on it.
    encode_header(header, Kind::Ioctl, dir, /*device_id=*/0, channel_id,
                  /*protocol_id=*/0, /*rx_status=*/0, ioctl_id, payload_len);
    header[HEADER_SIZE + 0] = static_cast<std::uint8_t>(ioctl_id);
    header[HEADER_SIZE + 1] = static_cast<std::uint8_t>(ioctl_id >> 8);
    header[HEADER_SIZE + 2] = static_cast<std::uint8_t>(ioctl_id >> 16);
    header[HEADER_SIZE + 3] = static_cast<std::uint8_t>(ioctl_id >> 24);
    header[HEADER_SIZE + 4] = static_cast<std::uint8_t>(payload_len);
    header[HEADER_SIZE + 5] = static_cast<std::uint8_t>(payload_len >> 8);
    header[HEADER_SIZE + 6] = static_cast<std::uint8_t>(payload_len >> 16);
    header[HEADER_SIZE + 7] = static_cast<std::uint8_t>(payload_len >> 24);
    write_all_locked(header, sizeof(header));
    if (payload_len > 0) {
        write_all_locked(payload, payload_len);
    }
}

void shutdown() {
    g_disabled.store(true, std::memory_order_release);
    std::lock_guard<std::mutex> lk(g_pipe_mu);
    if (g_pipe != INVALID_HANDLE_VALUE) {
        CloseHandle(g_pipe);
        g_pipe = INVALID_HANDLE_VALUE;
    }
}

} // namespace meru::j2534::wire

#else // !_WIN32

namespace meru::j2534::wire {
void ensure_open() {}
void send_frame(Kind, Direction, std::uint32_t, std::uint32_t, PASSTHRU_MSG const*) {}
void send_event(Kind, std::uint32_t, std::uint32_t, std::uint32_t, char const*) {}
void send_host_event(Kind, std::uint32_t, std::uint32_t, void const*, std::uint32_t) {}
void send_ioctl_event(std::uint32_t, std::uint32_t, Direction, void const*, std::uint32_t) {}
void shutdown() {}
} // namespace meru::j2534::wire

#endif
