// Host-activity tracer — IAT hooks for file / registry / DLL / process events.
//
// See file_tracer.h for the design rationale. Hooks are observe-only: each
// detour calls the genuine API and forwards a summary to the analyzer pipe.

#include "file_tracer.h"

#if defined(_WIN32)
#include <windows.h>
#include <tlhelp32.h>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <string>
#include <unordered_map>

#include "wire.h"

namespace wire = meru::j2534::wire;

namespace meru::tracer {

namespace {

// While a detour is forwarding a captured event to the pipe it may, in turn,
// call other hooked APIs (indirectly). This thread-local depth counter makes
// the emit-path re-entrancy-safe: nested hooked calls just forward to the real
// API without emitting a (redundant, potentially infinite) event.
thread_local int g_depth = 0;

// Set false on process detach so detours degrade to pure pass-throughs.
std::atomic<bool> g_active{true};

// Our own module handle — never patch our own imports (that would make the
// pipe writer's CreateFileW/WriteFile recurse back into the tracer).
HMODULE g_self = nullptr;

std::mutex g_install_mu;

// RAII helper that marks the current thread as "inside the emit path".
struct EmitGuard {
    bool top;
    EmitGuard() : top(g_depth == 0) { ++g_depth; }
    ~EmitGuard() { --g_depth; }
    // True only for the outermost hooked frame on this thread.
    bool active() const { return top && g_active.load(std::memory_order_acquire); }
};

std::string to_utf8(wchar_t const* w) {
    if (w == nullptr) {
        return {};
    }
    int n = WideCharToMultiByte(CP_UTF8, 0, w, -1, nullptr, 0, nullptr, nullptr);
    if (n <= 1) {
        return {};
    }
    std::string s(static_cast<std::size_t>(n - 1), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w, -1, s.data(), n, nullptr, nullptr);
    return s;
}

std::string to_utf8(char const* a) {
    if (a == nullptr) {
        return {};
    }
    int wn = MultiByteToWideChar(CP_ACP, 0, a, -1, nullptr, 0);
    if (wn <= 1) {
        return {};
    }
    std::wstring w(static_cast<std::size_t>(wn - 1), L'\0');
    MultiByteToWideChar(CP_ACP, 0, a, -1, w.data(), wn);
    return to_utf8(w.c_str());
}

// ---- registry key-handle → path tracking ---------------------------------
//
// RegQueryValueEx only gives us the value name and an opaque HKEY. To produce
// a useful `<key>\0<value>` payload we remember the path each HKEY was opened
// with (RegOpenKeyEx) and resolve the predefined roots.

std::mutex g_key_mu;
std::unordered_map<HKEY, std::string>& key_map() {
    static std::unordered_map<HKEY, std::string> m;
    return m;
}

char const* predefined_root(HKEY h) {
    if (h == HKEY_LOCAL_MACHINE) return "HKLM";
    if (h == HKEY_CURRENT_USER) return "HKCU";
    if (h == HKEY_CLASSES_ROOT) return "HKCR";
    if (h == HKEY_USERS) return "HKU";
    if (h == HKEY_CURRENT_CONFIG) return "HKCC";
    return nullptr;
}

std::string resolve_key(HKEY h) {
    if (char const* root = predefined_root(h)) {
        return root;
    }
    std::lock_guard<std::mutex> lk(g_key_mu);
    auto it = key_map().find(h);
    if (it != key_map().end()) {
        return it->second;
    }
    char buf[32];
    std::snprintf(buf, sizeof(buf), "<hkey:%p>", static_cast<void*>(h));
    return buf;
}

void remember_key(HKEY parent, std::string const& sub, HKEY opened) {
    if (opened == nullptr) {
        return;
    }
    std::string full = resolve_key(parent);
    if (!sub.empty()) {
        full += '\\';
        full += sub;
    }
    std::lock_guard<std::mutex> lk(g_key_mu);
    key_map()[opened] = std::move(full);
}

void forget_key(HKEY h) {
    std::lock_guard<std::mutex> lk(g_key_mu);
    key_map().erase(h);
}

bool is_pipe_path(std::string const& p) {
    // Skip named pipes (including our own analyzer pipe) to avoid feedback.
    return p.find("\\pipe\\") != std::string::npos || p.find("\\PIPE\\") != std::string::npos;
}

void emit_reg_read(HKEY h, std::string const& value) {
    std::string key = resolve_key(h);
    std::string payload;
    payload.reserve(key.size() + 1 + value.size());
    payload.append(key);
    payload.push_back('\0');
    payload.append(value);
    wire::send_host_event(wire::Kind::RegRead, 0, 0, payload.data(),
                          static_cast<std::uint32_t>(payload.size()));
}

// ---- original function pointers -------------------------------------------

using CreateFileW_t = HANDLE(WINAPI*)(LPCWSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD,
                                      HANDLE);
using CreateFileA_t = HANDLE(WINAPI*)(LPCSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD,
                                      HANDLE);
using ReadFile_t = BOOL(WINAPI*)(HANDLE, LPVOID, DWORD, LPDWORD, LPOVERLAPPED);
using LoadLibraryW_t = HMODULE(WINAPI*)(LPCWSTR);
using LoadLibraryA_t = HMODULE(WINAPI*)(LPCSTR);
using LoadLibraryExW_t = HMODULE(WINAPI*)(LPCWSTR, HANDLE, DWORD);
using RegOpenKeyExW_t = LSTATUS(APIENTRY*)(HKEY, LPCWSTR, DWORD, REGSAM, PHKEY);
using RegOpenKeyExA_t = LSTATUS(APIENTRY*)(HKEY, LPCSTR, DWORD, REGSAM, PHKEY);
using RegQueryValueExW_t = LSTATUS(APIENTRY*)(HKEY, LPCWSTR, LPDWORD, LPDWORD, LPBYTE, LPDWORD);
using RegCloseKey_t = LSTATUS(APIENTRY*)(HKEY);
using CreateProcessW_t = BOOL(WINAPI*)(LPCWSTR, LPWSTR, LPSECURITY_ATTRIBUTES, LPSECURITY_ATTRIBUTES,
                                       BOOL, DWORD, LPVOID, LPCWSTR, LPSTARTUPINFOW,
                                       LPPROCESS_INFORMATION);

CreateFileW_t o_CreateFileW = nullptr;
CreateFileA_t o_CreateFileA = nullptr;
ReadFile_t o_ReadFile = nullptr;
LoadLibraryW_t o_LoadLibraryW = nullptr;
LoadLibraryA_t o_LoadLibraryA = nullptr;
LoadLibraryExW_t o_LoadLibraryExW = nullptr;
RegOpenKeyExW_t o_RegOpenKeyExW = nullptr;
RegOpenKeyExA_t o_RegOpenKeyExA = nullptr;
RegQueryValueExW_t o_RegQueryValueExW = nullptr;
RegCloseKey_t o_RegCloseKey = nullptr;
CreateProcessW_t o_CreateProcessW = nullptr;

constexpr std::uint32_t kReadSampleMax = 64;

// ---- detours --------------------------------------------------------------

HANDLE WINAPI Det_CreateFileW(LPCWSTR name, DWORD access, DWORD share, LPSECURITY_ATTRIBUTES sa,
                              DWORD disp, DWORD flags, HANDLE tmpl) {
    HANDLE h = o_CreateFileW(name, access, share, sa, disp, flags, tmpl);
    EmitGuard g;
    if (g.active() && name != nullptr) {
        std::string p = to_utf8(name);
        if (!p.empty() && !is_pipe_path(p)) {
            wire::send_host_event(wire::Kind::FileOpen,
                                  static_cast<std::uint32_t>(reinterpret_cast<std::uintptr_t>(h)),
                                  0, p.data(), static_cast<std::uint32_t>(p.size()));
        }
    }
    return h;
}

HANDLE WINAPI Det_CreateFileA(LPCSTR name, DWORD access, DWORD share, LPSECURITY_ATTRIBUTES sa,
                              DWORD disp, DWORD flags, HANDLE tmpl) {
    HANDLE h = o_CreateFileA(name, access, share, sa, disp, flags, tmpl);
    EmitGuard g;
    if (g.active() && name != nullptr) {
        std::string p = to_utf8(name);
        if (!p.empty() && !is_pipe_path(p)) {
            wire::send_host_event(wire::Kind::FileOpen,
                                  static_cast<std::uint32_t>(reinterpret_cast<std::uintptr_t>(h)),
                                  0, p.data(), static_cast<std::uint32_t>(p.size()));
        }
    }
    return h;
}

BOOL WINAPI Det_ReadFile(HANDLE file, LPVOID buf, DWORD to_read, LPDWORD read, LPOVERLAPPED ov) {
    BOOL ok = o_ReadFile(file, buf, to_read, read, ov);
    EmitGuard g;
    if (g.active() && ok && buf != nullptr && read != nullptr) {
        DWORD n = *read;
        std::uint32_t sample = n < kReadSampleMax ? n : kReadSampleMax;
        wire::send_host_event(wire::Kind::FileRead,
                              static_cast<std::uint32_t>(reinterpret_cast<std::uintptr_t>(file)), n,
                              buf, sample);
    }
    return ok;
}

HMODULE WINAPI Det_LoadLibraryW(LPCWSTR name) {
    HMODULE m = o_LoadLibraryW(name);
    {
        EmitGuard g;
        if (g.active() && name != nullptr) {
            std::string s = to_utf8(name);
            wire::send_host_event(wire::Kind::LibraryLoad, 0, 0, s.data(),
                                  static_cast<std::uint32_t>(s.size()));
        }
    }
    if (m != nullptr && g_depth == 0) {
        install(); // newly loaded module may import functions we want to trace
    }
    return m;
}

HMODULE WINAPI Det_LoadLibraryA(LPCSTR name) {
    HMODULE m = o_LoadLibraryA(name);
    {
        EmitGuard g;
        if (g.active() && name != nullptr) {
            std::string s = to_utf8(name);
            wire::send_host_event(wire::Kind::LibraryLoad, 0, 0, s.data(),
                                  static_cast<std::uint32_t>(s.size()));
        }
    }
    if (m != nullptr && g_depth == 0) {
        install();
    }
    return m;
}

HMODULE WINAPI Det_LoadLibraryExW(LPCWSTR name, HANDLE file, DWORD flags) {
    HMODULE m = o_LoadLibraryExW(name, file, flags);
    {
        EmitGuard g;
        if (g.active() && name != nullptr) {
            std::string s = to_utf8(name);
            wire::send_host_event(wire::Kind::LibraryLoad, 0, 0, s.data(),
                                  static_cast<std::uint32_t>(s.size()));
        }
    }
    if (m != nullptr && g_depth == 0) {
        install();
    }
    return m;
}

LSTATUS APIENTRY Det_RegOpenKeyExW(HKEY key, LPCWSTR sub, DWORD opts, REGSAM sam, PHKEY result) {
    LSTATUS rc = o_RegOpenKeyExW(key, sub, opts, sam, result);
    EmitGuard g;
    if (g.active() && rc == ERROR_SUCCESS && result != nullptr) {
        remember_key(key, to_utf8(sub), *result);
    }
    return rc;
}

LSTATUS APIENTRY Det_RegOpenKeyExA(HKEY key, LPCSTR sub, DWORD opts, REGSAM sam, PHKEY result) {
    LSTATUS rc = o_RegOpenKeyExA(key, sub, opts, sam, result);
    EmitGuard g;
    if (g.active() && rc == ERROR_SUCCESS && result != nullptr) {
        remember_key(key, to_utf8(sub), *result);
    }
    return rc;
}

LSTATUS APIENTRY Det_RegQueryValueExW(HKEY key, LPCWSTR value, LPDWORD reserved, LPDWORD type,
                                      LPBYTE data, LPDWORD cb) {
    LSTATUS rc = o_RegQueryValueExW(key, value, reserved, type, data, cb);
    EmitGuard g;
    if (g.active()) {
        emit_reg_read(key, to_utf8(value));
    }
    return rc;
}

LSTATUS APIENTRY Det_RegCloseKey(HKEY key) {
    forget_key(key);
    return o_RegCloseKey(key);
}

BOOL WINAPI Det_CreateProcessW(LPCWSTR app, LPWSTR cmd, LPSECURITY_ATTRIBUTES pa,
                               LPSECURITY_ATTRIBUTES ta, BOOL inherit, DWORD flags, LPVOID env,
                               LPCWSTR cwd, LPSTARTUPINFOW si, LPPROCESS_INFORMATION pi) {
    BOOL ok = o_CreateProcessW(app, cmd, pa, ta, inherit, flags, env, cwd, si, pi);
    EmitGuard g;
    if (g.active() && ok) {
        std::string s = cmd != nullptr ? to_utf8(cmd) : to_utf8(app);
        if (!s.empty()) {
            wire::send_host_event(wire::Kind::ProcessStart, 0, 0, s.data(),
                                  static_cast<std::uint32_t>(s.size()));
        }
    }
    return ok;
}

// ---- HTTP observability (WinHTTP / WinINet) -------------------------------
//
// These detours observe HTTP at the API boundary — i.e. the *plaintext* the
// application hands to / receives from the HTTP stack, before TLS encryption
// and after TLS decryption respectively. They are read-only: we never alter
// the request, the TLS handshake or the server's certificate validation. This
// is the same kind of in-process API observation as the file/registry hooks;
// it does not bypass, weaken or impersonate any certificate.
//
// WinHTTP and WinINet are hooked purely by imported-symbol name. We never link
// against winhttp.lib / wininet.lib and deliberately avoid including
// <winhttp.h> together with <wininet.h> (they redefine several shared
// INTERNET_* symbols). The handful of opaque types and flag constants we need
// are declared locally with their documented values.

using HINTERNET = void*;
using INTERNET_PORT = WORD;

constexpr DWORD kWinHttpFlagSecure = 0x0080'0000;       // WINHTTP_FLAG_SECURE
constexpr DWORD kWinINetFlagSecure = 0x0080'0000;       // INTERNET_FLAG_SECURE
constexpr DWORD kQueryRawHeadersCrlf = 22;              // *_QUERY_RAW_HEADERS_CRLF
constexpr std::uint32_t kHttpBodyMax = 2048;            // body sample cap per frame

using WinHttpConnect_t = HINTERNET(WINAPI*)(HINTERNET, LPCWSTR, INTERNET_PORT, DWORD);
using WinHttpOpenRequest_t = HINTERNET(WINAPI*)(HINTERNET, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR,
                                                LPCWSTR*, DWORD);
using WinHttpSendRequest_t = BOOL(WINAPI*)(HINTERNET, LPCWSTR, DWORD, LPVOID, DWORD, DWORD,
                                           DWORD_PTR);
using WinHttpWriteData_t = BOOL(WINAPI*)(HINTERNET, LPCVOID, DWORD, LPDWORD);
using WinHttpReceiveResponse_t = BOOL(WINAPI*)(HINTERNET, LPVOID);
using WinHttpQueryHeaders_t = BOOL(WINAPI*)(HINTERNET, DWORD, LPCWSTR, LPVOID, LPDWORD, LPDWORD);
using WinHttpReadData_t = BOOL(WINAPI*)(HINTERNET, LPVOID, DWORD, LPDWORD);
using WinHttpCloseHandle_t = BOOL(WINAPI*)(HINTERNET);

using InternetConnectW_t = HINTERNET(WINAPI*)(HINTERNET, LPCWSTR, INTERNET_PORT, LPCWSTR, LPCWSTR,
                                              DWORD, DWORD, DWORD_PTR);
using InternetConnectA_t = HINTERNET(WINAPI*)(HINTERNET, LPCSTR, INTERNET_PORT, LPCSTR, LPCSTR,
                                              DWORD, DWORD, DWORD_PTR);
using HttpOpenRequestW_t = HINTERNET(WINAPI*)(HINTERNET, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR,
                                              LPCWSTR*, DWORD, DWORD_PTR);
using HttpOpenRequestA_t = HINTERNET(WINAPI*)(HINTERNET, LPCSTR, LPCSTR, LPCSTR, LPCSTR, LPCSTR*,
                                              DWORD, DWORD_PTR);
using HttpSendRequestW_t = BOOL(WINAPI*)(HINTERNET, LPCWSTR, DWORD, LPVOID, DWORD);
using HttpSendRequestA_t = BOOL(WINAPI*)(HINTERNET, LPCSTR, DWORD, LPVOID, DWORD);
using HttpQueryInfoW_t = BOOL(WINAPI*)(HINTERNET, DWORD, LPVOID, LPDWORD, LPDWORD);
using InternetReadFile_t = BOOL(WINAPI*)(HINTERNET, LPVOID, DWORD, LPDWORD);
using InternetCloseHandle_t = BOOL(WINAPI*)(HINTERNET);

WinHttpConnect_t o_WinHttpConnect = nullptr;
WinHttpOpenRequest_t o_WinHttpOpenRequest = nullptr;
WinHttpSendRequest_t o_WinHttpSendRequest = nullptr;
WinHttpWriteData_t o_WinHttpWriteData = nullptr;
WinHttpReceiveResponse_t o_WinHttpReceiveResponse = nullptr;
WinHttpQueryHeaders_t o_WinHttpQueryHeaders = nullptr;
WinHttpReadData_t o_WinHttpReadData = nullptr;
WinHttpCloseHandle_t o_WinHttpCloseHandle = nullptr;
InternetConnectW_t o_InternetConnectW = nullptr;
InternetConnectA_t o_InternetConnectA = nullptr;
HttpOpenRequestW_t o_HttpOpenRequestW = nullptr;
HttpOpenRequestA_t o_HttpOpenRequestA = nullptr;
HttpSendRequestW_t o_HttpSendRequestW = nullptr;
HttpSendRequestA_t o_HttpSendRequestA = nullptr;
HttpQueryInfoW_t o_HttpQueryInfoW = nullptr;
InternetReadFile_t o_InternetReadFile = nullptr;
InternetCloseHandle_t o_InternetCloseHandle = nullptr;

// Per-handle context so a request frame can carry the full method + URL.
struct HttpReq {
    std::string verb;
    std::string url;
};

std::mutex g_http_mu;
std::unordered_map<void*, std::string>& http_conn_map() {
    static std::unordered_map<void*, std::string> m; // connect handle → "host:port"
    return m;
}
std::unordered_map<void*, HttpReq>& http_req_map() {
    static std::unordered_map<void*, HttpReq> m; // request handle → method + URL
    return m;
}

std::uint32_t handle32(void* h) {
    return static_cast<std::uint32_t>(reinterpret_cast<std::uintptr_t>(h));
}

void rstrip_crlf(std::string& s) {
    while (!s.empty() && (s.back() == '\r' || s.back() == '\n')) {
        s.pop_back();
    }
}

std::string host_port(std::string host, unsigned port) {
    char buf[16];
    std::snprintf(buf, sizeof(buf), ":%u", port);
    host += buf;
    return host;
}

void remember_conn(void* conn, std::string hp) {
    if (conn == nullptr) {
        return;
    }
    std::lock_guard<std::mutex> lk(g_http_mu);
    http_conn_map()[conn] = std::move(hp);
}

void remember_req(void* conn, void* req, std::string verb, std::string object, bool secure) {
    if (req == nullptr) {
        return;
    }
    std::string hostport;
    {
        std::lock_guard<std::mutex> lk(g_http_mu);
        auto it = http_conn_map().find(conn);
        if (it != http_conn_map().end()) {
            hostport = it->second;
        }
    }
    if (object.empty()) {
        object = "/";
    }
    HttpReq r;
    r.verb = verb.empty() ? std::string("GET") : std::move(verb);
    r.url = (secure ? "https://" : "http://") + hostport + object;
    std::lock_guard<std::mutex> lk(g_http_mu);
    http_req_map()[req] = std::move(r);
}

std::string request_line(void* req) {
    std::lock_guard<std::mutex> lk(g_http_mu);
    auto it = http_req_map().find(req);
    if (it == http_req_map().end()) {
        return "GET <unknown>";
    }
    return it->second.verb + " " + it->second.url;
}

void forget_http(void* h) {
    std::lock_guard<std::mutex> lk(g_http_mu);
    http_conn_map().erase(h);
    http_req_map().erase(h);
}

// Convert a possibly length-counted header block to UTF-8. `len_chars` may be
// 0 or (DWORD)-1 to mean "NUL-terminated".
std::string headers_w(LPCWSTR h, DWORD len_chars) {
    if (h == nullptr) {
        return {};
    }
    if (len_chars == 0 || len_chars == static_cast<DWORD>(-1)) {
        return to_utf8(h);
    }
    std::wstring w(h, len_chars);
    return to_utf8(w.c_str());
}

std::string headers_a(LPCSTR h, DWORD len_chars) {
    if (h == nullptr) {
        return {};
    }
    if (len_chars == 0 || len_chars == static_cast<DWORD>(-1)) {
        return to_utf8(h);
    }
    return to_utf8(std::string(h, len_chars).c_str());
}

// Assemble "<VERB> <URL>\r\n<headers>" for a request frame.
std::string build_req_head(void* req, std::string extra_headers) {
    std::string head = request_line(req);
    rstrip_crlf(extra_headers);
    if (!extra_headers.empty()) {
        head += "\r\n";
        head += extra_headers;
    }
    return head;
}

// Emit one HTTP frame: data = head + "\r\n\r\n" + body sample.
void emit_http(wire::Kind kind, void* handle, std::string const& head, std::uint32_t total_body,
               void const* body, std::uint32_t body_len) {
    std::string payload = head;
    payload += "\r\n\r\n";
    if (body != nullptr && body_len > 0) {
        payload.append(static_cast<char const*>(body), body_len);
    }
    wire::send_host_event(kind, handle32(handle), total_body, payload.data(),
                          static_cast<std::uint32_t>(payload.size()));
}

// Query the raw response headers via the genuine API and emit an HttpResponse
// frame. `query` is the captured original (WinHttp or WinINet) — calling it
// directly (not the detour) keeps the emit path re-entrancy-safe.
void emit_response_headers_winhttp(void* req) {
    if (o_WinHttpQueryHeaders == nullptr) {
        return;
    }
    DWORD len = 0;
    o_WinHttpQueryHeaders(req, kQueryRawHeadersCrlf, nullptr, nullptr, &len, nullptr);
    if (len == 0) {
        return;
    }
    std::wstring buf(len / sizeof(wchar_t) + 1, L'\0');
    if (o_WinHttpQueryHeaders(req, kQueryRawHeadersCrlf, nullptr, buf.data(), &len, nullptr) == 0) {
        return;
    }
    std::string head = to_utf8(buf.c_str());
    rstrip_crlf(head);
    if (!head.empty()) {
        emit_http(wire::Kind::HttpResponse, req, head, 0, nullptr, 0);
    }
}

void emit_response_headers_wininet(void* req) {
    if (o_HttpQueryInfoW == nullptr) {
        return;
    }
    DWORD len = 0;
    DWORD idx = 0;
    o_HttpQueryInfoW(req, kQueryRawHeadersCrlf, nullptr, &len, &idx);
    if (len == 0) {
        return;
    }
    std::wstring buf(len / sizeof(wchar_t) + 1, L'\0');
    idx = 0;
    if (o_HttpQueryInfoW(req, kQueryRawHeadersCrlf, buf.data(), &len, &idx) == 0) {
        return;
    }
    std::string head = to_utf8(buf.c_str());
    rstrip_crlf(head);
    if (!head.empty()) {
        emit_http(wire::Kind::HttpResponse, req, head, 0, nullptr, 0);
    }
}

// ---- WinHTTP detours ----

HINTERNET WINAPI Det_WinHttpConnect(HINTERNET sess, LPCWSTR server, INTERNET_PORT port,
                                    DWORD reserved) {
    HINTERNET h = o_WinHttpConnect(sess, server, port, reserved);
    EmitGuard g;
    if (g.active() && h != nullptr && server != nullptr) {
        remember_conn(h, host_port(to_utf8(server), static_cast<unsigned>(port)));
    }
    return h;
}

HINTERNET WINAPI Det_WinHttpOpenRequest(HINTERNET conn, LPCWSTR verb, LPCWSTR obj, LPCWSTR ver,
                                        LPCWSTR ref, LPCWSTR* accept, DWORD flags) {
    HINTERNET h = o_WinHttpOpenRequest(conn, verb, obj, ver, ref, accept, flags);
    EmitGuard g;
    if (g.active() && h != nullptr) {
        remember_req(conn, h, to_utf8(verb), to_utf8(obj), (flags & kWinHttpFlagSecure) != 0);
    }
    return h;
}

BOOL WINAPI Det_WinHttpSendRequest(HINTERNET req, LPCWSTR headers, DWORD hlen, LPVOID opt,
                                   DWORD optlen, DWORD total, DWORD_PTR ctx) {
    BOOL ok = o_WinHttpSendRequest(req, headers, hlen, opt, optlen, total, ctx);
    EmitGuard g;
    if (g.active() && ok) {
        std::string head = build_req_head(req, headers_w(headers, hlen));
        std::uint32_t body_total = total != 0 ? total : optlen;
        std::uint32_t sample = optlen < kHttpBodyMax ? optlen : kHttpBodyMax;
        emit_http(wire::Kind::HttpRequest, req, head, body_total, opt, sample);
    }
    return ok;
}

BOOL WINAPI Det_WinHttpWriteData(HINTERNET req, LPCVOID buf, DWORD n, LPDWORD written) {
    BOOL ok = o_WinHttpWriteData(req, buf, n, written);
    EmitGuard g;
    if (g.active() && ok) {
        DWORD w = written != nullptr ? *written : n;
        std::uint32_t sample = w < kHttpBodyMax ? w : kHttpBodyMax;
        emit_http(wire::Kind::HttpRequest, req, "(request body) " + request_line(req), w, buf,
                  sample);
    }
    return ok;
}

BOOL WINAPI Det_WinHttpReceiveResponse(HINTERNET req, LPVOID reserved) {
    BOOL ok = o_WinHttpReceiveResponse(req, reserved);
    EmitGuard g;
    if (g.active() && ok) {
        emit_response_headers_winhttp(req);
    }
    return ok;
}

// Pass-through: present only so `patch_module` captures the genuine pointer
// (used by `emit_response_headers_winhttp`). We do not emit here to avoid
// duplicating the response-header frame.
BOOL WINAPI Det_WinHttpQueryHeaders(HINTERNET req, DWORD level, LPCWSTR name, LPVOID buf,
                                    LPDWORD buflen, LPDWORD idx) {
    return o_WinHttpQueryHeaders(req, level, name, buf, buflen, idx);
}

BOOL WINAPI Det_WinHttpReadData(HINTERNET req, LPVOID buf, DWORD toread, LPDWORD read) {
    BOOL ok = o_WinHttpReadData(req, buf, toread, read);
    EmitGuard g;
    if (g.active() && ok && read != nullptr && *read > 0 && buf != nullptr) {
        DWORD n = *read;
        std::uint32_t sample = n < kHttpBodyMax ? n : kHttpBodyMax;
        emit_http(wire::Kind::HttpResponse, req, "(response body) " + request_line(req), n, buf,
                  sample);
    }
    return ok;
}

BOOL WINAPI Det_WinHttpCloseHandle(HINTERNET h) {
    forget_http(h);
    return o_WinHttpCloseHandle(h);
}

// ---- WinINet detours ----

HINTERNET WINAPI Det_InternetConnectW(HINTERNET h, LPCWSTR server, INTERNET_PORT port, LPCWSTR user,
                                      LPCWSTR pass, DWORD service, DWORD flags, DWORD_PTR ctx) {
    HINTERNET r = o_InternetConnectW(h, server, port, user, pass, service, flags, ctx);
    EmitGuard g;
    if (g.active() && r != nullptr && server != nullptr) {
        remember_conn(r, host_port(to_utf8(server), static_cast<unsigned>(port)));
    }
    return r;
}

HINTERNET WINAPI Det_InternetConnectA(HINTERNET h, LPCSTR server, INTERNET_PORT port, LPCSTR user,
                                      LPCSTR pass, DWORD service, DWORD flags, DWORD_PTR ctx) {
    HINTERNET r = o_InternetConnectA(h, server, port, user, pass, service, flags, ctx);
    EmitGuard g;
    if (g.active() && r != nullptr && server != nullptr) {
        remember_conn(r, host_port(to_utf8(server), static_cast<unsigned>(port)));
    }
    return r;
}

HINTERNET WINAPI Det_HttpOpenRequestW(HINTERNET conn, LPCWSTR verb, LPCWSTR obj, LPCWSTR ver,
                                      LPCWSTR ref, LPCWSTR* accept, DWORD flags, DWORD_PTR ctx) {
    HINTERNET r = o_HttpOpenRequestW(conn, verb, obj, ver, ref, accept, flags, ctx);
    EmitGuard g;
    if (g.active() && r != nullptr) {
        remember_req(conn, r, to_utf8(verb), to_utf8(obj), (flags & kWinINetFlagSecure) != 0);
    }
    return r;
}

HINTERNET WINAPI Det_HttpOpenRequestA(HINTERNET conn, LPCSTR verb, LPCSTR obj, LPCSTR ver,
                                      LPCSTR ref, LPCSTR* accept, DWORD flags, DWORD_PTR ctx) {
    HINTERNET r = o_HttpOpenRequestA(conn, verb, obj, ver, ref, accept, flags, ctx);
    EmitGuard g;
    if (g.active() && r != nullptr) {
        remember_req(conn, r, to_utf8(verb), to_utf8(obj), (flags & kWinINetFlagSecure) != 0);
    }
    return r;
}

BOOL WINAPI Det_HttpSendRequestW(HINTERNET req, LPCWSTR headers, DWORD hlen, LPVOID opt,
                                 DWORD optlen) {
    BOOL ok = o_HttpSendRequestW(req, headers, hlen, opt, optlen);
    EmitGuard g;
    if (g.active() && ok) {
        std::string head = build_req_head(req, headers_w(headers, hlen));
        std::uint32_t sample = optlen < kHttpBodyMax ? optlen : kHttpBodyMax;
        emit_http(wire::Kind::HttpRequest, req, head, optlen, opt, sample);
        emit_response_headers_wininet(req);
    }
    return ok;
}

BOOL WINAPI Det_HttpSendRequestA(HINTERNET req, LPCSTR headers, DWORD hlen, LPVOID opt,
                                 DWORD optlen) {
    BOOL ok = o_HttpSendRequestA(req, headers, hlen, opt, optlen);
    EmitGuard g;
    if (g.active() && ok) {
        std::string head = build_req_head(req, headers_a(headers, hlen));
        std::uint32_t sample = optlen < kHttpBodyMax ? optlen : kHttpBodyMax;
        emit_http(wire::Kind::HttpRequest, req, head, optlen, opt, sample);
        emit_response_headers_wininet(req);
    }
    return ok;
}

// Pass-through to capture the genuine pointer (see WinHttpQueryHeaders).
BOOL WINAPI Det_HttpQueryInfoW(HINTERNET req, DWORD level, LPVOID buf, LPDWORD buflen,
                               LPDWORD idx) {
    return o_HttpQueryInfoW(req, level, buf, buflen, idx);
}

BOOL WINAPI Det_InternetReadFile(HINTERNET h, LPVOID buf, DWORD toread, LPDWORD read) {
    BOOL ok = o_InternetReadFile(h, buf, toread, read);
    EmitGuard g;
    if (g.active() && ok && read != nullptr && *read > 0 && buf != nullptr) {
        DWORD n = *read;
        std::uint32_t sample = n < kHttpBodyMax ? n : kHttpBodyMax;
        emit_http(wire::Kind::HttpResponse, h, "(response body) " + request_line(h), n, buf,
                  sample);
    }
    return ok;
}

BOOL WINAPI Det_InternetCloseHandle(HINTERNET h) {
    forget_http(h);
    return o_InternetCloseHandle(h);
}

// ---- IAT patching ---------------------------------------------------------

struct Hook {
    char const* name; // imported function name (matched regardless of source DLL)
    void* detour;
    void** original;
};

Hook const* hooks(std::size_t& count) {
    static Hook const table[] = {
        {"CreateFileW", reinterpret_cast<void*>(&Det_CreateFileW),
         reinterpret_cast<void**>(&o_CreateFileW)},
        {"CreateFileA", reinterpret_cast<void*>(&Det_CreateFileA),
         reinterpret_cast<void**>(&o_CreateFileA)},
        {"ReadFile", reinterpret_cast<void*>(&Det_ReadFile),
         reinterpret_cast<void**>(&o_ReadFile)},
        {"LoadLibraryW", reinterpret_cast<void*>(&Det_LoadLibraryW),
         reinterpret_cast<void**>(&o_LoadLibraryW)},
        {"LoadLibraryA", reinterpret_cast<void*>(&Det_LoadLibraryA),
         reinterpret_cast<void**>(&o_LoadLibraryA)},
        {"LoadLibraryExW", reinterpret_cast<void*>(&Det_LoadLibraryExW),
         reinterpret_cast<void**>(&o_LoadLibraryExW)},
        {"RegOpenKeyExW", reinterpret_cast<void*>(&Det_RegOpenKeyExW),
         reinterpret_cast<void**>(&o_RegOpenKeyExW)},
        {"RegOpenKeyExA", reinterpret_cast<void*>(&Det_RegOpenKeyExA),
         reinterpret_cast<void**>(&o_RegOpenKeyExA)},
        {"RegQueryValueExW", reinterpret_cast<void*>(&Det_RegQueryValueExW),
         reinterpret_cast<void**>(&o_RegQueryValueExW)},
        {"RegCloseKey", reinterpret_cast<void*>(&Det_RegCloseKey),
         reinterpret_cast<void**>(&o_RegCloseKey)},
        {"CreateProcessW", reinterpret_cast<void*>(&Det_CreateProcessW),
         reinterpret_cast<void**>(&o_CreateProcessW)},
        // ---- HTTP (WinHTTP) ----
        {"WinHttpConnect", reinterpret_cast<void*>(&Det_WinHttpConnect),
         reinterpret_cast<void**>(&o_WinHttpConnect)},
        {"WinHttpOpenRequest", reinterpret_cast<void*>(&Det_WinHttpOpenRequest),
         reinterpret_cast<void**>(&o_WinHttpOpenRequest)},
        {"WinHttpSendRequest", reinterpret_cast<void*>(&Det_WinHttpSendRequest),
         reinterpret_cast<void**>(&o_WinHttpSendRequest)},
        {"WinHttpWriteData", reinterpret_cast<void*>(&Det_WinHttpWriteData),
         reinterpret_cast<void**>(&o_WinHttpWriteData)},
        {"WinHttpReceiveResponse", reinterpret_cast<void*>(&Det_WinHttpReceiveResponse),
         reinterpret_cast<void**>(&o_WinHttpReceiveResponse)},
        {"WinHttpQueryHeaders", reinterpret_cast<void*>(&Det_WinHttpQueryHeaders),
         reinterpret_cast<void**>(&o_WinHttpQueryHeaders)},
        {"WinHttpReadData", reinterpret_cast<void*>(&Det_WinHttpReadData),
         reinterpret_cast<void**>(&o_WinHttpReadData)},
        {"WinHttpCloseHandle", reinterpret_cast<void*>(&Det_WinHttpCloseHandle),
         reinterpret_cast<void**>(&o_WinHttpCloseHandle)},
        // ---- HTTP (WinINet) ----
        {"InternetConnectW", reinterpret_cast<void*>(&Det_InternetConnectW),
         reinterpret_cast<void**>(&o_InternetConnectW)},
        {"InternetConnectA", reinterpret_cast<void*>(&Det_InternetConnectA),
         reinterpret_cast<void**>(&o_InternetConnectA)},
        {"HttpOpenRequestW", reinterpret_cast<void*>(&Det_HttpOpenRequestW),
         reinterpret_cast<void**>(&o_HttpOpenRequestW)},
        {"HttpOpenRequestA", reinterpret_cast<void*>(&Det_HttpOpenRequestA),
         reinterpret_cast<void**>(&o_HttpOpenRequestA)},
        {"HttpSendRequestW", reinterpret_cast<void*>(&Det_HttpSendRequestW),
         reinterpret_cast<void**>(&o_HttpSendRequestW)},
        {"HttpSendRequestA", reinterpret_cast<void*>(&Det_HttpSendRequestA),
         reinterpret_cast<void**>(&o_HttpSendRequestA)},
        {"HttpQueryInfoW", reinterpret_cast<void*>(&Det_HttpQueryInfoW),
         reinterpret_cast<void**>(&o_HttpQueryInfoW)},
        {"InternetReadFile", reinterpret_cast<void*>(&Det_InternetReadFile),
         reinterpret_cast<void**>(&o_InternetReadFile)},
        {"InternetCloseHandle", reinterpret_cast<void*>(&Det_InternetCloseHandle),
         reinterpret_cast<void**>(&o_InternetCloseHandle)},
    };
    count = sizeof(table) / sizeof(table[0]);
    return table;
}

void write_slot(void** slot, void* value) {
    DWORD old = 0;
    if (VirtualProtect(slot, sizeof(void*), PAGE_READWRITE, &old)) {
        *slot = value;
        VirtualProtect(slot, sizeof(void*), old, &old);
    }
}

void patch_module(HMODULE hmod) {
    if (hmod == nullptr || hmod == g_self) {
        return;
    }
    auto* base = reinterpret_cast<BYTE*>(hmod);
    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) {
        return;
    }
    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS*>(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) {
        return;
    }
    auto const& dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (dir.VirtualAddress == 0) {
        return;
    }

    std::size_t n_hooks = 0;
    Hook const* table = hooks(n_hooks);

    auto* desc = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(base + dir.VirtualAddress);
    for (; desc->Name != 0; ++desc) {
        DWORD names_rva = desc->OriginalFirstThunk ? desc->OriginalFirstThunk : desc->FirstThunk;
        if (names_rva == 0) {
            continue;
        }
        auto* names = reinterpret_cast<IMAGE_THUNK_DATA*>(base + names_rva);
        auto* iat = reinterpret_cast<IMAGE_THUNK_DATA*>(base + desc->FirstThunk);
        for (; names->u1.AddressOfData != 0; ++names, ++iat) {
            if (names->u1.Ordinal & IMAGE_ORDINAL_FLAG) {
                continue; // imported by ordinal — no name to match
            }
            auto* by_name =
                reinterpret_cast<IMAGE_IMPORT_BY_NAME*>(base + names->u1.AddressOfData);
            char const* fname = reinterpret_cast<char const*>(by_name->Name);
            for (std::size_t i = 0; i < n_hooks; ++i) {
                if (std::strcmp(fname, table[i].name) != 0) {
                    continue;
                }
                auto* slot = reinterpret_cast<void**>(&iat->u1.Function);
                void* current = *slot;
                if (current == table[i].detour) {
                    break; // already patched
                }
                if (*table[i].original == nullptr) {
                    *table[i].original = current; // capture the genuine API
                }
                write_slot(slot, table[i].detour);
                break;
            }
        }
    }
}

} // namespace

void install() {
    std::lock_guard<std::mutex> lk(g_install_mu);
    if (g_self == nullptr) {
        GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                               GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                           reinterpret_cast<LPCWSTR>(&install), &g_self);
    }
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, 0);
    if (snap == INVALID_HANDLE_VALUE) {
        return;
    }
    MODULEENTRY32W me;
    me.dwSize = sizeof(me);
    if (Module32FirstW(snap, &me)) {
        do {
            patch_module(me.hModule);
        } while (Module32NextW(snap, &me));
    }
    CloseHandle(snap);
}

void uninstall() {
    // Pure pass-through from now on. We deliberately do NOT unpatch IATs here:
    // uninstall runs from DllMain(PROCESS_DETACH) under the loader lock, where
    // walking the module list is unsafe. The shim is designed to stay loaded
    // for the lifetime of the host process (it is the active J2534 driver), so
    // the detours are never called after this point.
    g_active.store(false, std::memory_order_release);
}

} // namespace meru::tracer

#else // !_WIN32

namespace meru::tracer {
void install() {}
void uninstall() {}
} // namespace meru::tracer

#endif
