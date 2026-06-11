// Lazy loader for the OEM J2534 driver.

#include "forwarder.h"

#if defined(_WIN32)
#include <windows.h>

#include <atomic>
#include <cstring>
#include <mutex>

namespace meru::j2534 {

namespace {

constexpr wchar_t const* kDefaultOemDll = L"vxdiag_original.dll";

HMODULE g_oem = nullptr;
ForwardTable g_table;
// Hand-rolled "call-once" using an atomic flag + a mutex so we are not
// dependent on `std::call_once`, which is broken in mingw-w64's win32 threads
// runtime.
std::atomic<bool> g_loaded{false};
std::mutex g_load_mu;
std::atomic<bool> g_load_failed{false};

template <typename Fn>
Fn resolve(HMODULE m, char const* name) {
    return reinterpret_cast<Fn>(GetProcAddress(m, name));
}

void load_oem_dll_locked() {
    // Allow override via env var so the user can point at any J2534 driver.
    wchar_t buf[MAX_PATH] = {0};
    DWORD n = GetEnvironmentVariableW(L"MERU_OEM_J2534_DLL", buf,
                                      static_cast<DWORD>(sizeof(buf) / sizeof(buf[0])));
    wchar_t const* dll = (n > 0 && n < MAX_PATH) ? buf : kDefaultOemDll;
    g_oem = LoadLibraryW(dll);
    if (!g_oem) {
        g_load_failed.store(true, std::memory_order_release);
        return;
    }
    g_table.Open = resolve<decltype(g_table.Open)>(g_oem, "PassThruOpen");
    g_table.Close = resolve<decltype(g_table.Close)>(g_oem, "PassThruClose");
    g_table.Connect = resolve<decltype(g_table.Connect)>(g_oem, "PassThruConnect");
    g_table.Disconnect = resolve<decltype(g_table.Disconnect)>(g_oem, "PassThruDisconnect");
    g_table.ReadMsgs = resolve<decltype(g_table.ReadMsgs)>(g_oem, "PassThruReadMsgs");
    g_table.WriteMsgs = resolve<decltype(g_table.WriteMsgs)>(g_oem, "PassThruWriteMsgs");
    g_table.StartPeriodic =
        resolve<decltype(g_table.StartPeriodic)>(g_oem, "PassThruStartPeriodicMsg");
    g_table.StopPeriodic =
        resolve<decltype(g_table.StopPeriodic)>(g_oem, "PassThruStopPeriodicMsg");
    g_table.StartFilter = resolve<decltype(g_table.StartFilter)>(g_oem, "PassThruStartMsgFilter");
    g_table.StopFilter = resolve<decltype(g_table.StopFilter)>(g_oem, "PassThruStopMsgFilter");
    g_table.SetVoltage =
        resolve<decltype(g_table.SetVoltage)>(g_oem, "PassThruSetProgrammingVoltage");
    g_table.ReadVersion = resolve<decltype(g_table.ReadVersion)>(g_oem, "PassThruReadVersion");
    g_table.GetLastError_ =
        resolve<decltype(g_table.GetLastError_)>(g_oem, "PassThruGetLastError");
    g_table.Ioctl = resolve<decltype(g_table.Ioctl)>(g_oem, "PassThruIoctl");
}

} // namespace

ForwardTable const* table() {
    if (!g_loaded.load(std::memory_order_acquire)) {
        std::lock_guard<std::mutex> lk(g_load_mu);
        if (!g_loaded.load(std::memory_order_relaxed)) {
            load_oem_dll_locked();
            g_loaded.store(true, std::memory_order_release);
        }
    }
    if (g_load_failed.load(std::memory_order_acquire)) {
        return nullptr;
    }
    return &g_table;
}

} // namespace meru::j2534

#else // !_WIN32

namespace meru::j2534 {
ForwardTable const* table() { return nullptr; }
} // namespace meru::j2534

#endif
