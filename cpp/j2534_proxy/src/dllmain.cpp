// DllMain — keep it minimal; the loader lock forbids serious work here.

#if defined(_WIN32)
#include <windows.h>

#include "file_tracer.h"
#include "wire.h"

BOOL APIENTRY DllMain(HMODULE module, DWORD reason, LPVOID /*reserved*/) {
    switch (reason) {
        case DLL_PROCESS_ATTACH:
            // Defer LoadLibrary of the OEM driver, pipe-open and IAT hooks to
            // first use — touching the loader here risks a deadlock.
            DisableThreadLibraryCalls(module);
            break;
        case DLL_PROCESS_DETACH:
            meru::tracer::uninstall();
            meru::j2534::wire::shutdown();
            break;
        default:
            break;
    }
    return TRUE;
}
#endif
