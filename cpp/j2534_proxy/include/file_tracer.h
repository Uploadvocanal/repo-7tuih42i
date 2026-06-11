// Host-activity tracer.
//
// Installs Import-Address-Table (IAT) hooks into every module loaded in the
// Xentry host process so that file, registry, DLL-load and child-process
// activity is mirrored to the same Named Pipe as the J2534 diagnostic trace.
//
// The hooks are *observe-only*: each detour calls the genuine API, captures a
// summary, forwards it to `wire::send_host_event`, and returns the real result
// unchanged. Behaviour of the host process is never altered.
//
// IAT hooking only catches functions that are imported through a module's
// import table; calls resolved dynamically via `GetProcAddress` are not seen
// (that gap is covered by the planned ETW consumer). Hooking `LoadLibrary*`
// lets us re-scan and patch modules loaded after install time.

#ifndef MERU_FILE_TRACER_H
#define MERU_FILE_TRACER_H

namespace meru::tracer {

// Patch the IAT of every currently-loaded module. Idempotent and thread-safe;
// safe to call repeatedly (e.g. after a `LoadLibrary`). Never throws.
void install();

// Best-effort restore of the original IAT entries. Called from DllMain on
// process detach.
void uninstall();

} // namespace meru::tracer

#endif // MERU_FILE_TRACER_H
