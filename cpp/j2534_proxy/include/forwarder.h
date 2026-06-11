// Lazy-loader for the original OEM J2534 driver (e.g. vxdiag_original.dll).
//
// Resolves the 14 SAE J2534 exports the first time they are called and caches
// the function pointers in a singleton. We intentionally avoid loading at
// DllMain time — that would deadlock if the OEM DLL touches the loader lock.

#ifndef MERU_FORWARDER_H
#define MERU_FORWARDER_H

#include "j2534.h"

namespace meru::j2534 {

struct ForwardTable {
    decltype(&PassThruOpen) Open = nullptr;
    decltype(&PassThruClose) Close = nullptr;
    decltype(&PassThruConnect) Connect = nullptr;
    decltype(&PassThruDisconnect) Disconnect = nullptr;
    decltype(&PassThruReadMsgs) ReadMsgs = nullptr;
    decltype(&PassThruWriteMsgs) WriteMsgs = nullptr;
    decltype(&PassThruStartPeriodicMsg) StartPeriodic = nullptr;
    decltype(&PassThruStopPeriodicMsg) StopPeriodic = nullptr;
    decltype(&PassThruStartMsgFilter) StartFilter = nullptr;
    decltype(&PassThruStopMsgFilter) StopFilter = nullptr;
    decltype(&PassThruSetProgrammingVoltage) SetVoltage = nullptr;
    decltype(&PassThruReadVersion) ReadVersion = nullptr;
    decltype(&PassThruGetLastError) GetLastError_ = nullptr;
    decltype(&PassThruIoctl) Ioctl = nullptr;
};

// Returns a populated table (or nullptr if the OEM driver could not be loaded).
ForwardTable const* table();

} // namespace meru::j2534

#endif // MERU_FORWARDER_H
