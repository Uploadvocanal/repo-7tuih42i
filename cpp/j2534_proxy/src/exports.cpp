// SAE J2534 PassThru exports.
//
// Each entry point:
//   1. Forwards immediately to the OEM driver (zero behavioural change).
//   2. Emits one or two trace frames to the named pipe for the analyzer.
//
// The shim never blocks on the pipe — if the pipe is missing or full the
// frame is silently dropped (see wire.cpp).

#if defined(_WIN32)
#include <windows.h>
#endif

#include <cstdio>
#include <cstring>

#include "file_tracer.h"
#include "forwarder.h"
#include "ioctl_dissect.h"
#include "j2534.h"
#include "wire.h"

namespace ioctl_dissect = meru::j2534::ioctl_dissect;

using meru::j2534::table;
namespace wire = meru::j2534::wire;

namespace {

constexpr J2534_STATUS J2534_ERR_DEVICE_NOT_CONNECTED = 0x08;

bool ensure_table() {
    auto const* t = table();
    return t != nullptr && t->Open != nullptr;
}

} // namespace

extern "C" {

J2534_STATUS J2534_CALL PassThruOpen(void* pName, unsigned long* pDeviceID) {
    if (!ensure_table() || table()->Open == nullptr) {
        return J2534_ERR_DEVICE_NOT_CONNECTED;
    }
    wire::ensure_open();
    // First entry point Xentry calls — safe (outside loader lock) to install
    // the host-activity IAT hooks now.
    meru::tracer::install();
    auto rc = table()->Open(pName, pDeviceID);
    wire::send_event(wire::Kind::Open, pDeviceID ? *pDeviceID : 0, 0, 0,
                     pName ? static_cast<char const*>(pName) : nullptr);
    return rc;
}

J2534_STATUS J2534_CALL PassThruClose(unsigned long DeviceID) {
    if (!ensure_table() || table()->Close == nullptr) {
        return J2534_ERR_DEVICE_NOT_CONNECTED;
    }
    auto rc = table()->Close(DeviceID);
    wire::send_event(wire::Kind::Close, DeviceID, 0, 0, nullptr);
    return rc;
}

J2534_STATUS J2534_CALL PassThruConnect(unsigned long DeviceID, unsigned long ProtocolID,
                                        unsigned long Flags, unsigned long Baudrate,
                                        unsigned long* pChannelID) {
    if (!ensure_table() || table()->Connect == nullptr) {
        return J2534_ERR_DEVICE_NOT_CONNECTED;
    }
    auto rc = table()->Connect(DeviceID, ProtocolID, Flags, Baudrate, pChannelID);
    char buf[64];
    std::snprintf(buf, sizeof(buf), "flags=%lu baud=%lu", Flags, Baudrate);
    wire::send_event(wire::Kind::Connect, DeviceID, pChannelID ? *pChannelID : 0,
                     static_cast<unsigned long>(ProtocolID), buf);
    return rc;
}

J2534_STATUS J2534_CALL PassThruDisconnect(unsigned long ChannelID) {
    if (!ensure_table() || table()->Disconnect == nullptr) {
        return J2534_ERR_DEVICE_NOT_CONNECTED;
    }
    auto rc = table()->Disconnect(ChannelID);
    wire::send_event(wire::Kind::Disconnect, 0, ChannelID, 0, nullptr);
    return rc;
}

J2534_STATUS J2534_CALL PassThruReadMsgs(unsigned long ChannelID, PASSTHRU_MSG* pMsg,
                                         unsigned long* pNumMsgs, unsigned long Timeout) {
    if (!ensure_table() || table()->ReadMsgs == nullptr) {
        return J2534_ERR_DEVICE_NOT_CONNECTED;
    }
    auto rc = table()->ReadMsgs(ChannelID, pMsg, pNumMsgs, Timeout);
    if (rc == J2534_STATUS_NOERROR && pMsg != nullptr && pNumMsgs != nullptr) {
        unsigned long n = *pNumMsgs;
        for (unsigned long i = 0; i < n; ++i) {
            wire::send_frame(wire::Kind::ReadMsg, wire::Direction::EcuToClient, 0, ChannelID,
                             &pMsg[i]);
        }
    }
    return rc;
}

J2534_STATUS J2534_CALL PassThruWriteMsgs(unsigned long ChannelID, PASSTHRU_MSG* pMsg,
                                          unsigned long* pNumMsgs, unsigned long Timeout) {
    if (!ensure_table() || table()->WriteMsgs == nullptr) {
        return J2534_ERR_DEVICE_NOT_CONNECTED;
    }
    if (pMsg != nullptr && pNumMsgs != nullptr) {
        unsigned long n = *pNumMsgs;
        for (unsigned long i = 0; i < n; ++i) {
            wire::send_frame(wire::Kind::WriteMsg, wire::Direction::ClientToEcu, 0, ChannelID,
                             &pMsg[i]);
        }
    }
    return table()->WriteMsgs(ChannelID, pMsg, pNumMsgs, Timeout);
}

J2534_STATUS J2534_CALL PassThruStartPeriodicMsg(unsigned long ChannelID, PASSTHRU_MSG* pMsg,
                                                 unsigned long* pMsgID,
                                                 unsigned long TimeInterval) {
    if (!ensure_table() || table()->StartPeriodic == nullptr) {
        return J2534_ERR_DEVICE_NOT_CONNECTED;
    }
    if (pMsg != nullptr) {
        wire::send_frame(wire::Kind::PeriodicMsg, wire::Direction::ClientToEcu, 0, ChannelID, pMsg);
    }
    return table()->StartPeriodic(ChannelID, pMsg, pMsgID, TimeInterval);
}

J2534_STATUS J2534_CALL PassThruStopPeriodicMsg(unsigned long ChannelID, unsigned long MsgID) {
    if (!ensure_table() || table()->StopPeriodic == nullptr) {
        return J2534_ERR_DEVICE_NOT_CONNECTED;
    }
    return table()->StopPeriodic(ChannelID, MsgID);
}

J2534_STATUS J2534_CALL PassThruStartMsgFilter(unsigned long ChannelID, unsigned long FilterType,
                                               PASSTHRU_MSG* pMaskMsg, PASSTHRU_MSG* pPatternMsg,
                                               PASSTHRU_MSG* pFlowControlMsg,
                                               unsigned long* pFilterID) {
    if (!ensure_table() || table()->StartFilter == nullptr) {
        return J2534_ERR_DEVICE_NOT_CONNECTED;
    }
    if (pMaskMsg) {
        wire::send_frame(wire::Kind::StartFilter, wire::Direction::ClientToEcu, 0, ChannelID,
                         pMaskMsg);
    }
    if (pPatternMsg) {
        wire::send_frame(wire::Kind::StartFilter, wire::Direction::ClientToEcu, 0, ChannelID,
                         pPatternMsg);
    }
    if (pFlowControlMsg) {
        wire::send_frame(wire::Kind::StartFilter, wire::Direction::ClientToEcu, 0, ChannelID,
                         pFlowControlMsg);
    }
    char ev[32];
    std::snprintf(ev, sizeof(ev), "filter_type=%lu", FilterType);
    wire::send_event(wire::Kind::StartFilter, 0, ChannelID, 0, ev);
    return table()->StartFilter(ChannelID, FilterType, pMaskMsg, pPatternMsg, pFlowControlMsg,
                                pFilterID);
}

J2534_STATUS J2534_CALL PassThruStopMsgFilter(unsigned long ChannelID, unsigned long FilterID) {
    if (!ensure_table() || table()->StopFilter == nullptr) {
        return J2534_ERR_DEVICE_NOT_CONNECTED;
    }
    return table()->StopFilter(ChannelID, FilterID);
}

J2534_STATUS J2534_CALL PassThruSetProgrammingVoltage(unsigned long DeviceID,
                                                     unsigned long PinNumber,
                                                     unsigned long Voltage) {
    if (!ensure_table() || table()->SetVoltage == nullptr) {
        return J2534_ERR_DEVICE_NOT_CONNECTED;
    }
    // Encode (PinNumber, Voltage) as a synthetic two-entry SCONFIG_LIST so the
    // analyzer renders it consistently with GET_CONFIG/SET_CONFIG output.
    SCONFIG entries[2] = {
        {/*Parameter=*/0x0001, static_cast<unsigned long>(PinNumber)},
        {/*Parameter=*/0x0002, static_cast<unsigned long>(Voltage)},
    };
    SCONFIG_LIST list{2, entries};
    std::uint8_t payload[ioctl_dissect::MAX_PAYLOAD];
    std::size_t n = ioctl_dissect::dissect_input(J2534_IOCTL_SET_CONFIG, &list, payload,
                                                 sizeof(payload));
    wire::send_ioctl_event(static_cast<std::uint32_t>(DeviceID), J2534_IOCTL_SET_CONFIG,
                           wire::Direction::ClientToEcu, payload,
                           static_cast<std::uint32_t>(n));
    return table()->SetVoltage(DeviceID, PinNumber, Voltage);
}

J2534_STATUS J2534_CALL PassThruReadVersion(unsigned long DeviceID, char* pFirmwareVersion,
                                            char* pDllVersion, char* pApiVersion) {
    if (!ensure_table() || table()->ReadVersion == nullptr) {
        return J2534_ERR_DEVICE_NOT_CONNECTED;
    }
    return table()->ReadVersion(DeviceID, pFirmwareVersion, pDllVersion, pApiVersion);
}

J2534_STATUS J2534_CALL PassThruGetLastError(char* pErrorDescription) {
    if (!ensure_table() || table()->GetLastError_ == nullptr) {
        if (pErrorDescription) {
            std::strncpy(pErrorDescription,
                         "meru shim: OEM driver not loaded "
                         "(set MERU_OEM_J2534_DLL)",
                         80);
        }
        return J2534_ERR_DEVICE_NOT_CONNECTED;
    }
    return table()->GetLastError_(pErrorDescription);
}

J2534_STATUS J2534_CALL PassThruIoctl(unsigned long ChannelID, unsigned long IoctlID,
                                      void* pInput, void* pOutput) {
    if (!ensure_table() || table()->Ioctl == nullptr) {
        return J2534_ERR_DEVICE_NOT_CONNECTED;
    }
    // Snapshot the input *before* the OEM call; some drivers mutate the
    // SCONFIG_LIST in place for symmetric ioctls.
    std::uint8_t in_buf[ioctl_dissect::MAX_PAYLOAD];
    std::size_t in_n = ioctl_dissect::dissect_input(static_cast<std::uint32_t>(IoctlID), pInput,
                                                    in_buf, sizeof(in_buf));
    if (in_n > 0) {
        wire::send_ioctl_event(static_cast<std::uint32_t>(ChannelID),
                               static_cast<std::uint32_t>(IoctlID),
                               wire::Direction::ClientToEcu, in_buf,
                               static_cast<std::uint32_t>(in_n));
    }
    auto rc = table()->Ioctl(ChannelID, IoctlID, pInput, pOutput);
    if (rc == J2534_STATUS_NOERROR) {
        std::uint8_t out_buf[ioctl_dissect::MAX_PAYLOAD];
        std::size_t out_n = ioctl_dissect::dissect_output(static_cast<std::uint32_t>(IoctlID),
                                                          pOutput, out_buf, sizeof(out_buf));
        if (out_n > 0) {
            wire::send_ioctl_event(static_cast<std::uint32_t>(ChannelID),
                                   static_cast<std::uint32_t>(IoctlID),
                                   wire::Direction::EcuToClient, out_buf,
                                   static_cast<std::uint32_t>(out_n));
        }
    }
    return rc;
}

} // extern "C"
