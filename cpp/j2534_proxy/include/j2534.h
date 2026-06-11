// SAE J2534-1:2004 PassThru API (subset we need).
//
// The full spec is publicly available; we redeclare only the symbols and
// types required by our shim. This header is independent of any particular
// vendor SDK so the proxy can be built without a Drew Tech / Vector / VXDIAG
// SDK on the build machine.

#ifndef MERU_J2534_H
#define MERU_J2534_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define J2534_CALL __stdcall

// Status codes — only the ones our shim returns or forwards directly.
typedef long J2534_STATUS;
#define J2534_STATUS_NOERROR 0x00

// Protocols (subset).
#define J2534_PROTOCOL_J1850VPW    0x01
#define J2534_PROTOCOL_J1850PWM    0x02
#define J2534_PROTOCOL_ISO9141     0x03
#define J2534_PROTOCOL_ISO14230    0x04
#define J2534_PROTOCOL_CAN         0x05
#define J2534_PROTOCOL_ISO15765    0x06
#define J2534_PROTOCOL_SCI_A_ENGINE 0x07
#define J2534_PROTOCOL_SCI_A_TRANS  0x08
#define J2534_PROTOCOL_SCI_B_ENGINE 0x09
#define J2534_PROTOCOL_SCI_B_TRANS  0x0A

// IOCTL ids (subset).
#define J2534_IOCTL_GET_CONFIG 0x01
#define J2534_IOCTL_SET_CONFIG 0x02
#define J2534_IOCTL_READ_VBATT 0x03
#define J2534_IOCTL_FIVE_BAUD_INIT 0x04
#define J2534_IOCTL_FAST_INIT 0x05
#define J2534_IOCTL_CLEAR_TX_BUFFER 0x07
#define J2534_IOCTL_CLEAR_RX_BUFFER 0x08
#define J2534_IOCTL_CLEAR_PERIODIC_MSGS 0x09
#define J2534_IOCTL_CLEAR_MSG_FILTERS 0x0A

typedef struct PASSTHRU_MSG {
    unsigned long ProtocolID;
    unsigned long RxStatus;
    unsigned long TxFlags;
    unsigned long Timestamp;
    unsigned long DataSize;
    unsigned long ExtraDataIndex;
    unsigned char Data[4128];
} PASSTHRU_MSG;

typedef struct SCONFIG {
    unsigned long Parameter;
    unsigned long Value;
} SCONFIG;

typedef struct SCONFIG_LIST {
    unsigned long NumOfParams;
    SCONFIG* ConfigPtr;
} SCONFIG_LIST;

typedef struct SBYTE_ARRAY {
    unsigned long NumOfBytes;
    unsigned char* BytePtr;
} SBYTE_ARRAY;

// 14 standard J2534 v04.04 entry points we re-export.
J2534_STATUS J2534_CALL PassThruOpen(void* pName, unsigned long* pDeviceID);
J2534_STATUS J2534_CALL PassThruClose(unsigned long DeviceID);
J2534_STATUS J2534_CALL PassThruConnect(unsigned long DeviceID, unsigned long ProtocolID,
                                        unsigned long Flags, unsigned long Baudrate,
                                        unsigned long* pChannelID);
J2534_STATUS J2534_CALL PassThruDisconnect(unsigned long ChannelID);
J2534_STATUS J2534_CALL PassThruReadMsgs(unsigned long ChannelID, PASSTHRU_MSG* pMsg,
                                         unsigned long* pNumMsgs, unsigned long Timeout);
J2534_STATUS J2534_CALL PassThruWriteMsgs(unsigned long ChannelID, PASSTHRU_MSG* pMsg,
                                          unsigned long* pNumMsgs, unsigned long Timeout);
J2534_STATUS J2534_CALL PassThruStartPeriodicMsg(unsigned long ChannelID, PASSTHRU_MSG* pMsg,
                                                 unsigned long* pMsgID, unsigned long TimeInterval);
J2534_STATUS J2534_CALL PassThruStopPeriodicMsg(unsigned long ChannelID, unsigned long MsgID);
J2534_STATUS J2534_CALL PassThruStartMsgFilter(unsigned long ChannelID, unsigned long FilterType,
                                               PASSTHRU_MSG* pMaskMsg, PASSTHRU_MSG* pPatternMsg,
                                               PASSTHRU_MSG* pFlowControlMsg,
                                               unsigned long* pFilterID);
J2534_STATUS J2534_CALL PassThruStopMsgFilter(unsigned long ChannelID, unsigned long FilterID);
J2534_STATUS J2534_CALL PassThruSetProgrammingVoltage(unsigned long DeviceID, unsigned long PinNumber,
                                                     unsigned long Voltage);
J2534_STATUS J2534_CALL PassThruReadVersion(unsigned long DeviceID, char* pFirmwareVersion,
                                            char* pDllVersion, char* pApiVersion);
J2534_STATUS J2534_CALL PassThruGetLastError(char* pErrorDescription);
J2534_STATUS J2534_CALL PassThruIoctl(unsigned long ChannelID, unsigned long IoctlID,
                                      void* pInput, void* pOutput);

#ifdef __cplusplus
} // extern "C"
#endif

#endif // MERU_J2534_H
