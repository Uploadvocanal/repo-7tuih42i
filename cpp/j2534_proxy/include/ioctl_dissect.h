// Structured dissectors for J2534 PassThruIoctl input/output buffers.
//
// J2534-1:2004 specifies a handful of IOCTLs with distinct in/out layouts:
//
//   GET_CONFIG    output = SCONFIG_LIST*  (parameter/value pairs)
//   SET_CONFIG    input  = SCONFIG_LIST*
//   READ_VBATT    output = unsigned long  (mV)
//   FIVE_BAUD_INIT input = SBYTE_ARRAY*, output = SBYTE_ARRAY*
//   FAST_INIT     input = PASSTHRU_MSG*,  output = PASSTHRU_MSG*
//   CLEAR_*       no params
//
// `dissect_input` / `dissect_output` write a tagged byte sequence to the
// caller-provided buffer; the wire-format is:
//
//   u8  payload_tag        — one of IOCTL_PAYLOAD_*
//   ... variant-specific body (see implementation in ioctl_dissect.cpp).
//
// On unrecognised IOCTLs we still emit a single byte (`IOCTL_PAYLOAD_NONE`)
// so the analyzer's frame counter stays consistent.

#ifndef MERU_IOCTL_DISSECT_H
#define MERU_IOCTL_DISSECT_H

#include "j2534.h"

#include <cstddef>
#include <cstdint>

namespace meru::j2534::ioctl_dissect {

/// Max bytes written by the dissector — chosen to cover a 32-entry
/// SCONFIG_LIST (1 + 4 + 32 * 8 = 261) with comfortable headroom.
constexpr std::size_t MAX_PAYLOAD = 512;

/// Serialize the *input* buffer for the given IOCTL into `out`. Returns the
/// number of bytes written (always ≥ 1: the tag byte).
std::size_t dissect_input(std::uint32_t ioctl_id, void const* input,
                          std::uint8_t* out, std::size_t out_cap) noexcept;

/// Serialize the *output* buffer for the given IOCTL into `out`. Same return
/// contract as `dissect_input`.
std::size_t dissect_output(std::uint32_t ioctl_id, void const* output,
                           std::uint8_t* out, std::size_t out_cap) noexcept;

} // namespace meru::j2534::ioctl_dissect

#endif // MERU_IOCTL_DISSECT_H
