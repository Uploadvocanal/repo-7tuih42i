// J2534 IOCTL input/output serialiser. See ioctl_dissect.h.

#include "ioctl_dissect.h"
#include "wire.h"

#include <cstdint>
#include <cstring>

namespace meru::j2534::ioctl_dissect {

namespace {

// Little-endian u32 writer. Returns advanced cursor.
std::uint8_t* put_u32_le(std::uint8_t* p, std::uint32_t v) noexcept {
    p[0] = static_cast<std::uint8_t>(v);
    p[1] = static_cast<std::uint8_t>(v >> 8);
    p[2] = static_cast<std::uint8_t>(v >> 16);
    p[3] = static_cast<std::uint8_t>(v >> 24);
    return p + 4;
}

// Serialise an SCONFIG_LIST. Layout:
//   u8  tag = IOCTL_PAYLOAD_SCONFIG_LIST
//   u32 num_params  (clamped to fit inside `out_cap`)
//   <num_params> × (u32 param, u32 value)
std::size_t emit_sconfig_list(SCONFIG_LIST const* list, std::uint8_t* out,
                              std::size_t out_cap) noexcept {
    if (out_cap < 5) {
        return 0;
    }
    out[0] = wire::IOCTL_PAYLOAD_SCONFIG_LIST;
    // Hard-fault tolerance: if ConfigPtr is null, emit 0 entries rather than
    // dereferencing.
    std::uint32_t n = (list && list->ConfigPtr) ? list->NumOfParams : 0;
    // Each entry costs 8 bytes; cap to the buffer.
    std::size_t per_entry = 8;
    std::size_t hdr = 5;
    std::uint32_t max_fit = static_cast<std::uint32_t>((out_cap - hdr) / per_entry);
    if (n > max_fit) {
        n = max_fit;
    }
    put_u32_le(out + 1, n);
    std::uint8_t* cursor = out + hdr;
    if (n > 0 && list && list->ConfigPtr) {
        for (std::uint32_t i = 0; i < n; ++i) {
            cursor = put_u32_le(cursor, list->ConfigPtr[i].Parameter);
            cursor = put_u32_le(cursor, list->ConfigPtr[i].Value);
        }
    }
    return static_cast<std::size_t>(cursor - out);
}

// Serialise an SBYTE_ARRAY. Layout:
//   u8  tag = IOCTL_PAYLOAD_SBYTE_ARRAY
//   u32 num_bytes
//   <num_bytes> bytes
std::size_t emit_sbyte_array(SBYTE_ARRAY const* arr, std::uint8_t* out,
                             std::size_t out_cap) noexcept {
    if (out_cap < 5) {
        return 0;
    }
    out[0] = wire::IOCTL_PAYLOAD_SBYTE_ARRAY;
    std::uint32_t n = (arr && arr->BytePtr) ? arr->NumOfBytes : 0;
    std::size_t hdr = 5;
    std::size_t cap_for_data = out_cap - hdr;
    if (n > cap_for_data) {
        n = static_cast<std::uint32_t>(cap_for_data);
    }
    put_u32_le(out + 1, n);
    if (n > 0 && arr && arr->BytePtr) {
        std::memcpy(out + hdr, arr->BytePtr, n);
    }
    return hdr + n;
}

// Serialise a scalar u32. Layout:
//   u8  tag = IOCTL_PAYLOAD_U32
//   u32 value
std::size_t emit_u32(std::uint32_t v, std::uint8_t* out, std::size_t out_cap) noexcept {
    if (out_cap < 5) {
        return 0;
    }
    out[0] = wire::IOCTL_PAYLOAD_U32;
    put_u32_le(out + 1, v);
    return 5;
}

std::size_t emit_none(std::uint8_t* out, std::size_t out_cap) noexcept {
    if (out_cap < 1) {
        return 0;
    }
    out[0] = wire::IOCTL_PAYLOAD_NONE;
    return 1;
}

} // namespace

std::size_t dissect_input(std::uint32_t ioctl_id, void const* input,
                          std::uint8_t* out, std::size_t out_cap) noexcept {
    if (!out || out_cap == 0) {
        return 0;
    }
    switch (ioctl_id) {
    case J2534_IOCTL_SET_CONFIG:
        return emit_sconfig_list(static_cast<SCONFIG_LIST const*>(input), out, out_cap);
    case J2534_IOCTL_FIVE_BAUD_INIT:
        return emit_sbyte_array(static_cast<SBYTE_ARRAY const*>(input), out, out_cap);
    case J2534_IOCTL_FAST_INIT:
        // Per J2534-1:2004 §10.5.4 the input to FAST_INIT is a PASSTHRU_MSG;
        // we forward the structured Data buffer as an SBYTE_ARRAY-shaped
        // chunk so the analyzer can dispatch a single decoder.
        if (input) {
            auto const* msg = static_cast<PASSTHRU_MSG const*>(input);
            SBYTE_ARRAY shim{};
            shim.NumOfBytes = msg->DataSize;
            shim.BytePtr = const_cast<unsigned char*>(msg->Data);
            return emit_sbyte_array(&shim, out, out_cap);
        }
        return emit_none(out, out_cap);
    default:
        return emit_none(out, out_cap);
    }
}

std::size_t dissect_output(std::uint32_t ioctl_id, void const* output,
                           std::uint8_t* out, std::size_t out_cap) noexcept {
    if (!out || out_cap == 0) {
        return 0;
    }
    switch (ioctl_id) {
    case J2534_IOCTL_GET_CONFIG:
        return emit_sconfig_list(static_cast<SCONFIG_LIST const*>(output), out, out_cap);
    case J2534_IOCTL_READ_VBATT: {
        std::uint32_t v = output ? *static_cast<std::uint32_t const*>(output) : 0;
        return emit_u32(v, out, out_cap);
    }
    case J2534_IOCTL_FIVE_BAUD_INIT:
        return emit_sbyte_array(static_cast<SBYTE_ARRAY const*>(output), out, out_cap);
    case J2534_IOCTL_FAST_INIT:
        if (output) {
            auto const* msg = static_cast<PASSTHRU_MSG const*>(output);
            SBYTE_ARRAY shim{};
            shim.NumOfBytes = msg->DataSize;
            shim.BytePtr = const_cast<unsigned char*>(msg->Data);
            return emit_sbyte_array(&shim, out, out_cap);
        }
        return emit_none(out, out_cap);
    default:
        return emit_none(out, out_cap);
    }
}

} // namespace meru::j2534::ioctl_dissect
