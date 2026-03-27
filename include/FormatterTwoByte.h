/*
 * ============================================================================
 * 双字节操作码格式化层头文件 / Two-Byte Opcode Formatter Layer Header (Layer 3.4)
 * ============================================================================
 */

#ifndef FORMATTER_TWO_BYTE_H
#define FORMATTER_TWO_BYTE_H

#include "DisasmTypes.h"
#include "Formatter.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * 双字节操作码指令格式化 / Two-Byte Opcode Instruction Formatting
 * ============================================================================ */

/* 格式化双字节操作码指令 / Format two-byte opcode instruction */
disasm_bool format_two_byte_inst(
    disasm_formatter_ctx_t* ctx,
    const disasm_inst_t* inst
);

#ifdef __cplusplus
}
#endif

#endif /* FORMATTER_TWO_BYTE_H */
