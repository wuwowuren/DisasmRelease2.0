/*
 * ============================================================================
 * 三字节操作码格式化层头文件 / Three-Byte Opcode Formatter Layer Header (Layer 3.5)
 * ============================================================================
 */

#ifndef FORMATTER_THREE_BYTE_H
#define FORMATTER_THREE_BYTE_H

#include "DisasmTypes.h"
#include "Formatter.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * 三字节操作码指令格式化 / Three-Byte Opcode Instruction Formatting
 * ============================================================================ */

/* 格式化三字节操作码指令 (0F 38 xx) / Format three-byte opcode instruction (0F 38 xx) */
disasm_bool format_three_byte_38_inst(
    disasm_formatter_ctx_t* ctx,
    const disasm_inst_t* inst
);

/* 格式化三字节操作码指令 (0F 3A xx) / Format three-byte opcode instruction (0F 3A xx) */
 disasm_bool format_three_byte_3a_inst(
    disasm_formatter_ctx_t* ctx,
    const disasm_inst_t* inst
);

#ifdef __cplusplus
}
#endif

#endif /* FORMATTER_THREE_BYTE_H */
