/*
 * ============================================================================
 * 单字节操作码格式化层头文件 / Single-Byte Opcode Formatter Layer Header (Layer 3.3)
 * ============================================================================
 */

#ifndef FORMATTER_SINGLE_BYTE_H
#define FORMATTER_SINGLE_BYTE_H

#include "DisasmTypes.h"
#include "Formatter.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * 单字节操作码指令格式化 / Single-Byte Opcode Instruction Formatting
 * ============================================================================ */

/* 格式化单字节操作码指令 / Format single-byte opcode instruction */
    disasm_bool format_single_byte_inst(
    disasm_formatter_ctx_t* ctx,
    const disasm_inst_t* inst
);

#ifdef __cplusplus
}
#endif

#endif /* FORMATTER_SINGLE_BYTE_H */
