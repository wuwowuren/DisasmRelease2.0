/*
 * ============================================================================
 * 操作数格式化层头文件 / Operand Formatter Layer Header (Layer 3.2)
 * ============================================================================
 */

#ifndef FORMATTER_OPERAND_H
#define FORMATTER_OPERAND_H

#include "DisasmTypes.h"
#include "Formatter.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * 主操作数格式化接口 / Main Operand Formatting Interface
 * ============================================================================ */

/* 格式化单个操作数 / Format single operand */
disasm_bool disasm_format_operand(
    disasm_formatter_ctx_t* ctx,
    const disasm_operand_t* op,
    disasm_u64 address
);

#ifdef __cplusplus
}
#endif

#endif /* FORMATTER_OPERAND_H */
