#pragma once

/*
 * ============================================================================
 * 格式化层 / Formatter Layer (Layer 3)
 * ============================================================================
 *
 * 实现指令格式化输出
 * Implements instruction formatting output
 *
 * 支持 Windows 内核/用户层，跨平台
 * Supports Windows Kernel/User mode, Cross-platform
 *
 * ============================================================================
 */

#include "Decoder.h"

#ifdef __cplusplus
extern "C" {
#endif



/* ============================================================================
 * 格式化器上下文 / Formatter Context
 * ============================================================================ */

//typedef struct {
//    disasm_format_opts_t opts;      /* 格式化选项 / Format options */
//    char* buffer;                   /* 输出缓冲区 / Output buffer */
//    disasm_u64 bufferSize;          /* 缓冲区大小 / Buffer size */
//    disasm_u64 length;              /* 当前长度 / Current length */
//    const disasm_inst_t* inst;      /* 当前指令 / Current instruction */
//    void* symCache;                 /* 符号缓存 / Symbol cache */
//} disasm_formatter_ctx_t;


typedef  disasm_decoder_ctx_t disasm_formatter_ctx_t;

/* ============================================================================
 * 格式化器 API / Formatter API
 * ============================================================================ */

/* 获取默认格式化选项 / Get default format options */
disasm_format_opts_t disasm_format_opts_default(void);

/* 初始化格式化器 / Initialize formatter */
disasm_bool disasm_formatter_init(
    disasm_formatter_ctx_t* ctx,
    disasm_u8* buffer,
    disasm_u64 bufferSize,
    const disasm_format_opts_t* opts
);

/* 格式化单条指令 / Format single instruction */
disasm_bool disasm_format(
    disasm_formatter_ctx_t* ctx,
    const disasm_inst_t* inst
);

/* 格式化操作数 / Format operand */
disasm_bool disasm_format_operand(
    disasm_formatter_ctx_t* ctx,
    const disasm_operand_t* op,
    disasm_u64 address
);

/* 格式化地址 / Format address */
disasm_u64 disasm_format_address(
    char* buffer,
    disasm_u64 bufferSize,
    disasm_u64 address,
    disasm_bool uppercase
);

/* 格式化字节码 / Format bytes */
disasm_u64 disasm_format_bytes(
    char* buffer,
    disasm_u64 bufferSize,
    const disasm_u8* bytes,
    disasm_u8 count,
    disasm_bool uppercase
);

#ifdef __cplusplus
}
#endif

/* FORMATTER_H */
