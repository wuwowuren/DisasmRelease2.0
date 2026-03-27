#pragma once

/*
 * ============================================================================
 * 解码层 / Decoder Layer (Layer 2)
 * ============================================================================
 *
 * 实现 x86/x64 指令解码逻辑
 * Implements x86/x64 instruction decoding logic
 *
 * 支持 Windows 内核/用户层，跨平台
 * Supports Windows Kernel/User mode, Cross-platform
 *
 * ============================================================================
 */

#include "InstructionDefs.h"
#include "InstCache.h"
#include "SymbolCache.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * 解码状态 / Decode Status
 * ============================================================================ */

typedef enum {
    DISASM_DECODE_OK = 0,           /* 解码成功 / Decode success */
    DISASM_DECODE_ERROR,            /* 解码错误 / Decode error */
    DISASM_DECODE_INCOMPLETE,       /* 数据不完整 / Incomplete data */
    DISASM_DECODE_INVALID_OPCODE,   /* 无效操作码 / Invalid opcode */
    DISASM_DECODE_INVALID_PREFIX,   /* 无效前缀 / Invalid prefix */
    DISASM_DECODE_INVALID_MODRM,    /* 无效 ModR/M / Invalid ModR/M */
    DISASM_DECODE_INVALID_SIB,      /* 无效 SIB / Invalid SIB */
} disasm_decode_status_t;


/* ============================================================================
 * 格式化选项 / Format Options
 * ============================================================================ */

typedef struct {
    disasm_bool showAddress;        /* 显示地址 / Show address */
    disasm_bool showBytes;          /* 显示字节码 / Show bytes */
    disasm_bool showMnemonic;       /* 显示助记符 / Show mnemonic */
    disasm_bool showOperands;       /* 显示操作数 / Show operands */
    disasm_bool uppercase;          /* 大写 / Uppercase */
    disasm_bool hexPrefix;          /* 十六进制前缀 / Hex prefix (0x) */
    disasm_bool ripRelative;        /* RIP 相对寻址 / RIP-relative addressing */
    disasm_bool resolveSymbols;     /* 解析符号 / Resolve symbols */
    disasm_u8 bytesWidth;           /* 字节码显示宽度 / Bytes display width */
} disasm_format_opts_t;

/* ============================================================================
 * 解码器上下文 / Decoder Context
 * ============================================================================ */

typedef struct {
    /* 输入缓冲区 / Input buffer */
    const disasm_u8* buffer;        /* 指令缓冲区 / Instruction buffer */
    disasm_u64 bufferSize;          /* 缓冲区大小 / Buffer size */
    disasm_u64 offset;              /* 当前偏移 / Current offset */

    /* 解码状态 / Decode state */
    disasm_arch_mode_t mode;        /* 架构模式 / Architecture mode */
    disasm_u64 baseAddress;         /* 基地址 / Base address */
    
    /* 指令缓存 / Instruction cache */

    inst_cache_t* cache;            /* 缓存指针 / Cache pointer */
    disasm_bool useCache;           /* 是否使用缓存 / Use cache flag */
    
    /* 符号缓存 / Symbol cache */
    symbol_cache_t* symCache;       /* 符号缓存指针 / Symbol cache pointer */
    disasm_bool useSymbolCache;     /* 是否使用符号缓存 / Use symbol cache flag */
    disasm_bool resolveBranchSymbols; /* 是否解析分支目标符号 / Resolve branch target symbols */


    disasm_u8* Outbuffer;            // 输出地址
    disasm_u64 OutbufferSize;
    disasm_format_opts_t opts;      /* 格式化选项 / Format options */
    disasm_u64 length;              /* 当前长度 / Current length */
    const disasm_inst_t* inst;      /* 当前指令 / Current instruction */
    inst_cache_t * instCache;        //Format
} disasm_decoder_ctx_t;

/* ============================================================================
 * 解码器 API / Decoder API
 * ============================================================================ */

/* 初始化解码器 / Initialize decoder */
disasm_decode_status_t disasm_decoder_init(
    disasm_decoder_ctx_t* ctx,
    const disasm_u8* buffer,
    disasm_u64 bufferSize,
    disasm_u64 baseAddress,
    disasm_arch_mode_t mode
);

///* 解码单条指令 / Decode single instruction */
//disasm_decode_status_t disasm_decode(
//    disasm_decoder_ctx_t* ctx,
//    disasm_inst_t* inst
//);

/* 极简快速解码 - 绕过所有开销 / Ultra minimal fast decode */
disasm_decode_status_t disasm_decode_Fast(
    disasm_decoder_ctx_t* ctx,
    disasm_inst_t* inst
);

/* 解码单条指令（带调试）/ Decode single instruction with debug */
//disasm_decode_status_t disasm_decode_debug(
//    disasm_decoder_ctx_t* ctx,
//    disasm_inst_t* inst,
//    disasm_u8 expectedLength
//);

/* 获取当前偏移 / Get current offset */
disasm_u64 disasm_decoder_offset(disasm_decoder_ctx_t* ctx);

/* 获取剩余字节数 / Get remaining bytes */
disasm_u64 disasm_decoder_remaining(disasm_decoder_ctx_t* ctx);

/* 跳过指定字节数 / Skip specified bytes */
void disasm_decoder_skip(disasm_decoder_ctx_t* ctx, disasm_u64 count);

/* 读取一个字节 / Read one byte */
disasm_bool disasm_decoder_read_u8(disasm_decoder_ctx_t* ctx, disasm_u8* value);

/* 读取两个字节 / Read two bytes */
disasm_bool disasm_decoder_read_u16(disasm_decoder_ctx_t* ctx, disasm_u16* value);

/* 读取四个字节 / Read four bytes */
disasm_bool disasm_decoder_read_u32(disasm_decoder_ctx_t* ctx, disasm_u32* value);

/* 读取八个字节 / Read eight bytes */
disasm_bool disasm_decoder_read_u64(disasm_decoder_ctx_t* ctx, disasm_u64* value);

/* ============================================================================
 * 优化API / Optimization API
 * ============================================================================ */

///* 指令长度预测 / Instruction length prediction */
//disasm_u8 disasm_predict_length(const disasm_u8* code, disasm_u64 size, disasm_u64 offset);
//
/* ============================================================================
 * 缓存 API / Cache API
 * ============================================================================ */

/* 为解码器启用缓存 / Enable cache for decoder */
disasm_bool disasm_decoder_enable_cache(disasm_decoder_ctx_t* ctx);

/* 禁用解码器缓存 / Disable decoder cache */
void disasm_decoder_disable_cache(disasm_decoder_ctx_t* ctx);

/* 获取缓存统计 / Get cache statistics */
void disasm_decoder_get_cache_stats(
    disasm_decoder_ctx_t* ctx,
    disasm_u32* hits,
    disasm_u32* misses,
    disasm_u32* nodes
);

/* ============================================================================
 * 符号缓存 API / Symbol Cache API
 * ============================================================================ */

/* 为解码器启用符号缓存 / Enable symbol cache for decoder */
disasm_bool disasm_decoder_enable_symbol_cache(disasm_decoder_ctx_t* ctx);

/* 禁用解码器符号缓存 / Disable decoder symbol cache */
void disasm_decoder_disable_symbol_cache(disasm_decoder_ctx_t* ctx);

/* 设置是否解析分支目标符号 / Set whether to resolve branch target symbols */
void disasm_decoder_set_resolve_symbols(disasm_decoder_ctx_t* ctx, disasm_bool enable);

/* 从模块加载符号到缓存 / Load symbols from module to cache */
disasm_bool disasm_decoder_load_module_symbols(disasm_decoder_ctx_t* ctx, const char* module_path);

/* 获取符号缓存统计 / Get symbol cache statistics */
#ifndef SYMBOL_PARSER_KERNEL_MODE
void disasm_decoder_get_symbol_cache_stats(
    disasm_decoder_ctx_t* ctx,
    LONG* hits,
    LONG* misses,
    float* hit_rate
);
#endif

///* 批量解码 / Batch decode */
//disasm_decode_status_t disasm_decode_batch(
//    disasm_decoder_ctx_t* ctx,
//    disasm_inst_t* insts,
//    disasm_u64 max_count,
//    disasm_u64* decoded_count
//);
//
///* 快速批量解码 / Fast batch decode */
//disasm_u64 disasm_decode_batch_fast(
//    disasm_decoder_ctx_t* ctx,
//    disasm_inst_t* insts,
//    disasm_u64 max_count
//);
//
///* 超快速批量解码 / Super fast batch decode */
//disasm_u64 disasm_decode_batch_superfast(
//    const disasm_u8* code,
//    disasm_u64 code_size,
//    disasm_u64 base_addr,
//    disasm_arch_mode_t mode,
//    disasm_inst_t* insts,
//    disasm_u64 max_count
//);

#ifdef __cplusplus
}
#endif

/* DECODER_H */
