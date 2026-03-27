/*
 * ============================================================================
 * 优化分层解码器 / Optimized Layered Decoder
 * ============================================================================
 *
 * 采用优化分层架构的 x86/x64 指令解码器
 * Optimized layered architecture x86/x64 instruction decoder
 *
 * 架构分层 / Architecture Layers:
 *   Layer 1: 前缀解析层 / Prefix Parsing Layer
 *   Layer 2: 操作码解析层 / Opcode Parsing Layer
 *   Layer 3: 操作数结构解析层 / Operand Structure Parsing Layer
 *   Layer 4: 语义解析层 / Semantic Parsing Layer
 *
 * 优化目标 / Optimization Goals:
 *   - 更清晰 / Clearer: 每层职责单一明确
 *   - 更快 / Faster: 减少重复计算，优化查找
 *   - 更直观 / Intuitive: 代码流程清晰，易于理解
 *   - 更容易分析错误 / Easier Error Analysis: 详细错误码和调试信息
 *
 * ============================================================================
 */

/* 检测内核模式 / Detect kernel mode */
#include "DisasmTypes.h"



#if DISASM_IS_KERNEL_MODE
#define SYMBOL_PARSER_KERNEL_MODE 1
/* 内核模式 / Kernel mode */
#include <ntddk.h>
#include <wdf.h>
#include <ntstrsafe.h>
#define decoder_memset(dest, val, size) RtlFillMemory((dest), (size), (val))
#define decoder_malloc(size) ExAllocatePool2(POOL_FLAG_NON_PAGED, (size), 'cedD')
#define decoder_free(ptr) ExFreePool((ptr))
#else
    /* 用户模式 / User mode */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#define decoder_memset(dest, val, size) memset((dest), (val), (size))
#define decoder_malloc(size) calloc(1, (size))
#define decoder_free(ptr) free((ptr))
#endif

#include "Decoder.h"
/* 预计算表支持已移除 / Precomputed lookup support removed */

/* ============================================================================
 * SIMD 优化支持 / SIMD Optimization Support
 * ============================================================================ */
#if defined(_MSC_VER)
    #include <intrin.h>
    #define HAS_SSE2 1
    #define HAS_AVX2 0  /* 可以改为1如果使用AVX2 */
#else
    #include <emmintrin.h>  /* SSE2 */
    #if defined(__AVX2__)
        #include <immintrin.h>  /* AVX2 */
        #define HAS_AVX2 1
    #else
        #define HAS_AVX2 0
    #endif
    #define HAS_SSE2 1
#endif

/* ============================================================================
 * 编译器优化宏 / Compiler Optimization Macros
 * ============================================================================ */

#ifdef _MSC_VER
    #define FORCE_INLINE __forceinline
#else
    #define FORCE_INLINE __attribute__((always_inline)) inline
#endif

/* 分支预测提示 / Branch prediction hints
 * 注意: C++20 [[likely]]/[[unlikely]] 需要放在 if 语句的特定位置
 * 这里使用传统的编译器内置函数方式以获得最佳兼容性
 */
#if defined(__GNUC__) || defined(__clang__)
    #define LIKELY(x) __builtin_expect(!!(x), 1)
    #define UNLIKELY(x) __builtin_expect(!!(x), 0)
#else
    /* MSVC 不支持 __builtin_expect，但会自动优化常见分支 */
    #define LIKELY(x) (x)
    #define UNLIKELY(x) (x)
#endif










/* ============================================================================
 * 解码器上下文 API / Decoder Context API
 * ============================================================================ */

disasm_decode_status_t disasm_decoder_init(
    disasm_decoder_ctx_t* ctx,
    const disasm_u8* buffer,
    disasm_u64 bufferSize,
    disasm_u64 baseAddress,
    disasm_arch_mode_t mode
) {
    if (ctx == NULL || buffer == NULL) {
        return DISASM_DECODE_ERROR;
    }

    //memset(ctx, 0, sizeof(disasm_decoder_ctx_t));
    ctx->buffer = buffer;
    ctx->bufferSize = bufferSize;
    ctx->offset = 0;
    ctx->mode = mode;
    ctx->baseAddress = baseAddress;

    //memset()

    ctx->cache = 0;            /* 缓存指针 / Cache pointer */
    ctx->useCache = 0;           /* 是否使用缓存 / Use cache flag */

    /* 符号缓存 / Symbol cache */
    ctx->symCache = 0;       /* 符号缓存指针 / Symbol cache pointer */
    ctx->useSymbolCache = 0;     /* 是否使用符号缓存 / Use symbol cache flag */
    ctx->resolveBranchSymbols = 0; /* 是否解析分支目标符号 / Resolve branch target symbols */



    return DISASM_DECODE_OK;
}

disasm_u64 disasm_decoder_offset(disasm_decoder_ctx_t* ctx) {
    return ctx ? ctx->offset : 0;
}

disasm_u64 disasm_decoder_remaining(disasm_decoder_ctx_t* ctx) {
    if (ctx == NULL || ctx->offset >= ctx->bufferSize) {
        return 0;
    }
    return ctx->bufferSize - ctx->offset;
}

void disasm_decoder_skip(disasm_decoder_ctx_t* ctx, disasm_u64 count) {
    if (ctx == NULL) return;
    if (ctx->offset + count > ctx->bufferSize) {
        count = ctx->bufferSize - ctx->offset;
    }
    ctx->offset += count;
}

/* ============================================================================
 * 缓存 API 实现 / Cache API Implementation
 * ============================================================================ */

disasm_bool disasm_decoder_enable_cache(disasm_decoder_ctx_t* ctx) {
    if (ctx == NULL) {
        return DISASM_FALSE;
    }

    /* 如果已有缓存，先禁用 / If cache exists, disable first */
    if (ctx->cache != NULL) {
        disasm_decoder_disable_cache(ctx);
    }

    /* 分配缓存 / Allocate cache */
    ctx->cache = (inst_cache_t*)decoder_malloc(sizeof(inst_cache_t));
    if (ctx->cache == NULL) {
        return DISASM_FALSE;
    }

    /* 初始化缓存 / Initialize cache */
    if (!inst_cache_init(ctx->cache)) {
        decoder_free(ctx->cache);
        ctx->cache = NULL;
        return DISASM_FALSE;
    }

    ctx->useCache = DISASM_TRUE;
    return DISASM_TRUE;
}

void disasm_decoder_disable_cache(disasm_decoder_ctx_t* ctx) {
    if (ctx == NULL) {
        return;
    }

    ctx->useCache = DISASM_FALSE;

    if (ctx->cache != NULL) {
        inst_cache_destroy(ctx->cache);
        decoder_free(ctx->cache);
        ctx->cache = NULL;
    }
}

void disasm_decoder_get_cache_stats(
    disasm_decoder_ctx_t* ctx,
    disasm_u32* hits,
    disasm_u32* misses,
    disasm_u32* nodes
) {
    if (ctx == NULL || ctx->cache == NULL) {
        if (hits) *hits = 0;
        if (misses) *misses = 0;
        if (nodes) *nodes = 0;
        return;
    }

    inst_cache_get_stats(ctx->cache, hits, misses, nodes);
}


/* ============================================================================
 * 符号缓存 API 实现 / Symbol Cache API Implementation
 * ============================================================================ */

disasm_bool disasm_decoder_enable_symbol_cache(disasm_decoder_ctx_t* ctx) {
    if (ctx == NULL) {
        return DISASM_FALSE;
    }

    /* 如果已有符号缓存，先禁用 / If symbol cache exists, disable first */
    if (ctx->symCache != NULL) {
        disasm_decoder_disable_symbol_cache(ctx);
    }

    /* 分配符号缓存 / Allocate symbol cache */
    ctx->symCache = (symbol_cache_t*)decoder_malloc(sizeof(symbol_cache_t));
    if (ctx->symCache == NULL) {
        return DISASM_FALSE;
    }

    /* 初始化符号缓存 / Initialize symbol cache */
    symbol_cache_init(ctx->symCache);

    ctx->useSymbolCache = DISASM_TRUE;
    ctx->resolveBranchSymbols = DISASM_FALSE;  /* 默认不解析符号 / Default: don't resolve symbols */

    return DISASM_TRUE;
}

void disasm_decoder_disable_symbol_cache(disasm_decoder_ctx_t* ctx) {
    if (ctx == NULL) {
        return;
    }

    ctx->useSymbolCache = DISASM_FALSE;
    ctx->resolveBranchSymbols = DISASM_FALSE;

    if (ctx->symCache != NULL) {
        symbol_cache_destroy(ctx->symCache);
        decoder_free(ctx->symCache);
        ctx->symCache = NULL;
    }
}

void disasm_decoder_set_resolve_symbols(disasm_decoder_ctx_t* ctx, disasm_bool enable) {
    if (ctx == NULL) {
        return;
    }

    ctx->resolveBranchSymbols = enable;
}

disasm_bool disasm_decoder_load_module_symbols(disasm_decoder_ctx_t* ctx, const char* module_path) {
#ifndef SYMBOL_PARSER_KERNEL_MODE
    if (ctx == NULL || ctx->symCache == NULL || module_path == NULL) {
        return DISASM_FALSE;
    }

    export_parser_t parser = export_parser_init(module_path);
    if (parser == NULL) {
        return DISASM_FALSE;
    }

    symbol_cache_insert_from_exports(ctx->symCache, parser);

    export_parser_close(parser);

    return DISASM_TRUE;
#else
    /* 内核模式不支持从文件路径加载 / Kernel mode doesn't support loading from file path */
    UNREFERENCED_PARAMETER(ctx);
    UNREFERENCED_PARAMETER(module_path);
    return DISASM_FALSE;
#endif
}

#ifndef SYMBOL_PARSER_KERNEL_MODE
void disasm_decoder_get_symbol_cache_stats(
    disasm_decoder_ctx_t* ctx,
    LONG* hits,
    LONG* misses,
    float* hit_rate
) {
    if (ctx == NULL || ctx->symCache == NULL) {
        if (hits) *hits = 0;
        if (misses) *misses = 0;
        if (hit_rate) *hit_rate = 0.0f;
        return;
    }

    symbol_cache_get_stats(ctx->symCache, hits, misses);
    if (hit_rate) {
        *hit_rate = symbol_cache_hit_rate(ctx->symCache);
    }
}
#endif

/* ============================================================================
 * 精简结构辅助函数 / Compact Structure Helper Functions
 * ============================================================================ */

/* 操作数编码 / Operand encoding */
static FORCE_INLINE void encode_operand(disasm_u8* type_reg, disasm_u8* size_membase,
    disasm_u8 type, disasm_u8 reg, disasm_u8 size, disasm_u8 membase) {
    *type_reg = (type << 4) | (reg & 0x0F);
    *size_membase = (size << 4) | (membase & 0x0F);
}

// 单字节操作码是否需要 ModR/M 字节
// 索引: 操作码字节 (0x00-0xFF)
// 值: TRUE = 需要 ModR/M, FALSE = 不需要
static const disasm_bool modrm_table_single_byte[256] = {
    // 0x00-0x0F
    1,1,1,1,0,0,0,0,1,1,1,1,0,0,0,0,
    // 0x10-0x1F
    1,1,1,1,0,0,0,0,1,1,1,1,0,0,0,0,
    // 0x20-0x2F
    1,1,1,1,0,0,0,0,1,1,1,1,0,0,0,0,
    // 0x30-0x3F
    1,1,1,1,0,0,0,0,1,1,1,1,0,0,0,0,
    // 0x40-0x4F (INC/DEC reg 在64位模式下是REX前缀)
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    // 0x50-0x5F (PUSH/POP reg)
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    // 0x60-0x6F
    0,0,1,1,0,0,0,0,1,1,1,1,0,0,0,0,
    // 0x70-0x7F (条件跳转)
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    // 0x80-0x8F
    1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,
    // 0x90-0x9F
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    // 0xA0-0xAF
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    // 0xB0-0xBF (MOV imm)
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    // 0xC0-0xCF
    1,1,0,0,1,1,1,1,0,0,0,0,0,0,0,0,
    // 0xD0-0xDF (x87 FPU)
    1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,
    // 0xE0-0xEF
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    // 0xF0-0xFF
    0,0,0,0,0,0,1,1,0,0,0,0,0,0,1,1
};

// 两字节操作码 (0F xx) 是否需要 ModR/M 字节
// 索引: 第二字节 (0x00-0xFF)
// 值: TRUE = 需要 ModR/M, FALSE = 不需要
static const disasm_bool modrm_table_two_byte[256] = {
    // 0x00-0x0F
    1,1,1,1,0,0,0,0,0,0,0,0,0,0,0,0,
    // 0x10-0x1F (SSE 指令)
    1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,
    // 0x20-0x2F
    // 20=movrd, 21=movrd, 22=movrd, 23=movrd, 24=movrd, 25=movrd, 26=movrd, 27=movrd
    // 28=movaps, 29=movaps, 2A=cvtpi2ps, 2B=movntps, 2C=cvttps2pi, 2D=cvtps2pi, 2E=ucomiss, 2F=comiss
    1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,
    // 0x30-0x3F
    0,0,0,0,0,0,0,0,1,0,1,1,0,0,0,0,
    // 0x40-0x4F (CMOVcc)
    1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,
    // 0x50-0x5F (SSE)
    1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,
    // 0x60-0x6F (MMX/SSE)
    1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,
    // 0x70-0x7F (MMX/SSE)
    // 70=pshufw, 71=pshift, 72=pshift, 73=pshift, 74=pcmpeqb, 75=pcmpeqw, 76=pcmpeqd, 77=emms/vzeroupper
    1,1,1,1,1,1,1,0,1,1,1,1,1,1,1,1,
    // 0x80-0x8F (Jcc)
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    // 0x90-0x9F (SETcc)
    1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,
    // 0xA0-0xAF
    // A0=pushfs, A1=popfs, A2=cpuid, A3=bt, A4=shld, A5=shld, A6=illegal, A7=illegal
    // A8=pushgs, A9=popgs, AA=rsm, AB=bts, AC=shrd, AD=shrd, AE=group15, AF=imul
    0,0,0,1,1,1,0,0,0,0,0,1,1,1,1,1,
    // 0xB0-0xBF
    1,1,1,1,1,1,1,1,0,0,1,1,1,1,1,1,
    // 0xC0-0xCF
    1,1,1,1,1,1,1,1,0,0,0,0,0,0,0,0,
    // 0xD0-0xDF (SSE2)
    1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,
    // 0xE0-0xEF (SSE2)
    1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,
    // 0xF0-0xFF (SSE2)
    1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1
};




/* ============================================================================
 * VEX 指令查找表 / VEX Instruction Lookup Tables
 * ============================================================================ */

/* VEX 两字节操作码 (0F xx) 指令表 - 基于 pp 前缀和 opcode2 */
/* 使用三级查找: m-mmmm -> pp -> opcode2 */

typedef struct {
    disasm_u8 opcode2;           /* 第二操作码字节 */
    const char* mnemonic;        /* 助记符 */
    disasm_u8 mnemonicLen;       /* 助记符长度 */
    disasm_op_enc_t encoding;    /* 编码类型 */
    disasm_mem_size_t opSize;    /* 操作数大小 */
    disasm_bool is3Operand;      /* 是否是3操作数VEX指令 */
} vex_opcode2_entry_t;

#define VEX_ENTRY(op2, mnem, enc, opSz, is3op) \
    {op2, mnem, sizeof(mnem) - 1, enc, opSz, is3op}

/* VEX 0F 操作码查找表优化说明 / VEX 0F opcode lookup table optimization notes:
 * 使用256项直接查找表替代线性搜索，实现O(1)访问复杂度
 * Using 256-entry direct lookup tables instead of linear search for O(1) access
 */

/* VEX 0F 直接查找表 (256项) - 用 opcode2 直接索引 / VEX 0F direct lookup table (256 entries) - index by opcode2 directly */
/* 4个表分别对应 pp=00, 01, 10, 11，NULL 表示该位置无指令 */
static const vex_opcode2_entry_t* vex_0f_lookup[4][256] = {
    /* pp=00: 无前缀 */
    {
        [0x77] = &(const vex_opcode2_entry_t)VEX_ENTRY(0x77, "vzeroall", DISASM_ENC_NONE, DISASM_SIZE_UNSPECIFIED, DISASM_FALSE)
    },
    /* pp=01: 66前缀 */
    {
        [0x6F] = &(const vex_opcode2_entry_t)VEX_ENTRY(0x6F, "vmovdqa", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_FALSE),
        [0x7F] = &(const vex_opcode2_entry_t)VEX_ENTRY(0x7F, "vmovdqa", DISASM_ENC_MR, DISASM_SIZE_XMM, DISASM_FALSE),
        [0x6E] = &(const vex_opcode2_entry_t)VEX_ENTRY(0x6E, "vmovd", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_FALSE),
        [0x7E] = &(const vex_opcode2_entry_t)VEX_ENTRY(0x7E, "vmovd", DISASM_ENC_MR, DISASM_SIZE_XMM, DISASM_FALSE),
        [0xEF] = &(const vex_opcode2_entry_t)VEX_ENTRY(0xEF, "vpxor", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
        [0xEB] = &(const vex_opcode2_entry_t)VEX_ENTRY(0xEB, "vpor", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
        [0xDB] = &(const vex_opcode2_entry_t)VEX_ENTRY(0xDB, "vpand", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
        [0xDF] = &(const vex_opcode2_entry_t)VEX_ENTRY(0xDF, "vpandn", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
        [0xFE] = &(const vex_opcode2_entry_t)VEX_ENTRY(0xFE, "vpaddd", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
        [0xFA] = &(const vex_opcode2_entry_t)VEX_ENTRY(0xFA, "vpsubd", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
        [0xF8] = &(const vex_opcode2_entry_t)VEX_ENTRY(0xF8, "vpsubb", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
        [0xF9] = &(const vex_opcode2_entry_t)VEX_ENTRY(0xF9, "vpsubw", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
        [0xFC] = &(const vex_opcode2_entry_t)VEX_ENTRY(0xFC, "vpaddb", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
        [0xFD] = &(const vex_opcode2_entry_t)VEX_ENTRY(0xFD, "vpaddw", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
        [0xF1] = &(const vex_opcode2_entry_t)VEX_ENTRY(0xF1, "vpsllw", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
        [0xF2] = &(const vex_opcode2_entry_t)VEX_ENTRY(0xF2, "vpslld", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
        [0xF3] = &(const vex_opcode2_entry_t)VEX_ENTRY(0xF3, "vpsllq", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
        [0xD1] = &(const vex_opcode2_entry_t)VEX_ENTRY(0xD1, "vpsrlw", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
        [0xD2] = &(const vex_opcode2_entry_t)VEX_ENTRY(0xD2, "vpsrld", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
        [0xD3] = &(const vex_opcode2_entry_t)VEX_ENTRY(0xD3, "vpsrlq", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
        [0xE1] = &(const vex_opcode2_entry_t)VEX_ENTRY(0xE1, "vpsraw", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
        [0xE2] = &(const vex_opcode2_entry_t)VEX_ENTRY(0xE2, "vpsrad", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
        [0x62] = &(const vex_opcode2_entry_t)VEX_ENTRY(0x62, "vpunpckldq", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
        [0x6A] = &(const vex_opcode2_entry_t)VEX_ENTRY(0x6A, "vpunpckhdq", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
        [0x6C] = &(const vex_opcode2_entry_t)VEX_ENTRY(0x6C, "vpunpcklqdq", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
        [0x6D] = &(const vex_opcode2_entry_t)VEX_ENTRY(0x6D, "vpunpckhqdq", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
        [0x74] = &(const vex_opcode2_entry_t)VEX_ENTRY(0x74, "vpcmpeqb", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
        [0x75] = &(const vex_opcode2_entry_t)VEX_ENTRY(0x75, "vpcmpeqw", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
        [0x76] = &(const vex_opcode2_entry_t)VEX_ENTRY(0x76, "vpcmpeqd", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
        [0x70] = &(const vex_opcode2_entry_t)VEX_ENTRY(0x70, "vpshufd", DISASM_ENC_RMI, DISASM_SIZE_XMM, DISASM_FALSE),
        [0x77] = &(const vex_opcode2_entry_t)VEX_ENTRY(0x77, "vzeroupper", DISASM_ENC_NONE, DISASM_SIZE_UNSPECIFIED, DISASM_FALSE)
    },
    /* pp=10: F3前缀 */
    {
        [0x6F] = &(const vex_opcode2_entry_t)VEX_ENTRY(0x6F, "vmovdqu", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_FALSE),
        [0x7F] = &(const vex_opcode2_entry_t)VEX_ENTRY(0x7F, "vmovdqu", DISASM_ENC_MR, DISASM_SIZE_XMM, DISASM_FALSE),
        [0x7E] = &(const vex_opcode2_entry_t)VEX_ENTRY(0x7E, "vmovq", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_FALSE),
        [0xD6] = &(const vex_opcode2_entry_t)VEX_ENTRY(0xD6, "vmovq", DISASM_ENC_MR, DISASM_SIZE_XMM, DISASM_FALSE),
        [0xE6] = &(const vex_opcode2_entry_t)VEX_ENTRY(0xE6, "vcvtdq2pd", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_FALSE)
    },
    /* pp=11: F2前缀 */
    {
        [0xF0] = &(const vex_opcode2_entry_t)VEX_ENTRY(0xF0, "vlddqu", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_FALSE)
    }
};

/* VEX.66.0F38 256项直接查找表 - O(1) 复杂度 */
static const vex_opcode2_entry_t* vex_66_0f38_lookup[256] = {
    [0x00] = &(const vex_opcode2_entry_t)VEX_ENTRY(0x00, "vpshufb", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
    [0x01] = &(const vex_opcode2_entry_t)VEX_ENTRY(0x01, "vphaddw", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
    [0x02] = &(const vex_opcode2_entry_t)VEX_ENTRY(0x02, "vphaddd", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
    [0x03] = &(const vex_opcode2_entry_t)VEX_ENTRY(0x03, "vphaddsw", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
    [0x04] = &(const vex_opcode2_entry_t)VEX_ENTRY(0x04, "vpmaddubsw", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
    [0x05] = &(const vex_opcode2_entry_t)VEX_ENTRY(0x05, "vphsubw", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
    [0x06] = &(const vex_opcode2_entry_t)VEX_ENTRY(0x06, "vphsubd", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
    [0x07] = &(const vex_opcode2_entry_t)VEX_ENTRY(0x07, "vphsubsw", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
    [0x08] = &(const vex_opcode2_entry_t)VEX_ENTRY(0x08, "vpsignb", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
    [0x09] = &(const vex_opcode2_entry_t)VEX_ENTRY(0x09, "vpsignw", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
    [0x0A] = &(const vex_opcode2_entry_t)VEX_ENTRY(0x0A, "vpsignd", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
    [0x0B] = &(const vex_opcode2_entry_t)VEX_ENTRY(0x0B, "vpmulhrsw", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
    [0x18] = &(const vex_opcode2_entry_t)VEX_ENTRY(0x18, "vbroadcastss", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_FALSE),
    [0x19] = &(const vex_opcode2_entry_t)VEX_ENTRY(0x19, "vbroadcastf128", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_FALSE),
    [0x1A] = &(const vex_opcode2_entry_t)VEX_ENTRY(0x1A, "vbroadcastf32x4", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_FALSE),
    [0x1C] = &(const vex_opcode2_entry_t)VEX_ENTRY(0x1C, "vpabsb", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_FALSE),
    [0x1D] = &(const vex_opcode2_entry_t)VEX_ENTRY(0x1D, "vpabsw", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_FALSE),
    [0x1E] = &(const vex_opcode2_entry_t)VEX_ENTRY(0x1E, "vpabsd", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_FALSE),
    [0x20] = &(const vex_opcode2_entry_t)VEX_ENTRY(0x20, "vpmovsxbw", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_FALSE),
    [0x21] = &(const vex_opcode2_entry_t)VEX_ENTRY(0x21, "vpmovsxbd", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_FALSE),
    [0x22] = &(const vex_opcode2_entry_t)VEX_ENTRY(0x22, "vpmovsxbq", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_FALSE),
    [0x23] = &(const vex_opcode2_entry_t)VEX_ENTRY(0x23, "vpmovsxwd", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_FALSE),
    [0x24] = &(const vex_opcode2_entry_t)VEX_ENTRY(0x24, "vpmovsxwq", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_FALSE),
    [0x25] = &(const vex_opcode2_entry_t)VEX_ENTRY(0x25, "vpmovsxdq", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_FALSE),
    [0x30] = &(const vex_opcode2_entry_t)VEX_ENTRY(0x30, "vpmovzxbw", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_FALSE),
    [0x31] = &(const vex_opcode2_entry_t)VEX_ENTRY(0x31, "vpmovzxbd", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_FALSE),
    [0x32] = &(const vex_opcode2_entry_t)VEX_ENTRY(0x32, "vpmovzxbq", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_FALSE),
    [0x33] = &(const vex_opcode2_entry_t)VEX_ENTRY(0x33, "vpmovzxwd", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_FALSE),
    [0x34] = &(const vex_opcode2_entry_t)VEX_ENTRY(0x34, "vpmovzxwq", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_FALSE),
    [0x35] = &(const vex_opcode2_entry_t)VEX_ENTRY(0x35, "vpmovzxdq", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_FALSE),
    [0x58] = &(const vex_opcode2_entry_t)VEX_ENTRY(0x58, "vpbroadcastd", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_FALSE),
    [0x59] = &(const vex_opcode2_entry_t)VEX_ENTRY(0x59, "vpbroadcastq", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_FALSE),
    [0x5A] = &(const vex_opcode2_entry_t)VEX_ENTRY(0x5A, "vpbroadcasti128", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_FALSE),
    [0x78] = &(const vex_opcode2_entry_t)VEX_ENTRY(0x78, "vpbroadcastb", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_FALSE),
    [0x79] = &(const vex_opcode2_entry_t)VEX_ENTRY(0x79, "vpbroadcastw", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_FALSE),
    [0x8C] = &(const vex_opcode2_entry_t)VEX_ENTRY(0x8C, "vpmaskmovd", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
    [0x8E] = &(const vex_opcode2_entry_t)VEX_ENTRY(0x8E, "vpmaskmovd", DISASM_ENC_MR, DISASM_SIZE_XMM, DISASM_TRUE),
    [0x96] = &(const vex_opcode2_entry_t)VEX_ENTRY(0x96, "vfmaddsub132ps", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
    [0x97] = &(const vex_opcode2_entry_t)VEX_ENTRY(0x97, "vfmaddsub132pd", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
    [0x98] = &(const vex_opcode2_entry_t)VEX_ENTRY(0x98, "vfmadd132ps", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
    [0x99] = &(const vex_opcode2_entry_t)VEX_ENTRY(0x99, "vfmadd132pd", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
    [0x9A] = &(const vex_opcode2_entry_t)VEX_ENTRY(0x9A, "vfmsubadd132ps", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
    [0x9B] = &(const vex_opcode2_entry_t)VEX_ENTRY(0x9B, "vfmsubadd132pd", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
    [0x9C] = &(const vex_opcode2_entry_t)VEX_ENTRY(0x9C, "vfmsub132ps", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
    [0x9D] = &(const vex_opcode2_entry_t)VEX_ENTRY(0x9D, "vfmsub132pd", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
    [0x9E] = &(const vex_opcode2_entry_t)VEX_ENTRY(0x9E, "vfnmadd132ps", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
    [0x9F] = &(const vex_opcode2_entry_t)VEX_ENTRY(0x9F, "vfnmadd132pd", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
    [0xA0] = &(const vex_opcode2_entry_t)VEX_ENTRY(0xA0, "vfnmsub132ps", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
    [0xA1] = &(const vex_opcode2_entry_t)VEX_ENTRY(0xA1, "vfnmsub132pd", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
    [0xA2] = &(const vex_opcode2_entry_t)VEX_ENTRY(0xA2, "vfmaddsub213ps", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
    [0xA3] = &(const vex_opcode2_entry_t)VEX_ENTRY(0xA3, "vfmaddsub213pd", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
    [0xA4] = &(const vex_opcode2_entry_t)VEX_ENTRY(0xA4, "vfmadd213ps", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
    [0xA5] = &(const vex_opcode2_entry_t)VEX_ENTRY(0xA5, "vfmadd213pd", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
    [0xA6] = &(const vex_opcode2_entry_t)VEX_ENTRY(0xA6, "vfmsubadd213ps", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
    [0xA7] = &(const vex_opcode2_entry_t)VEX_ENTRY(0xA7, "vfmsubadd213pd", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
    [0xA8] = &(const vex_opcode2_entry_t)VEX_ENTRY(0xA8, "vfmsub213ps", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
    [0xA9] = &(const vex_opcode2_entry_t)VEX_ENTRY(0xA9, "vfmsub213pd", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
    [0xAA] = &(const vex_opcode2_entry_t)VEX_ENTRY(0xAA, "vfnmadd213ps", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
    [0xAB] = &(const vex_opcode2_entry_t)VEX_ENTRY(0xAB, "vfnmadd213pd", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
    [0xAC] = &(const vex_opcode2_entry_t)VEX_ENTRY(0xAC, "vfnmsub213ps", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
    [0xAD] = &(const vex_opcode2_entry_t)VEX_ENTRY(0xAD, "vfnmsub213pd", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
    [0xAE] = &(const vex_opcode2_entry_t)VEX_ENTRY(0xAE, "vfmaddsub231ps", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
    [0xAF] = &(const vex_opcode2_entry_t)VEX_ENTRY(0xAF, "vfmaddsub231pd", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
    [0xB0] = &(const vex_opcode2_entry_t)VEX_ENTRY(0xB0, "vfmadd231ps", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
    [0xB1] = &(const vex_opcode2_entry_t)VEX_ENTRY(0xB1, "vfmadd231pd", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
    [0xB2] = &(const vex_opcode2_entry_t)VEX_ENTRY(0xB2, "vfmsubadd231ps", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
    [0xB3] = &(const vex_opcode2_entry_t)VEX_ENTRY(0xB3, "vfmsubadd231pd", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
    [0xB4] = &(const vex_opcode2_entry_t)VEX_ENTRY(0xB4, "vfmsub231ps", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
    [0xB5] = &(const vex_opcode2_entry_t)VEX_ENTRY(0xB5, "vfmsub231pd", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
    [0xB6] = &(const vex_opcode2_entry_t)VEX_ENTRY(0xB6, "vfnmadd231ps", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
    [0xB7] = &(const vex_opcode2_entry_t)VEX_ENTRY(0xB7, "vfnmadd231pd", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
    [0xB8] = &(const vex_opcode2_entry_t)VEX_ENTRY(0xB8, "vfnmsub231ps", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
    [0xB9] = &(const vex_opcode2_entry_t)VEX_ENTRY(0xB9, "vfnmsub231pd", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
    [0xBA] = &(const vex_opcode2_entry_t)VEX_ENTRY(0xBA, "vfmsubadd231ps", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
    [0xBB] = &(const vex_opcode2_entry_t)VEX_ENTRY(0xBB, "vfmsubadd231pd", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
    [0xBC] = &(const vex_opcode2_entry_t)VEX_ENTRY(0xBC, "vfnmsub231ss", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
    [0xBD] = &(const vex_opcode2_entry_t)VEX_ENTRY(0xBD, "vfnmsub231sd", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
    [0xDC] = &(const vex_opcode2_entry_t)VEX_ENTRY(0xDC, "vaesenc", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
    [0xDD] = &(const vex_opcode2_entry_t)VEX_ENTRY(0xDD, "vaesdec", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
    [0xDE] = &(const vex_opcode2_entry_t)VEX_ENTRY(0xDE, "vaesenclast", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
    [0xDF] = &(const vex_opcode2_entry_t)VEX_ENTRY(0xDF, "vaesdeclast", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
};

/* VEX.66.0F3A 256项直接查找表 - O(1) 复杂度 */
static const vex_opcode2_entry_t* vex_66_0f3a_lookup[256] = {
    [0x00] = &(const vex_opcode2_entry_t)VEX_ENTRY(0x00, "vpermq", DISASM_ENC_RMI, DISASM_SIZE_XMM, DISASM_FALSE),
    [0x01] = &(const vex_opcode2_entry_t)VEX_ENTRY(0x01, "vpermpd", DISASM_ENC_RMI, DISASM_SIZE_XMM, DISASM_FALSE),
    [0x02] = &(const vex_opcode2_entry_t)VEX_ENTRY(0x02, "vpblendd", DISASM_ENC_RMI, DISASM_SIZE_XMM, DISASM_TRUE),
    [0x04] = &(const vex_opcode2_entry_t)VEX_ENTRY(0x04, "vpermilps", DISASM_ENC_RMI, DISASM_SIZE_XMM, DISASM_FALSE),
    [0x05] = &(const vex_opcode2_entry_t)VEX_ENTRY(0x05, "vpermilpd", DISASM_ENC_RMI, DISASM_SIZE_XMM, DISASM_FALSE),
    [0x06] = &(const vex_opcode2_entry_t)VEX_ENTRY(0x06, "vperm2f128", DISASM_ENC_RMI, DISASM_SIZE_XMM, DISASM_TRUE),
    [0x08] = &(const vex_opcode2_entry_t)VEX_ENTRY(0x08, "vroundps", DISASM_ENC_RMI, DISASM_SIZE_XMM, DISASM_FALSE),
    [0x09] = &(const vex_opcode2_entry_t)VEX_ENTRY(0x09, "vroundpd", DISASM_ENC_RMI, DISASM_SIZE_XMM, DISASM_FALSE),
    [0x0A] = &(const vex_opcode2_entry_t)VEX_ENTRY(0x0A, "vroundss", DISASM_ENC_RMI, DISASM_SIZE_XMM, DISASM_FALSE),
    [0x0B] = &(const vex_opcode2_entry_t)VEX_ENTRY(0x0B, "vroundsd", DISASM_ENC_RMI, DISASM_SIZE_XMM, DISASM_FALSE),
    [0x0C] = &(const vex_opcode2_entry_t)VEX_ENTRY(0x0C, "vblendps", DISASM_ENC_RMI, DISASM_SIZE_XMM, DISASM_TRUE),
    [0x0D] = &(const vex_opcode2_entry_t)VEX_ENTRY(0x0D, "vblendpd", DISASM_ENC_RMI, DISASM_SIZE_XMM, DISASM_TRUE),
    [0x0E] = &(const vex_opcode2_entry_t)VEX_ENTRY(0x0E, "vblendw", DISASM_ENC_RMI, DISASM_SIZE_XMM, DISASM_TRUE),
    [0x0F] = &(const vex_opcode2_entry_t)VEX_ENTRY(0x0F, "vpalignr", DISASM_ENC_RMI, DISASM_SIZE_XMM, DISASM_TRUE),
    [0x14] = &(const vex_opcode2_entry_t)VEX_ENTRY(0x14, "vpextrb", DISASM_ENC_RMI, DISASM_SIZE_XMM, DISASM_FALSE),
    [0x15] = &(const vex_opcode2_entry_t)VEX_ENTRY(0x15, "vpextrw", DISASM_ENC_RMI, DISASM_SIZE_XMM, DISASM_FALSE),
    [0x16] = &(const vex_opcode2_entry_t)VEX_ENTRY(0x16, "vpextrd", DISASM_ENC_RMI, DISASM_SIZE_XMM, DISASM_FALSE),
    [0x17] = &(const vex_opcode2_entry_t)VEX_ENTRY(0x17, "vextractps", DISASM_ENC_RMI, DISASM_SIZE_XMM, DISASM_FALSE),
    [0x18] = &(const vex_opcode2_entry_t)VEX_ENTRY(0x18, "vinsertf128", DISASM_ENC_RMI, DISASM_SIZE_XMM, DISASM_TRUE),
    [0x19] = &(const vex_opcode2_entry_t)VEX_ENTRY(0x19, "vextractf128", DISASM_ENC_RMI, DISASM_SIZE_XMM, DISASM_FALSE),
    [0x38] = &(const vex_opcode2_entry_t)VEX_ENTRY(0x38, "vinserti128", DISASM_ENC_RMI, DISASM_SIZE_XMM, DISASM_TRUE),
    [0x39] = &(const vex_opcode2_entry_t)VEX_ENTRY(0x39, "vextracti128", DISASM_ENC_RMI, DISASM_SIZE_XMM, DISASM_FALSE),
    [0x44] = &(const vex_opcode2_entry_t)VEX_ENTRY(0x44, "vpclmulqdq", DISASM_ENC_RMI, DISASM_SIZE_XMM, DISASM_TRUE),
    [0x46] = &(const vex_opcode2_entry_t)VEX_ENTRY(0x46, "vperm2i128", DISASM_ENC_RMI, DISASM_SIZE_XMM, DISASM_TRUE),
    [0xDF] = &(const vex_opcode2_entry_t)VEX_ENTRY(0xDF, "vaeskeygenassist", DISASM_ENC_RMI, DISASM_SIZE_XMM, DISASM_FALSE)
};

/* ============================================================================
 * EVEX 指令查找表 / EVEX Instruction Lookup Tables (AVX-512)
 * ============================================================================ */

/* EVEX 指令表结构 / EVEX instruction table structure */
typedef struct {
    disasm_u8 opcode2;           /* 第二操作码字节 */
    const char* mnemonic;        /* 助记符 */
    disasm_u8 mnemonicLen;       /* 助记符长度 */
    disasm_op_enc_t encoding;    /* 编码类型 */
    disasm_mem_size_t opSize;    /* 操作数大小 */
    disasm_bool hasMask;         /* 是否有掩码寄存器 */
    disasm_bool hasZeroing;       /* 是否有零掩码 */
} evex_opcode2_entry_t;

#define EVEX_ENTRY(op2, mnem, enc, opSz, hasMask, hasZeroing) \
    {op2, mnem, sizeof(mnem) - 1, enc, opSz, hasMask, hasZeroing}

/* EVEX 0F 操作码查找表 (256项) - 基于 pp 前缀 */
static const evex_opcode2_entry_t* evex_0f_lookup[4][256] = {
    /* pp=00: 无前缀 */
    {
        [0x77] = &(const evex_opcode2_entry_t)EVEX_ENTRY(0x77, "vzeroall", DISASM_ENC_NONE, DISASM_SIZE_UNSPECIFIED, DISASM_FALSE, DISASM_FALSE)
    },
    /* pp=01: 66前缀 */
    {
        [0x6F] = &(const evex_opcode2_entry_t)EVEX_ENTRY(0x6F, "vmovdqa8", DISASM_ENC_RM, DISASM_SIZE_YMM, DISASM_TRUE, DISASM_TRUE),
        [0x7F] = &(const evex_opcode2_entry_t)EVEX_ENTRY(0x7F, "vmovdqa8", DISASM_ENC_MR, DISASM_SIZE_YMM, DISASM_TRUE, DISASM_TRUE),
        [0xEF] = &(const evex_opcode2_entry_t)EVEX_ENTRY(0xEF, "vpxord", DISASM_ENC_RM, DISASM_SIZE_YMM, DISASM_TRUE, DISASM_TRUE),
        [0xEB] = &(const evex_opcode2_entry_t)EVEX_ENTRY(0xEB, "vpord", DISASM_ENC_RM, DISASM_SIZE_YMM, DISASM_TRUE, DISASM_TRUE),
        [0xDB] = &(const evex_opcode2_entry_t)EVEX_ENTRY(0xDB, "vpandd", DISASM_ENC_RM, DISASM_SIZE_YMM, DISASM_TRUE, DISASM_TRUE),
        [0xDF] = &(const evex_opcode2_entry_t)EVEX_ENTRY(0xDF, "vpandnd", DISASM_ENC_RM, DISASM_SIZE_YMM, DISASM_TRUE, DISASM_TRUE),
        [0xFE] = &(const evex_opcode2_entry_t)EVEX_ENTRY(0xFE, "vpaddd", DISASM_ENC_RM, DISASM_SIZE_YMM, DISASM_TRUE, DISASM_TRUE),
        [0xFA] = &(const evex_opcode2_entry_t)EVEX_ENTRY(0xFA, "vpsubd", DISASM_ENC_RM, DISASM_SIZE_YMM, DISASM_TRUE, DISASM_TRUE),
        [0xFC] = &(const evex_opcode2_entry_t)EVEX_ENTRY(0xFC, "vpaddb", DISASM_ENC_RM, DISASM_SIZE_YMM, DISASM_TRUE, DISASM_TRUE),
        [0xFD] = &(const evex_opcode2_entry_t)EVEX_ENTRY(0xFD, "vpaddw", DISASM_ENC_RM, DISASM_SIZE_YMM, DISASM_TRUE, DISASM_TRUE),
        [0xF1] = &(const evex_opcode2_entry_t)EVEX_ENTRY(0xF1, "vpsllw", DISASM_ENC_RM, DISASM_SIZE_YMM, DISASM_TRUE, DISASM_TRUE),
        [0xF2] = &(const evex_opcode2_entry_t)EVEX_ENTRY(0xF2, "vpslld", DISASM_ENC_RM, DISASM_SIZE_YMM, DISASM_TRUE, DISASM_TRUE)
    },
    /* pp=10: F3前缀 */
    {
        [0x10] = &(const evex_opcode2_entry_t)EVEX_ENTRY(0x10, "vmovss", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_FALSE, DISASM_FALSE),
        [0x11] = &(const evex_opcode2_entry_t)EVEX_ENTRY(0x11, "vmovss", DISASM_ENC_MR, DISASM_SIZE_XMM, DISASM_FALSE, DISASM_FALSE),
        [0x12] = &(const evex_opcode2_entry_t)EVEX_ENTRY(0x12, "vmovsldup", DISASM_ENC_RM, DISASM_SIZE_YMM, DISASM_FALSE, DISASM_FALSE),
        [0x16] = &(const evex_opcode2_entry_t)EVEX_ENTRY(0x16, "vpermpd", DISASM_ENC_RMI, DISASM_SIZE_YMM, DISASM_TRUE, DISASM_TRUE),
        [0x1A] = &(const evex_opcode2_entry_t)EVEX_ENTRY(0x1A, "vinsertf32x4", DISASM_ENC_RMI, DISASM_SIZE_YMM, DISASM_TRUE, DISASM_TRUE),
        [0x1B] = &(const evex_opcode2_entry_t)EVEX_ENTRY(0x1B, "vextractf32x4", DISASM_ENC_RMI, DISASM_SIZE_YMM, DISASM_TRUE, DISASM_TRUE),
        [0x2A] = &(const evex_opcode2_entry_t)EVEX_ENTRY(0x2A, "vmovntdqa", DISASM_ENC_RM, DISASM_SIZE_YMM, DISASM_FALSE, DISASM_FALSE),
        [0x2C] = &(const evex_opcode2_entry_t)EVEX_ENTRY(0x2C, "vmaskmovdqu", DISASM_ENC_RM, DISASM_SIZE_YMM, DISASM_TRUE, DISASM_TRUE),
        [0x2F] = &(const evex_opcode2_entry_t)EVEX_ENTRY(0x2F, "vcomiss", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_FALSE, DISASM_FALSE),
        [0x5A] = &(const evex_opcode2_entry_t)EVEX_ENTRY(0x5A, "vcvttps2dq", DISASM_ENC_RM, DISASM_SIZE_YMM, DISASM_TRUE, DISASM_TRUE),
        [0x5B] = &(const evex_opcode2_entry_t)EVEX_ENTRY(0x5B, "vcvtqq2ps", DISASM_ENC_RM, DISASM_SIZE_YMM, DISASM_TRUE, DISASM_TRUE),
        [0x5C] = &(const evex_opcode2_entry_t)EVEX_ENTRY(0x5C, "vsubss", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_FALSE, DISASM_FALSE),
        [0x5D] = &(const evex_opcode2_entry_t)EVEX_ENTRY(0x5D, "vminss", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_FALSE, DISASM_FALSE),
        [0x5E] = &(const evex_opcode2_entry_t)EVEX_ENTRY(0x5E, "vdivss", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_FALSE, DISASM_FALSE),
        [0x5F] = &(const evex_opcode2_entry_t)EVEX_ENTRY(0x5F, "vmaxss", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_FALSE, DISASM_FALSE),
        [0x6F] = &(const evex_opcode2_entry_t)EVEX_ENTRY(0x6F, "vmovdqu8", DISASM_ENC_RM, DISASM_SIZE_YMM, DISASM_TRUE, DISASM_TRUE),
        [0x7F] = &(const evex_opcode2_entry_t)EVEX_ENTRY(0x7F, "vmovdqu8", DISASM_ENC_MR, DISASM_SIZE_YMM, DISASM_TRUE, DISASM_TRUE)
    },
    /* pp=11: F2前缀 */
    {
        [0x10] = &(const evex_opcode2_entry_t)EVEX_ENTRY(0x10, "vmovsd", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_FALSE, DISASM_FALSE),
        [0x11] = &(const evex_opcode2_entry_t)EVEX_ENTRY(0x11, "vmovsd", DISASM_ENC_MR, DISASM_SIZE_XMM, DISASM_FALSE, DISASM_FALSE),
        [0x12] = &(const evex_opcode2_entry_t)EVEX_ENTRY(0x12, "vmovsddup", DISASM_ENC_RM, DISASM_SIZE_YMM, DISASM_FALSE, DISASM_FALSE),
        [0x2F] = &(const evex_opcode2_entry_t)EVEX_ENTRY(0x2F, "vcomisd", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_FALSE, DISASM_FALSE),
        [0x51] = &(const evex_opcode2_entry_t)EVEX_ENTRY(0x51, "vsqrtsd", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_FALSE, DISASM_FALSE),
        [0x5C] = &(const evex_opcode2_entry_t)EVEX_ENTRY(0x5C, "vsubsd", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_FALSE, DISASM_FALSE),
        [0x5D] = &(const evex_opcode2_entry_t)EVEX_ENTRY(0x5D, "vminsd", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_FALSE, DISASM_FALSE),
        [0x5E] = &(const evex_opcode2_entry_t)EVEX_ENTRY(0x5E, "vdivsd", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_FALSE, DISASM_FALSE),
        [0x5F] = &(const evex_opcode2_entry_t)EVEX_ENTRY(0x5F, "vmaxsd", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_FALSE, DISASM_FALSE)
    }
};

/* ============================================================================
 * 基础工具函数 / Basic Utility Functions
 * ============================================================================ */

/* 检查是否有足够的字节 / Check if enough bytes available */
static FORCE_INLINE disasm_bool has_bytes(disasm_decoder_ctx_t* ctx, disasm_u64 count) {
    return (ctx->offset + count <= ctx->bufferSize) ? DISASM_TRUE : DISASM_FALSE;
}

/* 读取字节但不推进偏移 / Peek byte without advancing offset */
static FORCE_INLINE disasm_bool peek_u8_at(disasm_decoder_ctx_t* ctx, disasm_u8* value, disasm_u64 offset) {
    if (UNLIKELY(ctx->offset + offset >= ctx->bufferSize)) {
        return DISASM_FALSE;
    }
    *value = ctx->buffer[ctx->offset + offset];
    return DISASM_TRUE;
}

/* 读取当前位置字节但不推进 / Peek current byte */
static FORCE_INLINE disasm_bool peek_u8(disasm_decoder_ctx_t* ctx, disasm_u8* value) {
    return peek_u8_at(ctx, value, 0);
}

/* 读取并推进 / Read and advance */
static FORCE_INLINE disasm_bool read_u8(disasm_decoder_ctx_t* ctx, disasm_u8* value) {
    if (UNLIKELY(ctx->offset >= ctx->bufferSize)) {
        return DISASM_FALSE;
    }
    *value = ctx->buffer[ctx->offset++];
    return DISASM_TRUE;
}

static FORCE_INLINE disasm_bool read_u16(disasm_decoder_ctx_t* ctx, disasm_u16* value) {
    if (UNLIKELY(ctx->offset + 2 > ctx->bufferSize)) {
        return DISASM_FALSE;
    }
    *value = *(disasm_u16*)(ctx->buffer + ctx->offset);
    ctx->offset += 2;
    return DISASM_TRUE;
}

static FORCE_INLINE disasm_bool read_u32(disasm_decoder_ctx_t* ctx, disasm_u32* value) {
    if (UNLIKELY(ctx->offset + 4 > ctx->bufferSize)) {
        return DISASM_FALSE;
    }
    *value = *(disasm_u32*)(ctx->buffer + ctx->offset);
    ctx->offset += 4;
    return DISASM_TRUE;
}

static FORCE_INLINE disasm_bool read_u64(disasm_decoder_ctx_t* ctx, disasm_u64* value) {
    if (UNLIKELY(ctx->offset + 8 > ctx->bufferSize)) {
        return DISASM_FALSE;
    }
    *value = *(disasm_u64*)(ctx->buffer + ctx->offset);
    ctx->offset += 8;
    return DISASM_TRUE;
}

/* 读取多字节 / Read multiple bytes */
static FORCE_INLINE disasm_bool read_bytes(disasm_decoder_ctx_t* ctx, disasm_u8* dest, disasm_u64 count) {
    if (UNLIKELY(ctx->offset + count > ctx->bufferSize)) {
        return DISASM_FALSE;
    }
    memcpy(dest, ctx->buffer + ctx->offset, count);
    ctx->offset += count;
    return DISASM_TRUE;
}

/* ============================================================================
 * 前缀查找表 / Prefix Lookup Tables
 * ============================================================================ */

/* 前缀类型枚举 / Prefix Type Enumeration
 * 0 = 不是前缀
 * 1-7 = 传统前缀类型
 * 8-15 = 非传统前缀类型
 */
typedef enum {
    PREFIX_NONE = 0,
    /* 传统前缀 1-7 */
    PREFIX_LOCK = 1,        /* 0xF0 */
    PREFIX_REPNE = 2,       /* 0xF2 */
    PREFIX_REP = 3,         /* 0xF3 */
    PREFIX_SEG_CS = 4,      /* 0x2E */
    PREFIX_SEG_SS = 5,      /* 0x36 */
    PREFIX_SEG_DS = 6,      /* 0x3E */
    PREFIX_SEG_ES = 7,      /* 0x26 */
    PREFIX_SEG_FS = 8,      /* 0x64 */
    PREFIX_SEG_GS = 9,      /* 0x65 */
    PREFIX_OP_SIZE = 10,    /* 0x66 */
    PREFIX_ADDR_SIZE = 11,  /* 0x67 */
    PREFIX_FWAIT = 12,      /* 0x9B */
    /* 非传统前缀 13-15 */
    PREFIX_REX = 13,        /* 0x40-0x4F */
    PREFIX_VEX_C4 = 14,     /* 0xC4 */
    PREFIX_VEX_C5 = 15      /* 0xC5 */
} prefix_type_t;

/* 前缀类型查找表 - 256字节 / Prefix type lookup table */
static const disasm_u8 prefix_type_table[256] = {
    /* 0x00-0x0F */ 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0, /* 0x00-0x0F */
    /* 0x10-0x1F */ 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0, /* 0x10-0x1F */
    /* 0x20-0x2F */ 0,0,0,0,0,0,7,0,0,0,0,0,0,0,4,0, /* 0x26=ES, 0x2E=CS */
    /* 0x30-0x3F */ 0,0,0,0,0,0,5,0,0,0,0,0,0,0,6,0, /* 0x36=SS, 0x3E=DS */
    /* 0x40-0x4F */ 13,13,13,13,13,13,13,13,13,13,13,13,13,13,13,13, /* REX */
    /* 0x50-0x5F */ 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0, /* 0x50-0x5F */
    /* 0x60-0x6F */ 0,0,0,0,8,9,10,11,0,0,0,0,0,0,0,0, /* 0x64=FS, 0x65=GS, 0x66=OpSize, 0x67=AddrSize */
    /* 0x70-0x7F */ 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0, /* 0x70-0x7F */
    /* 0x80-0x8F */ 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0, /* 0x80-0x8F */
    /* 0x90-0x9F */ 0,0,0,0,0,0,0,0,0,0,0,12,0,0,0,0, /* 0x9B=FWAIT */
    /* 0xA0-0xAF */ 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0, /* 0xA0-0xAF */
    /* 0xB0-0xBF */ 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0, /* 0xB0-0xBF */
    /* 0xC0-0xCF */ 0,0,0,0,14,15,0,0,0,0,0,0,0,0,0,0, /* 0xC4=VEX_C4, 0xC5=VEX_C5 */
    /* 0xD0-0xDF */ 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0, /* 0xD0-0xDF */
    /* 0xE0-0xEF */ 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0, /* 0xE0-0xEF */
    /* 0xF0-0xFF */ 1,0,2,3,0,0,0,0,0,0,0,0,0,0,0,0  /* 0xF0=LOCK, 0xF2=REPNE, 0xF3=REP */
};

/* ============================================================================
 * 前缀判断函数 / Prefix Detection Functions
 * ============================================================================ */

/* 判断是否为传统前缀字节 / Check if byte is a legacy prefix */
static FORCE_INLINE disasm_bool is_legacy_prefix(disasm_u8 byte) {
    disasm_u8 type = prefix_type_table[byte];
    return (type >= PREFIX_LOCK && type <= PREFIX_FWAIT) ? DISASM_TRUE : DISASM_FALSE;
}

static FORCE_INLINE disasm_bool is_rex_prefix(disasm_u8 byte) {
    return prefix_type_table[byte] == PREFIX_REX;
}

static FORCE_INLINE disasm_bool is_prefix_byte(disasm_u8 byte) {
    return prefix_type_table[byte] != PREFIX_NONE;
}

static FORCE_INLINE disasm_bool is_vex_start(disasm_u8 byte) {
    disasm_u8 type = prefix_type_table[byte];
    return (type == PREFIX_VEX_C4 || type == PREFIX_VEX_C5) ? DISASM_TRUE : DISASM_FALSE;
}

/* ============================================================================
 * SIMD 前缀扫描优化 / SIMD Prefix Scan Optimization
 * ============================================================================ */

#if HAS_SSE2
/* 
 * 使用 SSE2 快速扫描前缀 / Use SSE2 to quickly scan prefixes
 * 返回第一个非前缀字节的索引 / Return index of first non-prefix byte
 * 最多扫描 16 字节 / Scan at most 16 bytes
 */
static inline disasm_u8 simd_scan_prefixes_sse2(const disasm_u8* buffer, disasm_u8* prefix_mask_out) {
    /* 加载 16 字节到 SSE 寄存器 / Load 16 bytes into SSE register */
    __m128i data = _mm_loadu_si128((const __m128i*)buffer);
    
    /* 创建前缀字节掩码 / Create prefix byte masks */
    /* 传统前缀: 0x26, 0x2E, 0x36, 0x3E, 0x64, 0x65, 0x66, 0x67, 0x9B, 0xF0, 0xF2, 0xF3 */
    /* REX: 0x40-0x4F, VEX: 0xC4, 0xC5 */
    
    /* 比较每个前缀字节 / Compare for each prefix byte */
    __m128i cmp_26 = _mm_cmpeq_epi8(data, _mm_set1_epi8(0x26));
    __m128i cmp_2E = _mm_cmpeq_epi8(data, _mm_set1_epi8(0x2E));
    __m128i cmp_36 = _mm_cmpeq_epi8(data, _mm_set1_epi8(0x36));
    __m128i cmp_3E = _mm_cmpeq_epi8(data, _mm_set1_epi8(0x3E));
    __m128i cmp_64 = _mm_cmpeq_epi8(data, _mm_set1_epi8(0x64));
    __m128i cmp_65 = _mm_cmpeq_epi8(data, _mm_set1_epi8(0x65));
    __m128i cmp_66 = _mm_cmpeq_epi8(data, _mm_set1_epi8(0x66));
    __m128i cmp_67 = _mm_cmpeq_epi8(data, _mm_set1_epi8(0x67));
    __m128i cmp_9B = _mm_cmpeq_epi8(data, _mm_set1_epi8(0x9B));
    __m128i cmp_F0 = _mm_cmpeq_epi8(data, _mm_set1_epi8(0xF0));
    __m128i cmp_F2 = _mm_cmpeq_epi8(data, _mm_set1_epi8(0xF2));
    __m128i cmp_F3 = _mm_cmpeq_epi8(data, _mm_set1_epi8(0xF3));
    __m128i cmp_C4 = _mm_cmpeq_epi8(data, _mm_set1_epi8(0xC4));
    __m128i cmp_C5 = _mm_cmpeq_epi8(data, _mm_set1_epi8(0xC5));
    
    /* REX 前缀范围 0x40-0x4F / REX prefix range */
    __m128i cmp_rex_min = _mm_cmpgt_epi8(data, _mm_set1_epi8(0x3F));
    __m128i cmp_rex_max = _mm_cmpgt_epi8(_mm_set1_epi8(0x50), data);
    __m128i cmp_rex = _mm_and_si128(cmp_rex_min, cmp_rex_max);
    
    /* 合并所有前缀比较结果 / Combine all prefix comparisons */
    __m128i prefix_mask = _mm_or_si128(cmp_26, cmp_2E);
    prefix_mask = _mm_or_si128(prefix_mask, cmp_36);
    prefix_mask = _mm_or_si128(prefix_mask, cmp_3E);
    prefix_mask = _mm_or_si128(prefix_mask, cmp_64);
    prefix_mask = _mm_or_si128(prefix_mask, cmp_65);
    prefix_mask = _mm_or_si128(prefix_mask, cmp_66);
    prefix_mask = _mm_or_si128(prefix_mask, cmp_67);
    prefix_mask = _mm_or_si128(prefix_mask, cmp_9B);
    prefix_mask = _mm_or_si128(prefix_mask, cmp_F0);
    prefix_mask = _mm_or_si128(prefix_mask, cmp_F2);
    prefix_mask = _mm_or_si128(prefix_mask, cmp_F3);
    prefix_mask = _mm_or_si128(prefix_mask, cmp_C4);
    prefix_mask = _mm_or_si128(prefix_mask, cmp_C5);
    prefix_mask = _mm_or_si128(prefix_mask, cmp_rex);
    
    /* 创建掩码 / Create mask */
    int mask = _mm_movemask_epi8(prefix_mask);
    *prefix_mask_out = (disasm_u8)(mask & 0xFF);
    
    /* 找到第一个0位（非前缀字节）/ Find first 0 bit (non-prefix byte) */
    if (mask == 0xFFFF) {
        return 16; /* 全是前缀 / All are prefixes */
    }
    
    /* 计算前导1的个数（连续前缀字节数）/ Count leading ones */
    int count = 0;
    while ((mask & 1) && count < 16) {
        count++;
        mask >>= 1;
    }
    return (disasm_u8)count;
}
#endif /* HAS_SSE2 */

/* 获取前缀类型 / Get prefix type */
static inline disasm_u8 get_prefix_type(disasm_u8 byte) {
    return prefix_type_table[byte];
}

/* 获取 VEX 前缀长度 / Get VEX prefix length */
static inline disasm_u8 get_vex_length(disasm_u8 byte) {
    return (byte == 0xC4) ? 3 : 2; /* C4 = 3 bytes, C5 = 2 bytes */
}

/* ============================================================================
 * 解码状态结构 / Decode State Structure
 * ============================================================================ */
typedef struct {
    /* ========== Layer 1: 前缀信息 / Prefix Info ========== */
    disasm_u8 prefixCount;
    disasm_bool hasLock;
    disasm_bool hasRepne;
    disasm_bool hasRep;
    disasm_bool hasOpSize;
    disasm_bool hasAddrSize;
    disasm_bool hasWait;        /* 9B FWAIT前缀 / 9B FWAIT prefix */
    disasm_bool hasRex;
    disasm_u8 rex;
    disasm_u8 segment;
    disasm_bool hasVex;
    disasm_u8 vexLen;
    disasm_u8 vexBytes[3];  /* VEX前缀字节 / VEX prefix bytes */
    disasm_u8 vexR;         /* VEX.R位 / VEX.R bit */
    disasm_u8 vexX;         /* VEX.X位 / VEX.X bit */
    disasm_u8 vexB;         /* VEX.B位 / VEX.B bit */
    disasm_u8 vexW;         /* VEX.W位 / VEX.W bit */
    disasm_u8 vexL;         /* VEX.L位 / VEX.L bit */
    disasm_u8 vexPP;        /* VEX.pp位 / VEX.pp bits */
    
    /* ========== Layer 2: 操作码信息 / Opcode Info ========== */
    disasm_bool isTwoByte;
    disasm_bool isThreeByte;
    disasm_u8 opcode;
    disasm_u8 opcode2;
    disasm_u8 opcode3;
    
    /* 描述符 / Descriptor */
    const disasm_inst_desc_t* desc;
    disasm_inst_desc_t descCopy;  /* 用于分组指令 / For group instructions */
    disasm_bool isGroupInst;      /* 是否为分组指令 / Is group instruction */
    
    /* ========== Layer 3: 操作数结构 / Operand Structure ========== */
    /* ModR/M */
    disasm_bool hasModRM;
    disasm_u8 modRM;
    disasm_u8 mod;
    disasm_u8 reg;
    disasm_u8 rm;
    
    /* SIB */
    disasm_bool hasSIB;
    disasm_u8 sib;
    disasm_u8 scale;
    disasm_u8 index;
    disasm_u8 base;
    
    /* 位移 / Displacement */
    disasm_u8 dispLen;
    disasm_s64 displacement;
    
    /* 立即数 / Immediate */
    disasm_u8 immLen;
    disasm_s64 immediate;
    
    /* ========== 计算结果 / Computed Results ========== */
    disasm_u8 length;
    
    /* 缓存用指令副本 / Instruction copy for caching */
    disasm_inst_t instCopy;
} decode_state_t;

/* ============================================================================
 * 前缀处理函数 / Prefix Handler Functions
 * ============================================================================ */

/* 传统前缀处理函数 - 使用函数指针表优化 / Legacy prefix handlers - optimized with function pointer table */
static FORCE_INLINE void handle_prefix_lock(decode_state_t* state) { state->hasLock = DISASM_TRUE; }
static FORCE_INLINE void handle_prefix_repne(decode_state_t* state) { state->hasRepne = DISASM_TRUE; }
static FORCE_INLINE void handle_prefix_rep(decode_state_t* state) { state->hasRep = DISASM_TRUE; }
static FORCE_INLINE void handle_prefix_op_size(decode_state_t* state) { state->hasOpSize = DISASM_TRUE; }
static FORCE_INLINE void handle_prefix_addr_size(decode_state_t* state) { state->hasAddrSize = DISASM_TRUE; }
static FORCE_INLINE void handle_prefix_fwait(decode_state_t* state) { state->hasWait = DISASM_TRUE; }
static FORCE_INLINE void handle_prefix_segment(decode_state_t* state, disasm_u8 byte) { state->segment = byte; }

/* 前缀处理函数指针类型 / Prefix handler function pointer type */
typedef void (*prefix_handler_t)(decode_state_t* state, disasm_u8 byte);

/* 前缀处理跳转表 - 使用前缀类型作为索引 / Prefix handler jump table - indexed by prefix type */
static const prefix_handler_t prefix_handler_table[16] = {
    [PREFIX_NONE]       = NULL,                    /* 0: 不是前缀 */
    [PREFIX_LOCK]       = (prefix_handler_t)handle_prefix_lock,      /* 1: LOCK */
    [PREFIX_REPNE]      = (prefix_handler_t)handle_prefix_repne,     /* 2: REPNE */
    [PREFIX_REP]        = (prefix_handler_t)handle_prefix_rep,       /* 3: REP */
    [PREFIX_SEG_CS]     = (prefix_handler_t)handle_prefix_segment,   /* 4: CS */
    [PREFIX_SEG_SS]     = (prefix_handler_t)handle_prefix_segment,   /* 5: SS */
    [PREFIX_SEG_DS]     = (prefix_handler_t)handle_prefix_segment,   /* 6: DS */
    [PREFIX_SEG_ES]     = (prefix_handler_t)handle_prefix_segment,   /* 7: ES */
    [PREFIX_SEG_FS]     = (prefix_handler_t)handle_prefix_segment,   /* 8: FS */
    [PREFIX_SEG_GS]     = (prefix_handler_t)handle_prefix_segment,   /* 9: GS */
    [PREFIX_OP_SIZE]    = (prefix_handler_t)handle_prefix_op_size,   /* 10: OpSize */
    [PREFIX_ADDR_SIZE]  = (prefix_handler_t)handle_prefix_addr_size, /* 11: AddrSize */
    [PREFIX_FWAIT]      = (prefix_handler_t)handle_prefix_fwait,     /* 12: FWAIT */
    [PREFIX_REX]        = NULL,                    /* 13: REX - 单独处理 */
    [PREFIX_VEX_C4]     = NULL,                    /* 14: VEX_C4 - 单独处理 */
    [PREFIX_VEX_C5]     = NULL                     /* 15: VEX_C5 - 单独处理 */
};

/* ============================================================================
 * 特殊情况处理查找表 / Special case handler lookup table
 * ============================================================================ */

/* 两字节操作码特殊情况处理函数类型 - 简化版 / Two-byte opcode special case handler - simplified */
typedef const disasm_inst_desc_t* (*special_opcode2_handler_t)(disasm_bool hasRepne, disasm_bool hasRep, disasm_bool hasOpSize);

/* 单字节操作码特殊情况处理函数类型 - 简化版 / Single-byte opcode special case handler - simplified */
typedef const disasm_inst_desc_t* (*special_opcode_handler_t)(disasm_bool hasRex, disasm_u8 rex);

/* 处理 0F 2A 特殊情况 / Handle 0F 2A special case */

static FORCE_INLINE const disasm_inst_desc_t* handle_0f_2a(disasm_bool hasRepne, disasm_bool hasRep, disasm_bool hasOpSize) {
    (void)hasOpSize;
    if (hasRepne) {
        static disasm_inst_desc_t cvtsi2sd_desc = {
            "cvtsi2sd", 8, DISASM_CAT_MISC, 0x0F, 0x2A, DISASM_ENC_RM,
            DISASM_SIZE_XMM, DISASM_SIZE_UNSPECIFIED, DISASM_ATTR_SCALAR
        };
        return &cvtsi2sd_desc;
    } else if (hasRep) {
        static disasm_inst_desc_t cvtsi2ss_desc = {
            "cvtsi2ss", 8, DISASM_CAT_MISC, 0x0F, 0x2A, DISASM_ENC_RM,
            DISASM_SIZE_XMM, DISASM_SIZE_UNSPECIFIED, DISASM_ATTR_NONE
        };
        return &cvtsi2ss_desc;
    }
    return NULL;
}

/* 处理 0F 2E 特殊情况 / Handle 0F 2E special case */
static FORCE_INLINE const disasm_inst_desc_t* handle_0f_2e(disasm_bool hasRepne, disasm_bool hasRep, disasm_bool hasOpSize) {
    (void)hasRepne;
    (void)hasRep;
    if (hasOpSize) {
        static disasm_inst_desc_t ucomisd_desc = {
            "ucomisd", 7, DISASM_CAT_MISC, 0x0F, 0x2E, DISASM_ENC_RM,
            DISASM_SIZE_XMM, DISASM_SIZE_UNSPECIFIED, DISASM_ATTR_SCALAR
        };
        return &ucomisd_desc;
    }
    return NULL;
}

/* 处理 0F 2F 特殊情况 / Handle 0F 2F special case */
static FORCE_INLINE const disasm_inst_desc_t* handle_0f_2f(disasm_bool hasRepne, disasm_bool hasRep, disasm_bool hasOpSize) {
    (void)hasRepne;
    (void)hasRep;
    if (hasOpSize) {
        static disasm_inst_desc_t comisd_desc = {
            "comisd", 6, DISASM_CAT_MISC, 0x0F, 0x2F, DISASM_ENC_RM,
            DISASM_SIZE_XMM, DISASM_SIZE_UNSPECIFIED, DISASM_ATTR_SCALAR
        };
        return &comisd_desc;
    }
    return NULL;
}

/* 处理 REX.W + 0x99 (cqo) / Handle REX.W + 0x99 */
static FORCE_INLINE const disasm_inst_desc_t* handle_rex_99(disasm_bool hasRex, disasm_u8 rex) {
    if (hasRex && (rex & 0x08)) {
        static disasm_inst_desc_t cqo_desc = {
            "cqo", 3, DISASM_CAT_DATA_TRANSFER, 0x99, 0, DISASM_ENC_NONE,
            DISASM_SIZE_UNSPECIFIED, DISASM_SIZE_UNSPECIFIED, DISASM_ATTR_NONE
        };
        return &cqo_desc;
    }
    return NULL;
}

/* 处理 REX.W + 0xCF (iretq) / Handle REX.W + 0xCF */
static FORCE_INLINE const disasm_inst_desc_t* handle_rex_cf(disasm_bool hasRex, disasm_u8 rex) {
    if (hasRex && (rex & 0x08)) {
        static disasm_inst_desc_t iretq_desc = {
            "iretq", 5, DISASM_CAT_CONTROL_TRANSFER, 0xCF, 0, DISASM_ENC_NONE,
            DISASM_SIZE_UNSPECIFIED, DISASM_SIZE_UNSPECIFIED, DISASM_ATTR_NONE
        };
        return &iretq_desc;
    }
    return NULL;
}

/* 处理 REX.W + 0xCA (retfq) / Handle REX.W + 0xCA */
static FORCE_INLINE const disasm_inst_desc_t* handle_rex_ca(disasm_bool hasRex, disasm_u8 rex) {
    if (hasRex && (rex & 0x08)) {
        static disasm_inst_desc_t retfq_desc = {
            "retfq", 5, DISASM_CAT_CONTROL_TRANSFER, 0xCA, 0, DISASM_ENC_I,
            DISASM_SIZE_UNSPECIFIED, DISASM_SIZE_WORD, DISASM_ATTR_NONE
        };
        return &retfq_desc;
    }
    return NULL;
}

/* 处理 REX.W + 0xCB (retfq) / Handle REX.W + 0xCB */
static FORCE_INLINE const disasm_inst_desc_t* handle_rex_cb(disasm_bool hasRex, disasm_u8 rex) {
    if (hasRex && (rex & 0x08)) {
        static disasm_inst_desc_t retfq_desc = {
            "retfq", 5, DISASM_CAT_CONTROL_TRANSFER, 0xCB, 0, DISASM_ENC_NONE,
            DISASM_SIZE_UNSPECIFIED, DISASM_SIZE_UNSPECIFIED, DISASM_ATTR_NONE
        };
        return &retfq_desc;
    }
    return NULL;
}

/* 前缀-操作码组合描述符 / Prefix-Opcode combination descriptor */
typedef struct {
    const char* mnemonic;
    disasm_u8 mnemonicLen;
    disasm_op_enc_t encoding;
    disasm_mem_size_t opSize;
    disasm_bool clearPrefix;
} prefix_opcode_desc_t;

#define PREFIX_DESC(mnem, enc, opSz, clear) \
    {mnem, sizeof(mnem) - 1, enc, opSz, clear}

static const prefix_opcode_desc_t* const f2_opcode2_table[256] = {
    [0x10] = &(prefix_opcode_desc_t)PREFIX_DESC("movsd", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
    [0x11] = &(prefix_opcode_desc_t)PREFIX_DESC("movsd", DISASM_ENC_MR, DISASM_SIZE_XMM, DISASM_TRUE),
    [0x58] = &(prefix_opcode_desc_t)PREFIX_DESC("addsd", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
    [0x5A] = &(prefix_opcode_desc_t)PREFIX_DESC("cvtsd2ss", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
    [0xE6] = &(prefix_opcode_desc_t)PREFIX_DESC("cvtpd2dq", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
};

static const prefix_opcode_desc_t* const f3_opcode2_table[256] = {
    [0x10] = &(prefix_opcode_desc_t)PREFIX_DESC("movss", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
    [0x11] = &(prefix_opcode_desc_t)PREFIX_DESC("movss", DISASM_ENC_MR, DISASM_SIZE_XMM, DISASM_TRUE),
    [0x58] = &(prefix_opcode_desc_t)PREFIX_DESC("addss", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
    [0x6F] = &(prefix_opcode_desc_t)PREFIX_DESC("movdqu", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
    [0x7F] = &(prefix_opcode_desc_t)PREFIX_DESC("movdqu", DISASM_ENC_MR, DISASM_SIZE_XMM, DISASM_TRUE),
    [0x7E] = &(prefix_opcode_desc_t)PREFIX_DESC("movq", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
    [0xE6] = &(prefix_opcode_desc_t)PREFIX_DESC("cvtdq2pd", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
};

/* 66前缀 + 两字节操作码查找表 (0F xx) / 66 prefix + two-byte opcode lookup table */
static const prefix_opcode_desc_t* const f066_opcode2_table[256] = {
    [0x6E] = &(prefix_opcode_desc_t){NULL, 0, DISASM_ENC_NONE, DISASM_SIZE_UNSPECIFIED, DISASM_TRUE},
    [0x6F] = &(prefix_opcode_desc_t)PREFIX_DESC("movdqa", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
    [0x7F] = &(prefix_opcode_desc_t)PREFIX_DESC("movdqa", DISASM_ENC_MR, DISASM_SIZE_XMM, DISASM_TRUE),
    [0x16] = &(prefix_opcode_desc_t)PREFIX_DESC("movhpd", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
    [0xE6] = &(prefix_opcode_desc_t)PREFIX_DESC("cvtpd2dq", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
    [0xFB] = &(prefix_opcode_desc_t)PREFIX_DESC("psubq", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
    [0xDF] = &(prefix_opcode_desc_t)PREFIX_DESC("pandn", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE),
};

/* 两字节操作码特殊情况查找表 (0F xx) / Two-byte opcode special case lookup table */
static const special_opcode2_handler_t special_opcode2_table[256] = {
    [0x2A] = handle_0f_2a,
    [0x2E] = handle_0f_2e,
    [0x2F] = handle_0f_2f
};

/* 单字节操作码特殊情况查找表 / Single-byte opcode special case lookup table */
static const special_opcode_handler_t special_opcode_table[256] = {
    [0x99] = handle_rex_99,
    [0xCF] = handle_rex_cf,
    [0xCA] = handle_rex_ca,
    [0xCB] = handle_rex_cb
};

/* ============================================================================
 * 第1层：前缀解析层 / Layer 1: Prefix Parsing Layer
 * ============================================================================ */

/* 优化的前缀处理：使用查找表直接处理，减少分支 / Optimized prefix handling using lookup table */
static FORCE_INLINE void process_legacy_prefix_fast(decode_state_t* state, disasm_u8 byte, disasm_u8 prefix_type) {
    switch (prefix_type) {
        case PREFIX_LOCK:       state->hasLock = DISASM_TRUE; break;
        case PREFIX_REPNE:      state->hasRepne = DISASM_TRUE; break;
        case PREFIX_REP:        state->hasRep = DISASM_TRUE; break;
        case PREFIX_OP_SIZE:    state->hasOpSize = DISASM_TRUE; break;
        case PREFIX_ADDR_SIZE:  state->hasAddrSize = DISASM_TRUE; break;
        case PREFIX_FWAIT:      state->hasWait = DISASM_TRUE; break;
        default:                state->segment = byte; break; /* 段前缀 / Segment prefixes */
    }
}



/* 判断是否需要 ModR/M / Check if ModR/M is needed based on encoding */
static inline disasm_bool encoding_needs_modrm(disasm_op_enc_t encoding) {
    switch (encoding) {
        case DISASM_ENC_NONE:
        case DISASM_ENC_I:
        case DISASM_ENC_O:
        case DISASM_ENC_MOFFS:
            return DISASM_FALSE;
        default:
            return DISASM_TRUE;
    }
}

/* 使用查找表判断单字节操作码是否需要ModR/M / Use lookup table to check if single-byte opcode needs ModR/M */
static inline disasm_bool opcode_needs_modrm(disasm_u8 opcode, disasm_bool isTwoByte) {
    if (isTwoByte) {
        return modrm_table_two_byte[opcode];
    } else {
        return modrm_table_single_byte[opcode];
    }
}

/* ============================================================================
 * VEX 描述符填充辅助函数 / VEX descriptor fill helper functions
 * ============================================================================ */

/* 填充 VEX 描述符 - 两字节操作码 / Fill VEX descriptor for two-byte opcode */
static FORCE_INLINE void fill_vex_desc_2byte(
    disasm_inst_desc_t* desc,
    disasm_u8 opcode2,
    const char* mnemonic,
    disasm_u8 mnemonicLen,
    disasm_op_enc_t encoding,
    disasm_mem_size_t opSize,
    disasm_bool hasImm
) {
    desc->mnemonic = mnemonic;
    desc->mnemonicLen = mnemonicLen;
    desc->category = DISASM_CAT_MISC;
    desc->opcode = 0x0F;
    desc->opcode2 = opcode2;
    desc->encoding = encoding;
    desc->opSize = opSize;
    desc->immSize = hasImm ? DISASM_SIZE_BYTE : DISASM_SIZE_UNSPECIFIED;
    desc->attributes = DISASM_ATTR_NONE;
}

/* 填充 VEX 描述符 - 三字节操作码 / Fill VEX descriptor for three-byte opcode */
static FORCE_INLINE void fill_vex_desc_3byte(
    disasm_inst_desc_t* desc,
    disasm_u8 opcode2,
    const char* mnemonic,
    disasm_u8 mnemonicLen,
    disasm_op_enc_t encoding,
    disasm_mem_size_t opSize,
    disasm_mem_size_t immSize
) {
    desc->mnemonic = mnemonic;
    desc->mnemonicLen = mnemonicLen;
    desc->category = DISASM_CAT_MISC;
    desc->opcode = 0x0F;
    desc->opcode2 = opcode2;
    desc->encoding = encoding;
    desc->opSize = opSize;
    desc->immSize = immSize;
    desc->attributes = DISASM_ATTR_NONE;
}

/* 填充 EVEX 描述符 / Fill EVEX descriptor */
static FORCE_INLINE void fill_evex_desc(
    disasm_inst_desc_t* desc,
    disasm_u8 opcode2,
    const char* mnemonic,
    disasm_u8 mnemonicLen,
    disasm_op_enc_t encoding,
    disasm_mem_size_t opSize,
    disasm_bool hasMask,
    disasm_bool hasZeroing
) {
    desc->mnemonic = mnemonic;
    desc->mnemonicLen = mnemonicLen;
    desc->category = DISASM_CAT_MISC;
    desc->opcode = 0x0F;
    desc->opcode2 = opcode2;
    desc->encoding = encoding;
    desc->opSize = opSize;
    desc->immSize = DISASM_SIZE_UNSPECIFIED;
    desc->attributes = DISASM_ATTR_NONE;
    
    if (hasZeroing) {
        desc->attributes |= DISASM_ATTR_ZEROING;
    }
}

/* ============================================================================
 * 第3层：操作数结构解析层 / Layer 3: Operand Structure Parsing Layer
 * ============================================================================ */

/* ============================================================================
 * 位移长度查找表 / Displacement length lookup tables
 * 使用查找表替代条件分支，提高性能
 * ============================================================================ */

/* 基础位移长度表: 索引 = (mod << 3) | rm / Base displacement length table */
static const disasm_u8 disp_len_base[32] = {
    /* mod=00, rm=0-7: 无位移，但rm=5(101)需要32位位移(RIP-relative) */
    0, 0, 0, 0, 0, 4, 0, 0,
    /* mod=01, rm=0-7: 8位位移 */
    1, 1, 1, 1, 1, 1, 1, 1,
    /* mod=10, rm=0-7: 32位位移 */
    4, 4, 4, 4, 4, 4, 4, 4,
    /* mod=11, rm=0-7: 寄存器操作数，无位移 */
    0, 0, 0, 0, 0, 0, 0, 0
};

/* 带SIB的位移长度表: 索引 = (mod << 3) | base / SIB displacement length table */
static const disasm_u8 disp_len_sib[32] = {
    /* mod=00, base=0-7: 无位移，但base=5(101)需要32位位移 */
    0, 0, 0, 0, 0, 4, 0, 0,
    /* mod=01, base=0-7: 8位位移 */
    1, 1, 1, 1, 1, 1, 1, 1,
    /* mod=10, base=0-7: 32位位移 */
    4, 4, 4, 4, 4, 4, 4, 4,
    /* mod=11: 不会使用SIB，但为了完整性保留 */
    0, 0, 0, 0, 0, 0, 0, 0
};

/* 计算位移长度 - 优化版本 / Calculate displacement length - optimized version */
static FORCE_INLINE disasm_u8 calc_disp_len(disasm_u8 mod, disasm_u8 rm, disasm_bool hasSIB, disasm_u8 base) {
    if (hasSIB) {
        /* 使用SIB查找表 / Use SIB lookup table */
        return disp_len_sib[(mod << 3) | (base & 0x07)];
    } else {
        /* 使用基础查找表 / Use base lookup table */
        return disp_len_base[(mod << 3) | (rm & 0x07)];
    }
}

/* 计算立即数长度 / Calculate immediate length */
static FORCE_INLINE disasm_u8 calc_imm_len(
    disasm_mem_size_t immSize,
    disasm_op_enc_t encoding,
    disasm_u8 opcode,
    disasm_bool hasOpSize,
    disasm_bool hasRexW
) {
    /* 首先检查编码类型是否支持立即数 / First check if encoding supports immediate */
    switch (encoding) {
        case DISASM_ENC_NONE:
        case DISASM_ENC_M:
        case DISASM_ENC_RM:
        case DISASM_ENC_MR:
            /* 这些编码类型没有立即数 / These encodings have no immediate */
            return 0;
        case DISASM_ENC_MOFFS:
            /* MOFFS编码: 0xA0-0xA3指令有moffs偏移量，但没有立即数 */
            /* moffs地址在layer3_parse_operands中单独读取 */
            return 0;
        case DISASM_ENC_O:
            /* O编码: mov r, imm指令有立即数 / O encoding: mov r, imm has immediate */
            /* 0xB0-0xB7: mov r8, imm8 (8-bit register, 8-bit immediate) */
            /* 0xB8-0xBF: mov r16/r32/r64, imm16/imm32/imm64 */
            if (opcode < 0xB0 || opcode > 0xBF) {
                return 0;
            }
            /* 继续处理立即数 / Continue to process immediate */
            break;
        default:
            /* 其他编码类型可能有立即数，继续检查 / Other encodings may have immediate, continue checking */
            break;
    }
    
    switch (immSize) {
        case DISASM_SIZE_BYTE:   return 1;
        case DISASM_SIZE_WORD:   return 2;
        case DISASM_SIZE_DWORD:
            /* 32位立即数，但有66前缀时变为16位（MI编码的指令如TEST） */
            /* 32-bit immediate, but 16-bit with 66 prefix for MI encoding (e.g., TEST) */
            if (hasOpSize && (encoding == DISASM_ENC_MI || encoding == DISASM_ENC_I)) {
                return 2;
            }
            /* 对于mov r, imm指令(0xB8-0xBF)，有REX.W时变为64位 */
            /* For mov r, imm (0xB8-0xBF), 64-bit with REX.W */
            if (encoding == DISASM_ENC_O && opcode >= 0xB8 && opcode <= 0xBF && hasRexW) {
                return 8;
            }
            return 4;
        case DISASM_SIZE_QWORD:  return 8;
        case DISASM_SIZE_UNSPECIFIED:
        default:
            /* 根据编码类型推断 / Infer from encoding type */
            switch (encoding) {
                case DISASM_ENC_I:
                case DISASM_ENC_MI:
                case DISASM_ENC_RMI:
                    /* 默认 32 位立即数，有操作数大小前缀时为 16 位 */
                    /* Default 32-bit immediate, 16-bit with operand-size prefix */
                    return hasOpSize ? 2 : 4;
                case DISASM_ENC_O:
                    /* O编码: 操作码中包含寄存器 */
                    /* O encoding: register in opcode */
                    /* 只有mov r, imm指令(0xB8-0xBF)有立即数 */
                    /* Only mov r, imm (0xB8-0xBF) has immediate */
                    if (opcode >= 0xB8 && opcode <= 0xBF) {
                        return hasRexW ? 8 : (hasOpSize ? 2 : 4);
                    }
                    /* 0xB0-0xB7: mov r8, imm8 */
                    if (opcode >= 0xB0 && opcode <= 0xB7) {
                        return 1;
                    }
                    /* push/pop等O编码指令无立即数 */
                    /* push/pop O-encoding instructions have no immediate */
                    return 0;
                default:
                    return 0;
            }
    }
}


/* ============================================================================
 * 第4层：语义解析层 / Layer 4: Semantic Parsing Layer
 * ============================================================================ */

/* ============================================================================
 * 0F 01 特殊指令查找表 / 0F 01 Special Instruction Lookup Table
 * ============================================================================ */

typedef struct {
    const char* mnemonic;
    disasm_u8 mnemonicLen;
    disasm_op_enc_t encoding;
} of01_entry_t;

#define OF01_ENTRY(mnem, enc) {mnem, sizeof(mnem) - 1, enc}

/* 0F 01 特殊指令查找表 (256项) / 0F 01 special instruction lookup table (256 entries) */
static const of01_entry_t of01_special_table[256] = {
    [0xF8] = OF01_ENTRY("swapgs", DISASM_ENC_NONE),
    [0xF9] = OF01_ENTRY("rdtscp", DISASM_ENC_NONE),
    [0xCA] = OF01_ENTRY("clac", DISASM_ENC_NONE),
    [0xCB] = OF01_ENTRY("stac", DISASM_ENC_NONE),
    [0xD0] = OF01_ENTRY("xgetbv", DISASM_ENC_NONE),
    [0xD5] = OF01_ENTRY("xend", DISASM_ENC_NONE),
};

/* F3 0F 01 CET影子栈指令查找表 / F3 0F 01 CET Shadow Stack instruction lookup table */
static const of01_entry_t f3_of01_special_table[256] = {
    [0xE8] = OF01_ENTRY("setssbsy", DISASM_ENC_NONE),
    [0xEA] = OF01_ENTRY("saveprevssp", DISASM_ENC_NONE),
};

/* REX 前缀扩展 / REX prefix extension */
static FORCE_INLINE void apply_rex_extension_ex(
    disasm_inst_t* inst,
    disasm_bool hasRex,
    disasm_u8 rex,
    disasm_bool hasModRM,
    disasm_u8 reg,
    disasm_u8 rm,
    disasm_bool hasSIB,
    disasm_u8 index,
    disasm_u8 base
) {
    if (!hasRex) return;
    
    disasm_u8 rex_r = (rex >> 2) & 0x01; /* 扩展 reg 字段 / Extend reg field */
    disasm_u8 rex_x = (rex >> 1) & 0x01; /* 扩展 index 字段 / Extend index field */
    disasm_u8 rex_b = rex & 0x01;        /* 扩展 rm/base 字段 / Extend rm/base field */
    
    /* 应用扩展 / Apply extensions */
    if (hasModRM) {
        inst->reg = (reg & 0x07) | (rex_r << 3);
        inst->rm = (rm & 0x07) | (rex_b << 3);
    }
    
    if (hasSIB) {
        inst->index = (index & 0x07) | (rex_x << 3);
        inst->base = (base & 0x07) | (rex_b << 3);
    }
}

/* 兼容旧接口的包装函数 / Wrapper for backward compatibility */
static FORCE_INLINE void apply_rex_extension(decode_state_t* state, disasm_inst_t* inst) {
    apply_rex_extension_ex(inst, state->hasRex, state->rex, state->hasModRM, state->reg, state->rm, state->hasSIB, state->index, state->base);
}

/* 将段前缀字节转换为段寄存器枚举 / Convert segment prefix byte to segment register enum */
static FORCE_INLINE disasm_reg_t segment_prefix_to_reg(disasm_u8 segment) {
    switch (segment) {
        case 0x2E: return DISASM_REG_CS;
        case 0x36: return DISASM_REG_SS;
        case 0x3E: return DISASM_REG_DS;
        case 0x26: return DISASM_REG_ES;
        case 0x64: return DISASM_REG_FS;
        case 0x65: return DISASM_REG_GS;
        default:   return DISASM_REG_NONE;
    }
}

/* 根据操作数大小和寄存器编码获取寄存器枚举 / Get register enum based on operand size and register code */
/* 获取实际的操作数大小，考虑66前缀和REX.W前缀 / Get effective operand size considering 66 prefix and REX.W prefix */
static FORCE_INLINE disasm_mem_size_t get_effective_op_size(
    const disasm_inst_desc_t* desc,
    disasm_bool hasRex,
    disasm_u8 rex,
    disasm_bool hasOpSize
) {
    /* 检查 desc 是否为 NULL / Check if desc is NULL */
    if (desc == NULL) {
        return DISASM_SIZE_UNSPECIFIED;
    }
    
    disasm_mem_size_t opSize = desc->opSize;
    
    /* REX.W前缀将操作数大小改为64位（对于字符串指令等） */
    /* REX.W prefix changes operand size to 64-bit (for string instructions etc.) */
    if (hasRex && (rex & 0x08)) {
        return DISASM_SIZE_QWORD;
    }
    
    /* 66前缀将32位操作数大小改为16位 / 66 prefix changes 32-bit operand size to 16-bit */
    if (hasOpSize && opSize == DISASM_SIZE_DWORD) {
        return DISASM_SIZE_WORD;
    }
    
    return opSize;
}

/* 设置内存操作数 / Set memory operand */
static FORCE_INLINE void set_memory_operand(
    disasm_bool hasSIB,
    disasm_u8 mod,
    disasm_u8 rm,
    disasm_u8 base,
    disasm_u8 index,
    disasm_u8 scale,
    disasm_s64 displacement,
    disasm_u8 dispLen,
    disasm_inst_t* inst,
    disasm_operand_t* op,
    disasm_reg_t segmentReg
) {
    disasm_u8 memBase, memIndex, memScale;
    
    if (hasSIB) {
        memBase = ((base & 0x07) == 5 && mod == 0) ? DISASM_REG_NONE : (disasm_u8)(DISASM_REG_RAX + inst->base);
        memIndex = ((index & 0x07) == 4) ? DISASM_REG_NONE : (disasm_u8)(DISASM_REG_RAX + inst->index);
        memScale = scale;
    } else {
        memBase = ((rm & 0x07) == 5 && mod == 0) ? DISASM_REG_NONE : (disasm_u8)(DISASM_REG_RAX + inst->rm);
        memIndex = DISASM_REG_NONE;
        memScale = 1;
    }
    
    op->type = DISASM_OP_MEM;
    op->mem.base = memBase;
    op->mem.index = memIndex;
    op->mem.scale = memScale;
    op->mem.disp = (disasm_s32)displacement;
    op->mem.segment = (disasm_u8)segmentReg;
    op->size = 0;
    inst->dispSize = dispLen;
}

static FORCE_INLINE disasm_reg_t get_reg_by_size(disasm_u8 regCode, disasm_mem_size_t size, disasm_bool hasRex) {
    switch (size) {
        case DISASM_SIZE_BYTE:
            /* 8位寄存器: AL, CL, DL, BL, AH, CH, DH, BH, SPL, BPL, SIL, DIL, R8B-R15B */
            /* 有REX前缀时，4-7是SPL, BPL, SIL, DIL；无REX时是AH, CH, DH, BH */
            if (regCode >= 4 && regCode <= 7 && !hasRex) {
                return (disasm_reg_t)(DISASM_REG_AH + (regCode - 4));
            }
            return (disasm_reg_t)(DISASM_REG_AL + regCode);
        case DISASM_SIZE_WORD:
            return (disasm_reg_t)(DISASM_REG_AX + regCode);
        case DISASM_SIZE_DWORD:
            return (disasm_reg_t)(DISASM_REG_EAX + regCode);
        case DISASM_SIZE_XMM:
            return (disasm_reg_t)(DISASM_REG_XMM0 + regCode);
        case DISASM_SIZE_QWORD:
        default:
            return (disasm_reg_t)(DISASM_REG_RAX + regCode);
    }
}


/* 计算指令属性 / Calculate instruction attributes */
static FORCE_INLINE void calc_inst_attributes_ex(
    disasm_inst_t* inst,
    const disasm_inst_desc_t* desc,
    disasm_bool hasModRM,
    disasm_u8 mod,
    disasm_u8 rm,
    disasm_bool hasSIB
) {
    inst->attributes = DISASM_ATTR_NONE;
    
    if (desc == NULL) return;
    
    inst->category = desc->category;
    
    /* 从指令定义复制预设属性 / Copy pre-set attributes from instruction definition */
    inst->attributes |= desc->attributes;
    
    switch (desc->category) {
        case DISASM_CAT_CONTROL_TRANSFER:
            inst->attributes |= DISASM_ATTR_BRANCH;
            break;
        default:
            break;
    }
    
    if (hasModRM && mod == 0 && rm == 5 && !hasSIB) {
        inst->attributes |= DISASM_ATTR_RIP_REL;
    }
}

/* 兼容旧接口的包装函数 / Wrapper for backward compatibility */
static FORCE_INLINE void calc_inst_attributes(decode_state_t* state, disasm_inst_t* inst) {
    calc_inst_attributes_ex(inst, state->desc, state->hasModRM, state->mod, state->rm, state->hasSIB);
}



/* ============================================================================
 * 性能统计变量 / Performance statistics variables
 * ============================================================================ */
/* 性能分析已禁用 / Profiling disabled */
#define PROFILE_END(field)

/* ============================================================================
 * 前缀解析函数 / Prefix Parsing Function
 * ============================================================================ */

static FORCE_INLINE disasm_decode_status_t parse_prefixes_fast(
    disasm_decoder_ctx_t* ctx,
    disasm_inst_t* inst,
    disasm_u8* out_prefixCount,
    disasm_u8* out_legacy,
    disasm_bool* out_hasWait,
    disasm_bool* out_hasVex,
    disasm_u8* out_vexLen,
    disasm_u8* out_vexR,
    disasm_u8* out_vexX,
    disasm_u8* out_vexB,
    disasm_u8* out_vexW,
    disasm_u8* out_vexL,
    disasm_u8* out_vexPP
) {
    disasm_u8 byte;
    disasm_u8 count = 0;
    disasm_u64 offset = ctx->offset;
    
    *out_hasWait = DISASM_FALSE;
    *out_hasVex = DISASM_FALSE;
    *out_vexLen = 0;
    
    inst->hasLock = DISASM_FALSE;
    inst->hasRepne = DISASM_FALSE;
    inst->hasRep = DISASM_FALSE;



    inst->hasOpSize = DISASM_FALSE;
    inst->hasAddrSize = DISASM_FALSE;
    inst->hasRex = DISASM_FALSE;
    inst->hasVex = DISASM_FALSE;
    inst->hasEvex = DISASM_FALSE;



    while (count < 15) {
        if (UNLIKELY(offset >= ctx->bufferSize)) {
            ctx->offset = offset;
            *out_prefixCount = count;
            return DISASM_DECODE_INCOMPLETE;
        }

        byte = ctx->buffer[offset];
        
        switch (byte) {
            case 0xF0:
                inst->hasLock = DISASM_TRUE;
                if (count < 4) out_legacy[count] = byte;
                count++;
                offset++;
                continue;
                
            case 0xF2:
                inst->hasRepne = DISASM_TRUE;
                if (count < 4) out_legacy[count] = byte;
                count++;
                offset++;
                continue;
                
            case 0xF3:
                inst->hasRep = DISASM_TRUE;
                if (count < 4) out_legacy[count] = byte;
                count++;
                offset++;
                continue;
                
            case 0x2E:
            case 0x36:
            case 0x3E:
            case 0x26:
            case 0x64:
            case 0x65:
                inst->segment = byte;
                if (count < 4) out_legacy[count] = byte;
                count++;
                offset++;
                continue;
                
            case 0x66:
                inst->hasOpSize = DISASM_TRUE;
                if (count < 4) out_legacy[count] = byte;
                count++;
                offset++;
                continue;
                
            case 0x67:
                inst->hasAddrSize = DISASM_TRUE;
                if (count < 4) out_legacy[count] = byte;
                count++;
                offset++;
                continue;
                
            case 0x9B:
                *out_hasWait = DISASM_TRUE;
                if (count < 4) out_legacy[count] = byte;
                count++;
                offset++;
                continue;
                
            case 0x40: case 0x41: case 0x42: case 0x43:
            case 0x44: case 0x45: case 0x46: case 0x47:
            case 0x48: case 0x49: case 0x4A: case 0x4B:
            case 0x4C: case 0x4D: case 0x4E: case 0x4F:
                inst->rex = byte;
                if (count < 4) out_legacy[count] = byte;
                count++;
                inst->hasRex = DISASM_TRUE;
                offset++;
                continue;
                
            case 0xC4:
            case 0xC5: {
                disasm_u8 vexLen = (byte == 0xC4) ? 3 : 2;
                offset++;
                if (UNLIKELY(offset + vexLen - 1 > ctx->bufferSize)) {
                    ctx->offset = offset;
                    *out_prefixCount = count;
                    return DISASM_DECODE_INCOMPLETE;
                }


				inst->vex[0] = byte;
				inst->vex[1] = ctx->buffer[offset++];
                
                if (vexLen == 3) {
                    inst->vex[2] = ctx->buffer[offset++];
                }
                else {
                    /* 2字节VEX: 将vex[1]扩展到vex[2]格式，便于统一处理 */
                    /* 2-byte VEX: expand vex[1] to vex[2] format for unified handling */
                    inst->vex[2] = inst->vex[1];
                }

                count += vexLen;
                *out_hasVex = DISASM_TRUE;
                inst->hasVex = DISASM_TRUE;
                *out_vexLen = vexLen;

                if (vexLen == 3) {
                    *out_vexR = (~inst->vex[1] >> 7) & 0x01;
                    *out_vexX = (~inst->vex[1] >> 6) & 0x01;
                    *out_vexB = (~inst->vex[1] >> 5) & 0x01;
                    *out_vexW = (inst->vex[2] >> 7) & 0x01;
                    *out_vexL = (inst->vex[2] >> 2) & 0x01;
                    *out_vexPP = inst->vex[2] & 0x03;
                }
                else {
                    *out_vexR = (~inst->vex[1] >> 7) & 0x01;
                    *out_vexX = 0;
                    *out_vexB = 0;
                    *out_vexW = 0;
                    *out_vexL = (inst->vex[1] >> 2) & 0x01;
                    *out_vexPP = inst->vex[1] & 0x03;
                }

                if (*out_vexPP == 1) {
                    inst->hasOpSize = DISASM_TRUE;
                }
                ctx->offset = offset;
                *out_prefixCount = count;
                return DISASM_DECODE_OK;
            }

            case 0x62: {
                /* EVEX 前缀 - 4字节 (AVX-512) */
                /* EVEX prefix - 4 bytes (AVX-512) */
                offset++;
                if (UNLIKELY(offset + 3 > ctx->bufferSize)) {
                    ctx->offset = offset;
                    *out_prefixCount = count;
                    return DISASM_DECODE_INCOMPLETE;
                }

                /* 读取 EVEX 字节 */
                /* Read EVEX bytes */
                inst->evex[0] = byte;
                inst->evex[1] = ctx->buffer[offset++];
                inst->evex[2] = ctx->buffer[offset++];
                inst->evex[3] = ctx->buffer[offset++];

                count += 4;
                *out_hasVex = DISASM_TRUE;  /* EVEX 使用 VEX 标志 */
                inst->hasVex = DISASM_TRUE;
                inst->hasEvex = DISASM_TRUE;
                *out_vexLen = 4;  /* EVEX 长度标记为 4 */

                /* 解析 EVEX 字段 */
                /* Parse EVEX fields */
                /* evex[1]: R' X B R (bit 7-4), mm (bit 1-0) */
                /* evex[2]: W vvvv (bit 7-3), pp (bit 1-0) */
                /* evex[3]: z L'L b V' aaa */
                
                *out_vexR = (~inst->evex[1] >> 4) & 0x01;  /* R */
                *out_vexX = (~inst->evex[1] >> 6) & 0x01;  /* X */
                *out_vexB = (~inst->evex[1] >> 5) & 0x01;  /* B */
                *out_vexW = (inst->evex[2] >> 7) & 0x01;   /* W */
                
                /* EVEX 向量长度: L'L */
                /* EVEX vector length: L'L */
                *out_vexL = (inst->evex[3] >> 5) & 0x03;
                
                *out_vexPP = inst->evex[2] & 0x03;  /* pp */

                if (*out_vexPP == 1) {
                    inst->hasOpSize = DISASM_TRUE;
                }
                ctx->offset = offset;
                *out_prefixCount = count;
                return DISASM_DECODE_OK;
            }
            
            default:
                ctx->offset = offset;
                *out_prefixCount = count;
                return DISASM_DECODE_OK;
        }
    }
    
    ctx->offset = offset;
    *out_prefixCount = count;
    return DISASM_DECODE_OK;
}

/* ============================================================================
 * ModR/M 和 SIB 解析函数 / ModR/M and SIB Parsing Function
 * ============================================================================ */

static FORCE_INLINE disasm_decode_status_t parse_modrm_sib_fast(
    disasm_decoder_ctx_t* ctx,
    disasm_bool needModRM,
    disasm_bool* out_hasModRM,
    disasm_u8* out_modRM,
    disasm_u8* out_mod,
    disasm_u8* out_reg,
    disasm_u8* out_rm,
    disasm_bool* out_hasSIB,
    disasm_u8* out_sib,
    disasm_u8* out_scale,
    disasm_u8* out_index,
    disasm_u8* out_base
) {
    *out_hasSIB = DISASM_FALSE;
    
    if (needModRM) {
        disasm_u8 byte;
        if (!read_u8(ctx, &byte)) {
            return DISASM_DECODE_INCOMPLETE;
        }
        *out_modRM = byte;
        *out_mod = (byte >> 6) & 0x03;
        *out_reg = (byte >> 3) & 0x07;
        *out_rm = byte & 0x07;
        *out_hasModRM = DISASM_TRUE;

        if (*out_mod != 3 && *out_rm == 4) {
            if (!read_u8(ctx, &byte)) {
                return DISASM_DECODE_INCOMPLETE;
            }
            *out_sib = byte;
            *out_scale = 1 << ((byte >> 6) & 0x03);
            *out_index = (byte >> 3) & 0x07;
            *out_base = byte & 0x07;
            *out_hasSIB = DISASM_TRUE;
        }
    }
    
    return DISASM_DECODE_OK;
}

/* ============================================================================
 * 操作数设置上下文结构 / Operand Setup Context Structure
 * ============================================================================ */

typedef struct {
    disasm_decoder_ctx_t* ctx;
    disasm_inst_t* inst;
    const disasm_inst_desc_t* desc;
    disasm_u8 opcode;
    disasm_u8 opcode2;
    disasm_u8 opcode3;
    disasm_bool isTwoByte;
    disasm_bool isThreeByte;
    disasm_bool hasModRM;
    disasm_u8 mod, reg, rm;
    disasm_bool hasSIB;
    disasm_u8 sib, scale, index, base;
    disasm_s64 displacement;
    disasm_s64 immediate;
    disasm_u8 dispLen;
    disasm_u8 immLen;
    disasm_u8 vexR, vexB, vexL, vexPP;
    disasm_u8 vexBytes[3];
    disasm_reg_t segmentReg;
} operand_ctx_t;

/* ============================================================================
 * 快速设置寄存器操作数 / Quick Set Register Operand
 * ============================================================================ */

static FORCE_INLINE void set_reg_operand_fast(
    disasm_operand_t* op,
    disasm_u8 regCode,
    disasm_mem_size_t size,
    disasm_bool hasRex
) {
    static const disasm_u8 reg8_table[16] = {
        DISASM_REG_AL, DISASM_REG_CL, DISASM_REG_DL, DISASM_REG_BL,
        DISASM_REG_AH, DISASM_REG_CH, DISASM_REG_DH, DISASM_REG_BH,
        DISASM_REG_SPL, DISASM_REG_BPL, DISASM_REG_SIL, DISASM_REG_DIL,
        DISASM_REG_R8B, DISASM_REG_R9B, DISASM_REG_R10B, DISASM_REG_R11B
    };
    static const disasm_u8 reg8_rex_table[16] = {
        DISASM_REG_AL, DISASM_REG_CL, DISASM_REG_DL, DISASM_REG_BL,
        DISASM_REG_SPL, DISASM_REG_BPL, DISASM_REG_SIL, DISASM_REG_DIL,
        DISASM_REG_R8B, DISASM_REG_R9B, DISASM_REG_R10B, DISASM_REG_R11B,
        DISASM_REG_R12B, DISASM_REG_R13B, DISASM_REG_R14B, DISASM_REG_R15B
    };
    
    op->type = DISASM_OP_REG;
    op->size = (disasm_u8)size;
    
    if (size == DISASM_SIZE_XMM) {
        op->reg = (disasm_u8)(DISASM_REG_XMM0 + regCode);
    }
    else if (size == DISASM_SIZE_BYTE) {
        op->reg = hasRex ? reg8_rex_table[regCode] : reg8_table[regCode];
    }
    else if (size == DISASM_SIZE_WORD) {
        op->reg = (disasm_u8)(DISASM_REG_AX + regCode);
    }
    else if (size == DISASM_SIZE_DWORD) {
        op->reg = (disasm_u8)(DISASM_REG_EAX + regCode);
    }
    else {
        op->reg = (disasm_u8)(DISASM_REG_RAX + regCode);
    }
}

/* ============================================================================
 * 快速设置内存操作数 / Quick Set Memory Operand
 * ============================================================================ */

static FORCE_INLINE void set_mem_operand_fast(
    disasm_operand_t* op,
    disasm_u8 mod,
    disasm_u8 rmExtended,
    disasm_bool hasSIB,
    disasm_u8 sib,
    disasm_u8 scale,
    disasm_u8 indexExtended,
    disasm_u8 baseExtended,
    disasm_s64 displacement,
    disasm_u8 dispLen,
    disasm_reg_t segmentReg,
    disasm_mem_size_t size
) {
    (void)sib;
    (void)dispLen;
    
    disasm_u8 memBase, memIndex, memScale;
    
    if (hasSIB) {
        memScale = scale;
        memIndex = ((indexExtended & 0x07) == 4) ? DISASM_REG_NONE : (disasm_u8)(DISASM_REG_RAX + indexExtended);
        memBase = (mod == 0 && (baseExtended & 0x07) == 5) ? DISASM_REG_NONE : (disasm_u8)(DISASM_REG_RAX + baseExtended);
    }
    else {
        memScale = 0;
        memIndex = DISASM_REG_NONE;
        memBase = (mod == 0 && (rmExtended & 0x07) == 5) ? DISASM_REG_RIP : (disasm_u8)(DISASM_REG_RAX + rmExtended);
    }
    
    op->type = DISASM_OP_MEM;
    op->size = (disasm_u8)size;
    op->mem.base = memBase;
    op->mem.index = memIndex;
    op->mem.scale = memScale;
    op->mem.disp = (disasm_s32)displacement;
    op->mem.segment = (disasm_u8)segmentReg;
}

/* ============================================================================
 * 快速设置立即数操作数 / Quick Set Immediate Operand
 * ============================================================================ */

static FORCE_INLINE void set_imm_operand_fast(
    disasm_operand_t* op,
    disasm_s64 immediate,
    disasm_u8 size
) {
    op->type = DISASM_OP_IMM;
    op->imm = immediate;
    op->size = size;
}

/* ============================================================================
 * 快速设置相对地址操作数 / Quick Set Relative Operand
 * ============================================================================ */

static FORCE_INLINE void set_rel_operand_fast(
    disasm_operand_t* op,
    disasm_u64 instAddress,
    disasm_u8 instLength,
    disasm_s64 immediate,
    disasm_u8 immLen
) {
    op->type = DISASM_OP_REL;
    op->size = immLen;
    
    LONG64 relOffset;
    if (immLen == 1) {
        relOffset = (LONG64)((disasm_s8)(immediate & 0xFF));
    }
    else {
        relOffset = (LONG64)((disasm_s32)(immediate & 0xFFFFFFFF));
    }
    
    op->rel.target = (disasm_s32)(instAddress + instLength + relOffset);
    op->rel.offset = (disasm_s32)relOffset;
}

/* ============================================================================
 * ENC_I 编码处理函数 / ENC_I Encoding Handler
 * ============================================================================ */

static FORCE_INLINE void handle_enc_i(
    disasm_inst_t* inst,
    disasm_operand_t* op1,
    disasm_operand_t* op2,
    const disasm_inst_desc_t* desc,
    disasm_u8 opcode,
    disasm_s64 immediate,
    disasm_u8 immLen,
    disasm_bool hasRex,
    disasm_u8 rex,
    disasm_bool hasOpSize
) {
    static const disasm_u8 al_eax_opcode_table[256] = {
        [0x04] = 1, [0x05] = 1, [0x0C] = 1, [0x0D] = 1,
        [0x14] = 1, [0x15] = 1, [0x1C] = 1, [0x1D] = 1,
        [0x24] = 1, [0x25] = 1, [0x2C] = 1, [0x2D] = 1,
        [0x34] = 1, [0x35] = 1, [0x3C] = 1, [0x3D] = 1,
        [0xA8] = 1, [0xA9] = 1
    };
    
    if (al_eax_opcode_table[opcode]) {
        disasm_mem_size_t effOpSize = (disasm_mem_size_t)inst->opSize;
        op1->type = DISASM_OP_REG;
        op1->reg = get_reg_by_size(0, effOpSize, hasRex && (rex & 0x08));
        op1->size = (disasm_u8)effOpSize;
        
        op2->type = DISASM_OP_IMM;
        op2->imm = immediate;
        op2->size = immLen;
        inst->operandCount = 2;
    }
    else if (opcode == 0x6A) {
        op1->type = DISASM_OP_IMM;
        op1->imm = (disasm_s64)((disasm_s8)(immediate & 0xFF));
        op1->size = DISASM_SIZE_QWORD;
        inst->operandCount = 1;
    }
    else if (opcode == 0x68) {
        op1->type = DISASM_OP_IMM;
        if (immLen == 2) {
            op1->imm = (disasm_s64)((disasm_s16)(immediate & 0xFFFF));
        }
        else {
            op1->imm = (disasm_s64)((disasm_s32)(immediate & 0xFFFFFFFF));
        }
        op1->size = DISASM_SIZE_QWORD;
        inst->operandCount = 1;
    }
    else if (desc->category == DISASM_CAT_CONTROL_TRANSFER &&
             opcode != 0xCD && opcode != 0xCC && opcode != 0xCE) {
        set_rel_operand_fast(op1, inst->address, inst->length, immediate, immLen);
        inst->operandCount = 1;
    }
    else {
        set_imm_operand_fast(op1, immediate, immLen);
        inst->operandCount = 1;
    }
}

/* ============================================================================
 * ENC_O 编码处理函数 / ENC_O Encoding Handler
 * ============================================================================ */

static FORCE_INLINE void handle_enc_o(
    disasm_inst_t* inst,
    disasm_operand_t* op1,
    disasm_operand_t* op2,
    const disasm_inst_desc_t* desc,
    disasm_u8 opcode,
    disasm_u8 opcode2,
    disasm_bool isTwoByte,
    disasm_s64 immediate,
    disasm_u8 immLen,
    disasm_bool hasRex,
    disasm_u8 rex,
    disasm_bool hasOpSize
) {
    disasm_u8 opcodeByte = isTwoByte ? opcode2 : opcode;
    disasm_u8 regCode = opcodeByte & 0x07;
    
    if (hasRex) {
        regCode = regCode | ((rex & 0x01) << 3);
    }
    
    disasm_mem_size_t opSize = (disasm_mem_size_t)inst->opSize;
    
    set_reg_operand_fast(op1, regCode, opSize, hasRex);
    inst->operandCount = 1;
    
    /* xchg 指令特殊处理 (0x90-0x97) / xchg special handling */
    if (opcode >= 0x90 && opcode <= 0x97) {
        *op2 = *op1;
        op1->type = DISASM_OP_REG;
        op1->reg = get_reg_by_size(0, opSize, hasRex && (rex & 0x08));
        op1->size = (disasm_u8)opSize;
        inst->operandCount = 2;
    }
    
    /* mov r, imm 指令 (0xB0-0xBF) / mov r, imm instruction */
    if (opcode >= 0xB0 && opcode <= 0xBF && immLen > 0) {
        set_imm_operand_fast(op2, immediate, immLen);
        inst->operandCount = 2;
    }
}

/* ============================================================================
 * ENC_M 编码处理函数 / ENC_M Encoding Handler
 * ============================================================================ */

static FORCE_INLINE void handle_enc_m(
    disasm_inst_t* inst,
    disasm_operand_t* op1,
    disasm_operand_t* op2,
    const disasm_inst_desc_t* desc,
    disasm_u8 opcode,
    disasm_u8 mod,
    disasm_u8 rm,
    disasm_bool hasSIB,
    disasm_u8 sib,
    disasm_u8 scale,
    disasm_u8 index,
    disasm_u8 base,
    disasm_s64 displacement,
    disasm_u8 dispLen,
    disasm_reg_t segmentReg,
    disasm_bool hasRex,
    disasm_u8 rex,
    disasm_bool hasOpSize
) {
    disasm_mem_size_t effOpSize = (disasm_mem_size_t)inst->opSize;
    
    if (mod == 3) {
        if (desc != NULL && desc->mnemonic != NULL && opcode >= 0xD8 && opcode <= 0xDF) {
            const char* m = desc->mnemonic;
            if (m[0] == 'f') {
                if (m[1] == 'f' && m[2] == 'r' && m[3] == 'e' && m[4] == 'e') {
                    op1->type = DISASM_OP_REG;
                    op1->reg = (disasm_reg_t)(DISASM_REG_ST0 + inst->rm);
                    op1->size = DISASM_SIZE_UNSPECIFIED;
                    inst->operandCount = 1;
                    return;
                }
                if (m[1] == 'l' && m[2] == 'd') {
                    op1->type = DISASM_OP_REG;
                    op1->reg = (disasm_reg_t)(DISASM_REG_ST0 + inst->rm);
                    op1->size = DISASM_SIZE_UNSPECIFIED;
                    inst->operandCount = 1;
                    return;
                }
                if (m[1] == 's' && m[2] == 't') {
                    if (m[3] == '\0' || m[3] == 'p') {
                        op1->type = DISASM_OP_REG;
                        op1->reg = (disasm_reg_t)(DISASM_REG_ST0 + inst->rm);
                        op1->size = DISASM_SIZE_UNSPECIFIED;
                        inst->operandCount = 1;
                        return;
                    }
                }
                if (m[1] == 'n' && m[2] == 's' && m[3] == 't' && m[4] == 's' && m[5] == 'w' && inst->rm == 0) {
                    op1->type = DISASM_OP_REG;
                    op1->reg = DISASM_REG_AX;
                    op1->size = DISASM_SIZE_WORD;
                    inst->operandCount = 1;
                    return;
                }
            }
        }
        set_reg_operand_fast(op1, inst->rm, effOpSize, hasRex);
    }
    else {
        /* 内存操作数 / Memory operand */
        set_mem_operand_fast(op1, mod, inst->rm, hasSIB, sib, scale, inst->index, inst->base,
                             displacement, dispLen, segmentReg, effOpSize);
    }
    
    inst->operandCount = 1;
    
    /* 移位指令隐含操作数 / Shift instruction implicit operands */
    switch (opcode) {
    case 0xD0:
    case 0xD1:
        set_imm_operand_fast(op2, 1, DISASM_SIZE_BYTE);
        inst->operandCount = 2;
        break;
    case 0xD2:
    case 0xD3:
        op2->type = DISASM_OP_REG;
        op2->reg = DISASM_REG_CL;
        op2->size = DISASM_SIZE_BYTE;
        inst->operandCount = 2;
        break;
    }
    
    (void)rm; (void)hasSIB; (void)sib; (void)scale; (void)index; (void)base;
}

/* ============================================================================
 * ENC_RM 单字节默认处理函数 / ENC_RM Single-byte Default Handler
 * ============================================================================ */

static FORCE_INLINE void handle_enc_rm_default(
    disasm_inst_t* inst,
    disasm_operand_t* op1,
    disasm_operand_t* op2,
    const disasm_inst_desc_t* desc,
    disasm_u8 opcode,
    disasm_u8 mod,
    disasm_u8 rm,
    disasm_bool hasSIB,
    disasm_u8 sib,
    disasm_u8 scale,
    disasm_u8 index,
    disasm_u8 base,
    disasm_s64 displacement,
    disasm_u8 dispLen,
    disasm_reg_t segmentReg,
    disasm_bool hasRex,
    disasm_u8 rex,
    disasm_bool hasOpSize
) {
    disasm_mem_size_t effOpSize = (disasm_mem_size_t)inst->opSize;
    
    /* op1: reg字段 (目标) / reg field (destination) */
    set_reg_operand_fast(op1, inst->reg, effOpSize, hasRex);
    
    /* op2: rm字段 (源) / rm field (source) */
    disasm_mem_size_t srcOpSize = effOpSize;
    if (opcode == 0x63) {
        /* movsxd 源操作数总是32位 / movsxd source is always 32-bit */
        srcOpSize = DISASM_SIZE_DWORD;
    }
    
    if (mod == 3) {
        /* 寄存器模式 / Register mode */
        if (desc->immSize != DISASM_SIZE_UNSPECIFIED) {
            set_reg_operand_fast(op2, inst->rm, desc->immSize, hasRex);
        }
        else {
            op2->type = DISASM_OP_REG;
            op2->reg = get_reg_by_size(inst->rm, srcOpSize, hasRex);
            op2->size = (disasm_u8)srcOpSize;
        }
    }
    else {
        /* 内存模式 / Memory mode */
        set_mem_operand_fast(op2, mod, inst->rm, hasSIB, sib, scale, inst->index, inst->base,
                             displacement, dispLen, segmentReg, srcOpSize);
        if (desc->immSize != DISASM_SIZE_UNSPECIFIED) {
            op2->size = (disasm_u8)desc->immSize;
        }
    }
    
    inst->operandCount = 2;
    
    (void)rm; (void)hasSIB; (void)sib; (void)scale; (void)index; (void)base;
}

/* ============================================================================
 * ENC_RM 段寄存器处理函数 / ENC_RM Segment Register Handler
 * ============================================================================ */

static FORCE_INLINE disasm_decode_status_t handle_enc_rm_seg(
    disasm_inst_t* inst,
    disasm_operand_t* op1,
    disasm_operand_t* op2,
    disasm_u8 reg,
    disasm_u8 mod,
    disasm_u8 rm,
    disasm_bool hasSIB,
    disasm_u8 sib,
    disasm_u8 scale,
    disasm_u8 index,
    disasm_u8 base,
    disasm_s64 displacement,
    disasm_u8 dispLen,
    disasm_reg_t segmentReg,
    disasm_bool hasOpSize
) {
    static const disasm_reg_t seg_regs[] = {
        DISASM_REG_ES, DISASM_REG_CS, DISASM_REG_SS, DISASM_REG_DS,
        DISASM_REG_FS, DISASM_REG_GS
    };
    
    disasm_u8 segCode = reg & 0x07;
    if (segCode >= 6) {
        return DISASM_ERROR_DECODE;
    }
    
    /* op1: 段寄存器 (目标) / Segment register (destination) */
    op1->type = DISASM_OP_REG;
    op1->reg = seg_regs[segCode];
    op1->size = DISASM_SIZE_WORD;
    
    /* op2: 通用寄存器或内存 (源) / General register or memory (source) */
    disasm_mem_size_t opSize = hasOpSize ? DISASM_SIZE_WORD : DISASM_SIZE_DWORD;
    
    if (mod == 3) {
        op2->type = DISASM_OP_REG;
        op2->reg = get_reg_by_size(inst->rm, opSize, DISASM_FALSE);
        op2->size = (disasm_u8)opSize;
    }
    else {
        set_mem_operand_fast(op2, mod, inst->rm, hasSIB, sib, scale, inst->index, inst->base,
                             displacement, dispLen, segmentReg, opSize);
    }
    
    inst->operandCount = 2;
    return DISASM_DECODE_OK;
}

/* ============================================================================
 * ENC_MR 默认处理函数 / ENC_MR Default Handler
 * ============================================================================ */

static FORCE_INLINE void handle_enc_mr_default(
    disasm_inst_t* inst,
    disasm_operand_t* op1,
    disasm_operand_t* op2,
    const disasm_inst_desc_t* desc,
    disasm_u8 mod,
    disasm_u8 rm,
    disasm_bool hasSIB,
    disasm_u8 sib,
    disasm_u8 scale,
    disasm_u8 index,
    disasm_u8 base,
    disasm_s64 displacement,
    disasm_u8 dispLen,
    disasm_reg_t segmentReg,
    disasm_bool hasRex,
    disasm_u8 rex,
    disasm_bool hasOpSize
) {
    disasm_mem_size_t effOpSize = (disasm_mem_size_t)inst->opSize;
    
    /* op1: rm字段 (目标) / rm field (destination) */
    if (mod == 3) {
        set_reg_operand_fast(op1, inst->rm, effOpSize, hasRex);
    }
    else {
        set_mem_operand_fast(op1, mod, inst->rm, hasSIB, sib, scale, inst->index, inst->base,
                             displacement, dispLen, segmentReg, effOpSize);
    }
    
    /* op2: reg字段 (源) / reg field (source) */
    set_reg_operand_fast(op2, inst->reg, effOpSize, hasRex);
    
    inst->operandCount = 2;
}

/* ============================================================================
 * ENC_MR 段寄存器处理函数 / ENC_MR Segment Register Handler
 * ============================================================================ */

static FORCE_INLINE disasm_decode_status_t handle_enc_mr_seg(
    disasm_inst_t* inst,
    disasm_operand_t* op1,
    disasm_operand_t* op2,
    disasm_u8 reg,
    disasm_u8 mod,
    disasm_u8 rm,
    disasm_bool hasSIB,
    disasm_u8 sib,
    disasm_u8 scale,
    disasm_u8 index,
    disasm_u8 base,
    disasm_s64 displacement,
    disasm_u8 dispLen,
    disasm_reg_t segmentReg,
    disasm_bool hasOpSize
) {
    static const disasm_reg_t seg_regs[] = {
        DISASM_REG_ES, DISASM_REG_CS, DISASM_REG_SS, DISASM_REG_DS,
        DISASM_REG_FS, DISASM_REG_GS
    };
    
    disasm_u8 segCode = reg & 0x07;
    if (segCode >= 6) {
        return DISASM_ERROR_DECODE;
    }
    
    /* op1: 通用寄存器或内存 (目标) / General register or memory (destination) */
    disasm_mem_size_t opSize = hasOpSize ? DISASM_SIZE_WORD : DISASM_SIZE_DWORD;
    
    if (mod == 3) {
        op1->type = DISASM_OP_REG;
        op1->reg = get_reg_by_size(inst->rm, opSize, DISASM_FALSE);
        op1->size = (disasm_u8)opSize;
    }
    else {
        set_mem_operand_fast(op1, mod, inst->rm, hasSIB, sib, scale, inst->index, inst->base,
                             displacement, dispLen, segmentReg, opSize);
    }
    
    /* op2: 段寄存器 (源) / Segment register (source) */
    op2->type = DISASM_OP_REG;
    op2->reg = seg_regs[segCode];
    op2->size = DISASM_SIZE_WORD;
    
    inst->operandCount = 2;
    return DISASM_DECODE_OK;
}

/* ============================================================================
 * ENC_MI 默认处理函数 / ENC_MI Default Handler
 * ============================================================================ */

static FORCE_INLINE void handle_enc_mi(
    disasm_inst_t* inst,
    disasm_operand_t* op1,
    disasm_operand_t* op2,
    const disasm_inst_desc_t* desc,
    disasm_u8 opcode,
    disasm_u8 mod,
    disasm_u8 rm,
    disasm_bool hasSIB,
    disasm_u8 sib,
    disasm_u8 scale,
    disasm_u8 index,
    disasm_u8 base,
    disasm_s64 displacement,
    disasm_u8 dispLen,
    disasm_reg_t segmentReg,
    disasm_s64 immediate,
    disasm_u8 immLen,
    disasm_bool hasRex,
    disasm_u8 rex,
    disasm_bool hasOpSize
) {
    disasm_mem_size_t effOpSize = (disasm_mem_size_t)inst->opSize;
    
    /* op1: rm字段 (目标) / rm field (destination) */
    if (mod == 3) {
        set_reg_operand_fast(op1, inst->rm, effOpSize, hasRex);
    }
    else {
        set_mem_operand_fast(op1, mod, inst->rm, hasSIB, sib, scale, inst->index, inst->base,
                             displacement, dispLen, segmentReg, effOpSize);
    }
    
    /* op2: 立即数 (源) / Immediate (source) */
    /* 对于0x83指令，8位立即数需要符号扩展 / For 0x83, 8-bit immediate needs sign extension */
    if (opcode == 0x83 && immLen == 1) {
        disasm_s8 signed_imm = (disasm_s8)immediate;
        op2->type = DISASM_OP_IMM;
        switch (effOpSize) {
        case DISASM_SIZE_WORD:
            op2->imm = (disasm_s64)((disasm_s16)signed_imm);
            break;
        case DISASM_SIZE_DWORD:
            op2->imm = (disasm_s64)((disasm_s32)signed_imm);
            break;
        case DISASM_SIZE_QWORD:
        default:
            op2->imm = (disasm_s64)signed_imm;
            break;
        }
        op2->size = (disasm_u8)effOpSize;
    }
    else {
        set_imm_operand_fast(op2, immediate, immLen);
    }
    
    inst->operandCount = 2;
}

/* ============================================================================
 * ENC_NONE 特殊处理函数 / ENC_NONE Special Handler
 * ============================================================================ */

static FORCE_INLINE void handle_enc_none(
    disasm_inst_t* inst,
    disasm_operand_t* op1,
    disasm_operand_t* op2,
    disasm_operand_t* op3,
    const disasm_inst_desc_t* desc,
    disasm_u8 opcode,
    disasm_bool isTwoByte,
    disasm_u8 opcode2,
    disasm_bool hasRex,
    disasm_u8 rex,
    disasm_bool hasOpSize
) {
    /* movs/movsb/movsw/movsd/movsq 指令 */
    if (opcode == 0xA4 || opcode == 0xA5) {
        disasm_mem_size_t opSize = (disasm_mem_size_t)inst->opSize;
        switch (opSize) {
        case DISASM_SIZE_BYTE: inst->mnemonic = "movsb"; inst->mnemonicLen = 5; break;
        case DISASM_SIZE_WORD: inst->mnemonic = "movsw"; inst->mnemonicLen = 5; break;
        case DISASM_SIZE_DWORD: inst->mnemonic = "movsd"; inst->mnemonicLen = 5; break;
        case DISASM_SIZE_QWORD: inst->mnemonic = "movsq"; inst->mnemonicLen = 5; break;
        default: break;
        }
    }
    else {
        switch (opcode) {
        case 0xEC:
            op1->type = DISASM_OP_REG; 
            op1->reg = DISASM_REG_AL; 
            op1->size = DISASM_SIZE_BYTE;
            op2->type = DISASM_OP_REG; 
            op2->reg = DISASM_REG_DX; 
            op2->size = DISASM_SIZE_WORD;
            inst->operandCount = 2;
            break;
        case 0xED:
            op1->type = DISASM_OP_REG;
            if (hasOpSize) { op1->reg = DISASM_REG_AX; op1->size = DISASM_SIZE_WORD; }
            else { op1->reg = DISASM_REG_EAX; op1->size = DISASM_SIZE_DWORD; }
            op2->type = DISASM_OP_REG; op2->reg = DISASM_REG_DX; op2->size = DISASM_SIZE_WORD;
            inst->operandCount = 2;
            break;
        case 0xEE:
            op1->type = DISASM_OP_REG; op1->reg = DISASM_REG_DX; op1->size = DISASM_SIZE_WORD;
            op2->type = DISASM_OP_REG; op2->reg = DISASM_REG_AL; op2->size = DISASM_SIZE_BYTE;
            inst->operandCount = 2;
            break;
        case 0xEF:
            op1->type = DISASM_OP_REG; op1->reg = DISASM_REG_DX; op1->size = DISASM_SIZE_WORD;
            op2->type = DISASM_OP_REG;
            if (hasOpSize) { op2->reg = DISASM_REG_AX; op2->size = DISASM_SIZE_WORD; }
            else { op2->reg = DISASM_REG_EAX; op2->size = DISASM_SIZE_DWORD; }
            inst->operandCount = 2;
            break;
        default:
            if (isTwoByte && opcode2 == 0x01 && desc != NULL && desc->mnemonic != NULL) {
                const char* m = desc->mnemonic;
                if (m[0] == 'm' && m[1] == 'o' && m[2] == 'n' && m[3] == 'i' && m[4] == 't' && m[5] == 'o' && m[6] == 'r' && m[7] == 'x') {
                    op1->type = DISASM_OP_REG; op1->reg = DISASM_REG_RAX; op1->size = DISASM_SIZE_QWORD;
                    op2->type = DISASM_OP_REG; op2->reg = DISASM_REG_RCX; op2->size = DISASM_SIZE_QWORD;
                    op3->type = DISASM_OP_REG; op3->reg = DISASM_REG_RDX; op3->size = DISASM_SIZE_QWORD;
                    inst->operandCount = 3;
                }
                else if (m[0] == 'm' && m[1] == 'w' && m[2] == 'a' && m[3] == 'i' && m[4] == 't' && m[5] == 'x') {
                    op1->type = DISASM_OP_REG; op1->reg = DISASM_REG_RAX; op1->size = DISASM_SIZE_QWORD;
                    op2->type = DISASM_OP_REG; op2->reg = DISASM_REG_RCX; op2->size = DISASM_SIZE_QWORD;
                    op3->type = DISASM_OP_REG; op3->reg = DISASM_REG_RBX; op3->size = DISASM_SIZE_QWORD;
                    inst->operandCount = 3;
                }
            }
            break;
        }
    }
}

/* ============================================================================
 * ENC_RM 双字节操作码处理函数 / ENC_RM Two-byte Opcode Handler
 * ============================================================================ */

static FORCE_INLINE void handle_enc_rm_twobyte(
    disasm_inst_t* inst,
    disasm_operand_t* op1,
    disasm_operand_t* op2,
    disasm_operand_t* op3,
    const disasm_inst_desc_t* desc,
    disasm_u8 opcode2,
    disasm_u8 mod,
    disasm_u8 rm,
    disasm_u8 reg,
    disasm_bool hasSIB,
    disasm_u8 sib,
    disasm_u8 scale,
    disasm_u8 index,
    disasm_u8 base,
    disasm_s64 displacement,
    disasm_u8 dispLen,
    disasm_reg_t segmentReg,
    disasm_bool hasRex,
    disasm_u8 rex,
    disasm_bool hasOpSize
) {
    switch (opcode2) {
    case 0x20:
    case 0x21:
        {
            disasm_u8 rex_r = (rex >> 2) & 0x01;
            disasm_u8 rex_b = rex & 0x01;
            disasm_u8 crCode = (reg & 0x07) | (rex_r << 3);
            disasm_u8 genRegCode = (rm & 0x07) | (rex_b << 3);
            op1->type = DISASM_OP_REG;
            op1->reg = get_reg_by_size(genRegCode, DISASM_SIZE_QWORD, DISASM_FALSE);
            op1->size = DISASM_SIZE_QWORD;
            op2->type = DISASM_OP_REG;
            op2->reg = (opcode2 == 0x20) ? (disasm_reg_t)(DISASM_REG_CR0 + crCode) : (disasm_reg_t)(DISASM_REG_DR0 + crCode);
            op2->size = DISASM_SIZE_QWORD;
            inst->operandCount = 2;
        }
        break;
    case 0x6E:
        if (hasRex && (rex & 0x08)) { inst->mnemonic = "movq"; inst->mnemonicLen = 4; }
        op1->type = DISASM_OP_REG;
        op1->reg = (disasm_reg_t)(DISASM_REG_XMM0 + inst->reg);
        op1->size = DISASM_SIZE_XMM;
        if (mod == 3) {
            op2->type = DISASM_OP_REG;
            op2->reg = get_reg_by_size(inst->rm, (hasRex && (rex & 0x08)) ? DISASM_SIZE_QWORD : DISASM_SIZE_DWORD, DISASM_FALSE);
            op2->size = (hasRex && (rex & 0x08)) ? DISASM_SIZE_QWORD : DISASM_SIZE_DWORD;
        }
        else {
            set_memory_operand(hasSIB, mod, rm, base, index, scale, displacement, dispLen, inst, op2, segmentReg);
            op2->size = (hasRex && (rex & 0x08)) ? DISASM_SIZE_QWORD : DISASM_SIZE_DWORD;
        }
        inst->operandCount = 2;
        break;
    case 0x7E:
        if (desc != NULL && desc->mnemonic != NULL) {
            const char* m = desc->mnemonic;
            if (m[0] == 'm' && m[1] == 'o' && m[2] == 'v' && m[3] == 'q' && m[4] == '\0') {
                op1->type = DISASM_OP_REG;
                op1->reg = (disasm_reg_t)(DISASM_REG_XMM0 + inst->reg);
                op1->size = DISASM_SIZE_XMM;
                if (mod == 3) {
                    op2->type = DISASM_OP_REG;
                    op2->reg = (disasm_reg_t)(DISASM_REG_XMM0 + inst->rm);
                    op2->size = DISASM_SIZE_XMM;
                }
                else {
                    set_memory_operand(hasSIB, mod, rm, base, index, scale, displacement, dispLen, inst, op2, segmentReg);
                    op2->size = DISASM_SIZE_QWORD;
                }
            }
            else {
                if (mod == 3) {
                    op1->type = DISASM_OP_REG;
                    op1->reg = get_reg_by_size(inst->rm, (hasRex && (rex & 0x08)) ? DISASM_SIZE_QWORD : DISASM_SIZE_DWORD, DISASM_FALSE);
                    op1->size = (hasRex && (rex & 0x08)) ? DISASM_SIZE_QWORD : DISASM_SIZE_DWORD;
                }
                else {
                    set_memory_operand(hasSIB, mod, rm, base, index, scale, displacement, dispLen, inst, op1, segmentReg);
                    op1->size = (hasRex && (rex & 0x08)) ? DISASM_SIZE_QWORD : DISASM_SIZE_DWORD;
                }
                op2->type = DISASM_OP_REG;
                op2->reg = (disasm_reg_t)(DISASM_REG_XMM0 + inst->reg);
                op2->size = DISASM_SIZE_XMM;
            }
        }
        else {
            if (mod == 3) {
                op1->type = DISASM_OP_REG;
                op1->reg = get_reg_by_size(inst->rm, (hasRex && (rex & 0x08)) ? DISASM_SIZE_QWORD : DISASM_SIZE_DWORD, DISASM_FALSE);
                op1->size = (hasRex && (rex & 0x08)) ? DISASM_SIZE_QWORD : DISASM_SIZE_DWORD;
            }
            else {
                set_memory_operand(hasSIB, mod, rm, base, index, scale, displacement, dispLen, inst, op1, segmentReg);
                op1->size = (hasRex && (rex & 0x08)) ? DISASM_SIZE_QWORD : DISASM_SIZE_DWORD;
            }
            op2->type = DISASM_OP_REG;
            op2->reg = (disasm_reg_t)(DISASM_REG_XMM0 + inst->reg);
            op2->size = DISASM_SIZE_XMM;
        }
        inst->operandCount = 2;
        break;
    case 0x2A:
    case 0x2E:
    case 0x2F:
        op1->type = DISASM_OP_REG;
        op1->reg = (disasm_reg_t)(DISASM_REG_XMM0 + inst->reg);
        op1->size = DISASM_SIZE_XMM;
        if (mod == 3) {
            op2->type = DISASM_OP_REG;
            if (opcode2 == 0x2A && hasRex && (rex & 0x08)) {
                op2->reg = get_reg_by_size(inst->rm, DISASM_SIZE_QWORD, DISASM_FALSE);
                op2->size = DISASM_SIZE_QWORD;
            }
            else if (opcode2 == 0x2A) {
                op2->reg = get_reg_by_size(inst->rm, DISASM_SIZE_DWORD, DISASM_FALSE);
                op2->size = DISASM_SIZE_DWORD;
            }
            else {
                op2->reg = (disasm_reg_t)(DISASM_REG_XMM0 + inst->rm);
                op2->size = DISASM_SIZE_XMM;
            }
        }
        else {
            set_memory_operand(hasSIB, mod, rm, base, index, scale, displacement, dispLen, inst, op2, segmentReg);
            if (opcode2 == 0x2A && hasRex && (rex & 0x08)) op2->size = DISASM_SIZE_QWORD;
            else if (opcode2 == 0x2A) op2->size = DISASM_SIZE_DWORD;
            else if (desc != NULL && (desc->attributes & DISASM_ATTR_SCALAR)) op2->size = DISASM_SIZE_QWORD;
            else op2->size = DISASM_SIZE_DWORD;
        }
        inst->operandCount = 2;
        break;
    default:
        {
            disasm_mem_size_t effOpSize = (disasm_mem_size_t)inst->opSize;
            op1->type = DISASM_OP_REG;
            if (effOpSize == DISASM_SIZE_BYTE && hasRex) {
                op1->reg = (disasm_reg_t)(DISASM_REG_AL + inst->reg);
            }
            else {
                op1->reg = get_reg_by_size(inst->reg, effOpSize, hasRex && (rex & 0x08));
            }
            op1->size = (disasm_u8)effOpSize;
            if (mod == 3) {
                op2->type = DISASM_OP_REG;
                disasm_bool is_movzx_movsx = (opcode2 == 0xB6 || opcode2 == 0xB7 || opcode2 == 0xBE || opcode2 == 0xBF);
                if (desc->immSize != DISASM_SIZE_UNSPECIFIED) {
                    if (desc->immSize == DISASM_SIZE_BYTE && hasRex) {
                        op2->reg = (disasm_reg_t)(DISASM_REG_AL + inst->rm);
                    }
                    else if (is_movzx_movsx) {
                        op2->reg = get_reg_by_size(inst->rm, desc->immSize, DISASM_FALSE);
                    }
                    else {
                        op2->reg = get_reg_by_size(inst->rm, desc->immSize, hasRex && (rex & 0x08));
                    }
                    op2->size = (disasm_u8)desc->immSize;
                }
                else {
                    if (effOpSize == DISASM_SIZE_BYTE && hasRex) {
                        op2->reg = (disasm_reg_t)(DISASM_REG_AL + inst->rm);
                    }
                    else {
                        op2->reg = get_reg_by_size(inst->rm, effOpSize, hasRex && (rex & 0x08));
                    }
                    op2->size = (disasm_u8)effOpSize;
                }
            }
            else {
                set_memory_operand(hasSIB, mod, rm, base, index, scale, displacement, dispLen, inst, op2, segmentReg);
                op2->size = (desc->immSize != DISASM_SIZE_UNSPECIFIED) ? (disasm_u8)desc->immSize : (disasm_u8)effOpSize;
            }
            inst->operandCount = 2;
        }
        break;
    }
}

/* ============================================================================
 * VEX 指令辅助函数 / VEX Instruction Helper Functions
 * ============================================================================ */

static FORCE_INLINE void set_vex_reg_operand(
    disasm_operand_t* op,
    disasm_u8 regCode,
    disasm_bool vexL
) {
    op->type = DISASM_OP_REG;
    if (vexL) {
        op->reg = (disasm_reg_t)(DISASM_REG_YMM0 + regCode);
        op->size = DISASM_SIZE_YMM;
    }
    else {
        op->reg = (disasm_reg_t)(DISASM_REG_XMM0 + regCode);
        op->size = DISASM_SIZE_XMM;
    }
}

static FORCE_INLINE void set_vex_mem_operand(
    disasm_operand_t* op,
    disasm_u8 rmCode,
    disasm_reg_t segmentReg,
    disasm_s64 displacement,
    disasm_bool vexL
) {
    op->type = DISASM_OP_MEM;
    op->mem.segment = segmentReg;
    op->mem.base = (disasm_reg_t)(DISASM_REG_RAX + rmCode);
    op->mem.index = DISASM_REG_NONE;
    op->mem.scale = 1;
    op->mem.disp = (disasm_s32)displacement;
    op->size = vexL ? DISASM_SIZE_YMM : DISASM_SIZE_XMM;
}

static FORCE_INLINE void set_vex_rm_operand(
    disasm_operand_t* op,
    disasm_u8 rmCode,
    disasm_u8 mod,
    disasm_reg_t segmentReg,
    disasm_s64 displacement,
    disasm_bool vexL
) {
    if (mod == 3) {
        set_vex_reg_operand(op, rmCode, vexL);
    }
    else {
        set_vex_mem_operand(op, rmCode, segmentReg, displacement, vexL);
    }
}

/* ============================================================================
 * ENC_MR 双字节操作码处理函数 / ENC_MR Two-byte Opcode Handler
 * ============================================================================ */

static FORCE_INLINE void handle_enc_mr_twobyte_cr_dr(
    disasm_inst_t* inst,
    disasm_operand_t* op1,
    disasm_operand_t* op2,
    disasm_u8 opcode2,
    disasm_u8 reg,
    disasm_u8 rm,
    disasm_u8 rex
) {
    disasm_u8 rex_r = (rex >> 2) & 0x01;
    disasm_u8 rex_b = rex & 0x01;
    disasm_u8 crCode = (reg & 0x07) | (rex_r << 3);
    disasm_u8 genRegCode = (rm & 0x07) | (rex_b << 3);
    disasm_reg_t genReg = get_reg_by_size(genRegCode, DISASM_SIZE_QWORD, DISASM_FALSE);

    if (opcode2 == 0x20) {
        op1->type = DISASM_OP_REG; op1->reg = genReg; op1->size = DISASM_SIZE_QWORD;
        op2->type = DISASM_OP_REG; op2->reg = (disasm_reg_t)(DISASM_REG_CR0 + crCode); op2->size = DISASM_SIZE_QWORD;
    }
    else if (opcode2 == 0x21) {
        op1->type = DISASM_OP_REG; op1->reg = genReg; op1->size = DISASM_SIZE_QWORD;
        op2->type = DISASM_OP_REG; op2->reg = (disasm_reg_t)(DISASM_REG_DR0 + crCode); op2->size = DISASM_SIZE_QWORD;
    }
    else if (opcode2 == 0x22) {
        op1->type = DISASM_OP_REG; op1->reg = (disasm_reg_t)(DISASM_REG_CR0 + crCode); op1->size = DISASM_SIZE_QWORD;
        op2->type = DISASM_OP_REG; op2->reg = genReg; op2->size = DISASM_SIZE_QWORD;
    }
    else {
        op1->type = DISASM_OP_REG; op1->reg = (disasm_reg_t)(DISASM_REG_DR0 + crCode); op1->size = DISASM_SIZE_QWORD;
        op2->type = DISASM_OP_REG; op2->reg = genReg; op2->size = DISASM_SIZE_QWORD;
    }
    inst->operandCount = 2;
}

static FORCE_INLINE void handle_enc_rm_twobyte_cr_dr(
    disasm_inst_t* inst,
    disasm_operand_t* op1,
    disasm_operand_t* op2,
    disasm_u8 opcode2,
    disasm_u8 reg,
    disasm_u8 rm,
    disasm_u8 rex
) {
    disasm_u8 rex_r = (rex >> 2) & 0x01;
    disasm_u8 rex_b = rex & 0x01;
    disasm_u8 crCode = (reg & 0x07) | (rex_r << 3);
    disasm_u8 genRegCode = (rm & 0x07) | (rex_b << 3);

    op1->type = DISASM_OP_REG;
    op1->reg = get_reg_by_size(genRegCode, DISASM_SIZE_QWORD, DISASM_FALSE);
    op1->size = DISASM_SIZE_QWORD;

    op2->type = DISASM_OP_REG;
    op2->reg = (opcode2 == 0x20) ? (disasm_reg_t)(DISASM_REG_CR0 + crCode) : (disasm_reg_t)(DISASM_REG_DR0 + crCode);
    op2->size = DISASM_SIZE_QWORD;
    inst->operandCount = 2;
}

/* ============================================================================
 * XMM 操作数设置辅助函数 / XMM Operand Setup Helper Functions
 * ============================================================================ */

static FORCE_INLINE void set_xmm_reg_operand(disasm_operand_t* op, disasm_u8 regCode) {
    op->type = DISASM_OP_REG;
    op->reg = (disasm_reg_t)(DISASM_REG_XMM0 + regCode);
    op->size = DISASM_SIZE_XMM;
}

static FORCE_INLINE void set_gpr_operand_by_rexw(
    disasm_operand_t* op,
    disasm_u8 regCode,
    disasm_bool hasRexW
) {
    op->type = DISASM_OP_REG;
    if (hasRexW) {
        op->reg = get_reg_by_size(regCode, DISASM_SIZE_QWORD, DISASM_FALSE);
        op->size = DISASM_SIZE_QWORD;
    }
    else {
        op->reg = get_reg_by_size(regCode, DISASM_SIZE_DWORD, DISASM_FALSE);
        op->size = DISASM_SIZE_DWORD;
    }
}

static FORCE_INLINE void set_mem_operand_by_rexw(
    disasm_operand_t* op,
    disasm_bool hasSIB,
    disasm_u8 mod,
    disasm_u8 rm,
    disasm_u8 base,
    disasm_u8 index,
    disasm_u8 scale,
    disasm_s64 displacement,
    disasm_u8 dispLen,
    disasm_inst_t* inst,
    disasm_reg_t segmentReg,
    disasm_bool hasRexW
) {
    set_memory_operand(hasSIB, mod, rm, base, index, scale, displacement, dispLen, inst, op, segmentReg);
    op->size = hasRexW ? DISASM_SIZE_QWORD : DISASM_SIZE_DWORD;
}

/* ============================================================================
 * SHA256RNDS2 指令处理函数 / SHA256RNDS2 Instruction Handler
 * ============================================================================ */

static FORCE_INLINE void handle_sha256rnds2(
    disasm_inst_t* inst,
    disasm_operand_t* op1,
    disasm_operand_t* op2,
    disasm_operand_t* op3,
    disasm_u8 mod,
    disasm_u8 rm,
    disasm_bool hasSIB,
    disasm_u8 sib,
    disasm_u8 base,
    disasm_u8 index,
    disasm_u8 scale,
    disasm_s64 displacement,
    disasm_u8 dispLen,
    disasm_reg_t segmentReg
) {
    set_xmm_reg_operand(op1, inst->reg);
    if (mod == 3) {
        set_xmm_reg_operand(op2, inst->rm);
    }
    else {
        set_memory_operand(hasSIB, mod, rm, base, index, scale, displacement, dispLen, inst, op2, segmentReg);
        op2->size = DISASM_SIZE_XMM;
    }
    set_xmm_reg_operand(op3, 0);
    inst->operandCount = 3;
    (void)sib; (void)base; (void)index; (void)scale;
}

/* ============================================================================
 * ENC_RM 默认处理函数 / ENC_RM Default Handler
 * ============================================================================ */

static FORCE_INLINE void handle_enc_rm_default_ex(
    disasm_inst_t* inst,
    disasm_operand_t* op1,
    disasm_operand_t* op2,
    const disasm_inst_desc_t* desc,
    disasm_u8 opcode,
    disasm_u8 opcode2,
    disasm_bool isTwoByte,
    disasm_u8 mod,
    disasm_u8 rm,
    disasm_bool hasSIB,
    disasm_u8 sib,
    disasm_u8 base,
    disasm_u8 index,
    disasm_u8 scale,
    disasm_s64 displacement,
    disasm_u8 dispLen,
    disasm_reg_t segmentReg,
    disasm_bool hasRex,
    disasm_u8 rex,
    disasm_bool hasOpSize
) {
    disasm_mem_size_t effOpSize = (disasm_mem_size_t)inst->opSize;
    disasm_mem_size_t srcOpSize = effOpSize;

    /* op1: 目标寄存器 (reg字段) */
    op1->type = DISASM_OP_REG;
    if (effOpSize == DISASM_SIZE_BYTE && hasRex) {
        op1->reg = (disasm_reg_t)(DISASM_REG_AL + inst->reg);
    }
    else {
        op1->reg = get_reg_by_size(inst->reg, effOpSize, hasRex && (rex & 0x08));
    }
    op1->size = (disasm_u8)effOpSize;

    /* 特殊处理: movsxd (0x63) 源操作数总是32位 */
    if (opcode == 0x63) {
        srcOpSize = DISASM_SIZE_DWORD;
    }

    /* op2: 源操作数 (rm字段) */
    if (mod == 3) {
        op2->type = DISASM_OP_REG;
        disasm_bool is_movzx_movsx = isTwoByte && (opcode2 == 0xB6 || opcode2 == 0xB7 || opcode2 == 0xBE || opcode2 == 0xBF);
        if (desc->immSize != DISASM_SIZE_UNSPECIFIED) {
            if (desc->immSize == DISASM_SIZE_BYTE && hasRex) {
                op2->reg = (disasm_reg_t)(DISASM_REG_AL + inst->rm);
            }
            else if (is_movzx_movsx) {
                op2->reg = get_reg_by_size(inst->rm, desc->immSize, DISASM_FALSE);
            }
            else {
                op2->reg = get_reg_by_size(inst->rm, desc->immSize, hasRex && (rex & 0x08));
            }
            op2->size = (disasm_u8)desc->immSize;
        }
        else {
            if (srcOpSize == DISASM_SIZE_BYTE && hasRex) {
                op2->reg = (disasm_reg_t)(DISASM_REG_AL + inst->rm);
            }
            else {
                disasm_bool hasRexW = (opcode == 0x63) ? DISASM_FALSE : (hasRex && (rex & 0x08));
                op2->reg = get_reg_by_size(inst->rm, srcOpSize, hasRexW);
            }
            op2->size = (disasm_u8)srcOpSize;
        }
    }
    else {
        set_memory_operand(hasSIB, mod, rm, base, index, scale, displacement, dispLen, inst, op2, segmentReg);
        op2->size = (desc->immSize != DISASM_SIZE_UNSPECIFIED) ? (disasm_u8)desc->immSize : (disasm_u8)srcOpSize;
    }
    inst->operandCount = 2;
    (void)sib;
}

/* ============================================================================
 * XCHG 指令处理函数 / XCHG Instruction Handler
 * ============================================================================ */

static FORCE_INLINE void handle_xchg_mr(
    disasm_inst_t* inst,
    disasm_operand_t* op1,
    disasm_operand_t* op2,
    const disasm_inst_desc_t* desc,
    disasm_u8 mod,
    disasm_u8 rm,
    disasm_bool hasSIB,
    disasm_u8 sib,
    disasm_u8 base,
    disasm_u8 index,
    disasm_u8 scale,
    disasm_s64 displacement,
    disasm_u8 dispLen,
    disasm_reg_t segmentReg,
    disasm_bool hasRex,
    disasm_u8 rex,
    disasm_bool hasOpSize
) {
    disasm_mem_size_t effOpSize = (disasm_mem_size_t)inst->opSize;
    disasm_bool hasRexW = hasRex && (rex & 0x08);

    /* op1: reg字段 (交换后显示为第一操作数) */
    op1->type = DISASM_OP_REG;
    if (effOpSize == DISASM_SIZE_BYTE && hasRex) {
        op1->reg = (disasm_reg_t)(DISASM_REG_AL + inst->reg);
    }
    else {
        op1->reg = get_reg_by_size(inst->reg, effOpSize, hasRexW);
    }
    op1->size = (disasm_u8)effOpSize;

    /* op2: rm字段 (交换后显示为第二操作数) */
    if (mod == 3) {
        op2->type = DISASM_OP_REG;
        if (effOpSize == DISASM_SIZE_BYTE && hasRex) {
            op2->reg = (disasm_reg_t)(DISASM_REG_AL + inst->rm);
        }
        else {
            op2->reg = get_reg_by_size(inst->rm, effOpSize, hasRexW);
        }
        op2->size = (disasm_u8)effOpSize;
    }
    else {
        set_memory_operand(hasSIB, mod, rm, base, index, scale, displacement, dispLen, inst, op2, segmentReg);
        op2->size = (disasm_u8)effOpSize;
    }
    inst->operandCount = 2;
    (void)sib;
}

/* ============================================================================
 * VEX 位移指令处理函数 / VEX Shift Instruction Handler
 * ============================================================================ */

static FORCE_INLINE void handle_vex_shift_imm(
    disasm_inst_t* inst,
    disasm_operand_t* op1,
    disasm_operand_t* op2,
    disasm_operand_t* op3,
    disasm_u8 reg,
    disasm_u8 rm,
    disasm_u8 vexB,
    disasm_u8 vvvv,
    disasm_bool vexL,
    disasm_s64 immediate,
    disasm_u8 immLen
) {
    /* reg字段决定移位类型 / reg field determines shift type */
    /* opcode 72: reg=2 vpsrld, reg=4 vpsrad, reg=6 vpslld */
    const char* mnemonic;
    disasm_u8 mnemLen;
    switch (reg & 0x07) {
        case 2: mnemonic = "vpsrld"; mnemLen = 6; break;
        case 4: mnemonic = "vpsrad"; mnemLen = 6; break;
        case 6: mnemonic = "vpslld"; mnemLen = 6; break;
        default: mnemonic = "vpshift"; mnemLen = 7; break;
    }
    inst->mnemonic = mnemonic;
    inst->mnemonicLen = mnemLen;

    disasm_u8 rmCode = (rm & 0x07) | (vexB << 3);

    set_vex_reg_operand(op1, vvvv, vexL);
    set_vex_reg_operand(op2, rmCode, vexL);

    op3->type = DISASM_OP_IMM;
    op3->imm = immediate;
    op3->size = immLen;
    inst->operandCount = 3;
}

/* ============================================================================
 * VEX vinsertf128/vperm2i128 指令处理函数
 * ============================================================================ */

static FORCE_INLINE void handle_vex_insert_perm(
    disasm_inst_t* inst,
    disasm_operand_t* op1,
    disasm_operand_t* op2,
    disasm_operand_t* op3,
    disasm_operand_t* op4,
    disasm_u8 reg,
    disasm_u8 rm,
    disasm_u8 mod,
    disasm_u8 vexR,
    disasm_u8 vexB,
    disasm_u8 vvvv,
    disasm_bool vexL,
    disasm_u8 opcode3,
    disasm_bool hasSIB,
    disasm_u8 base,
    disasm_u8 index,
    disasm_u8 scale,
    disasm_s64 displacement,
    disasm_u8 dispLen,
    disasm_reg_t segmentReg,
    disasm_s64 immediate,
    disasm_u8 immLen
) {
    disasm_u8 regCode = (reg & 0x07) | (vexR << 3);
    disasm_u8 rmCode = (rm & 0x07) | (vexB << 3);
    disasm_bool isVinsertf128 = (opcode3 == 0x18);

    set_vex_reg_operand(op1, regCode, vexL);
    set_vex_reg_operand(op2, vvvv, vexL);

    if (mod == 3) {
        op3->type = DISASM_OP_REG;
        if (isVinsertf128) {
            op3->reg = (disasm_reg_t)(DISASM_REG_XMM0 + rmCode);
            op3->size = DISASM_SIZE_XMM;
        }
        else {
            set_vex_reg_operand(op3, rmCode, vexL);
        }
    }
    else {
        set_memory_operand(hasSIB, mod, rm, base, index, scale, displacement, dispLen, inst, op3, segmentReg);
        op3->size = isVinsertf128 ? DISASM_SIZE_XMM : (vexL ? DISASM_SIZE_YMM : DISASM_SIZE_XMM);
    }

    op4->type = DISASM_OP_IMM;
    op4->imm = immediate;
    op4->size = immLen;
    inst->operandCount = 4;
    (void)base; (void)index; (void)scale;
}

/* ============================================================================
 * VEX 3操作数通用处理函数 / VEX 3-Operand Generic Handler
 * ============================================================================ */

static FORCE_INLINE void handle_vex_3op(
    disasm_inst_t* inst,
    disasm_operand_t* op1,
    disasm_operand_t* op2,
    disasm_operand_t* op3,
    disasm_u8 reg,
    disasm_u8 rm,
    disasm_u8 mod,
    disasm_u8 vexR,
    disasm_u8 vexB,
    disasm_u8 vvvv,
    disasm_bool vexL,
    disasm_reg_t segmentReg,
    disasm_s64 displacement
) {
    disasm_u8 regCode = (reg & 0x07) | (vexR << 3);
    disasm_u8 rmCode = (rm & 0x07) | (vexB << 3);
    set_vex_reg_operand(op1, regCode, vexL);
    set_vex_reg_operand(op2, vvvv, vexL);
    set_vex_rm_operand(op3, rmCode, mod, segmentReg, displacement, vexL);
    inst->operandCount = 3;
}

/* ============================================================================
 * VEX 2操作数通用处理函数 / VEX 2-Operand Generic Handler
 * ============================================================================ */

static FORCE_INLINE void handle_vex_2op(
    disasm_inst_t* inst,
    disasm_operand_t* op1,
    disasm_operand_t* op2,
    disasm_u8 reg,
    disasm_u8 rm,
    disasm_u8 mod,
    disasm_u8 vexR,
    disasm_u8 vexB,
    disasm_bool vexL,
    disasm_reg_t segmentReg,
    disasm_s64 displacement,
    disasm_u8 dispLen,
    disasm_bool hasSIB,
    disasm_u8 sib,
    disasm_u8 base,
    disasm_u8 index,
    disasm_u8 scale
) {
    disasm_u8 regCode = (reg & 0x07) | (vexR << 3);
    disasm_u8 rmCode = (rm & 0x07) | (vexB << 3);
    set_vex_reg_operand(op1, regCode, vexL);
    
    if (mod == 3) {
        set_vex_reg_operand(op2, rmCode, vexL);
    }
    else {
        op2->type = DISASM_OP_MEM;
        op2->mem.segment = segmentReg;
        op2->size = vexL ? DISASM_SIZE_YMM : DISASM_SIZE_XMM;
        
        if (hasSIB) {
            disasm_u8 baseCode = (base & 0x07) | (vexB << 3);
            disasm_u8 indexCode = (index & 0x07) | (vexR << 3);
            op2->mem.base = (disasm_reg_t)(DISASM_REG_RAX + baseCode);
            if (index != 4) {
                op2->mem.index = (disasm_reg_t)(DISASM_REG_RAX + indexCode);
                op2->mem.scale = (disasm_u8)(1 << scale);
            }
            else {
                op2->mem.index = DISASM_REG_NONE;
                op2->mem.scale = 0;
            }
        }
        else {
            op2->mem.base = (disasm_reg_t)(DISASM_REG_RAX + rmCode);
            op2->mem.index = DISASM_REG_NONE;
            op2->mem.scale = 0;
        }
        
        if (dispLen > 0) {
            op2->mem.disp = (disasm_s32)displacement;
        }
        else {
            op2->mem.disp = 0;
        }
    }
    
    inst->operandCount = 2;
}

/* ============================================================================
 * ENC_MOFFS 处理函数 / ENC_MOFFS Handler
 * ============================================================================ */

static FORCE_INLINE void handle_enc_moffs(
    disasm_inst_t* inst,
    disasm_operand_t* op1,
    disasm_operand_t* op2,
    const disasm_inst_desc_t* desc,
    disasm_u8 opcode,
    disasm_s64 displacement,
    disasm_reg_t segmentReg,
    disasm_bool hasRex,
    disasm_u8 rex,
    disasm_bool hasOpSize
) {
    disasm_mem_size_t effOpSize = (disasm_mem_size_t)inst->opSize;
    
    /* mov al/eax/rax, moffs / mov moffs, al/eax/rax */
    if (opcode == 0xA0 || opcode == 0xA1) {
        /* A0/A1: mov al/eax/rax, moffs - 从内存加载 */
        /* op1: AL/AX/EAX/RAX (目标) */
        set_reg_operand_fast(op1, 0, effOpSize, hasRex);
        
        /* op2: moffs (源) */
        op2->type = DISASM_OP_MEM;
        op2->mem.base = DISASM_REG_NONE;
        op2->mem.index = DISASM_REG_NONE;
        op2->mem.scale = 0;
        op2->mem.disp = (disasm_s32)displacement;
        op2->mem.segment = (disasm_u8)segmentReg;
        op2->size = (disasm_u8)effOpSize;
    }
    else {
        /* A2/A3: mov moffs, al/eax/rax - 存储到内存 */
        /* op1: moffs (目标) */
        op1->type = DISASM_OP_MEM;
        op1->mem.base = DISASM_REG_NONE;
        op1->mem.index = DISASM_REG_NONE;
        op1->mem.scale = 0;
        op1->mem.disp = (disasm_s32)displacement;
        op1->mem.segment = (disasm_u8)segmentReg;
        op1->size = (disasm_u8)effOpSize;
        
        /* op2: AL/AX/EAX/RAX (源) */
        set_reg_operand_fast(op2, 0, effOpSize, hasRex);
    }
    
    inst->operandCount = 2;
}

/* ============================================================================
 * ENC_RMI 默认处理函数 / ENC_RMI Default Handler
 * ============================================================================ */

static FORCE_INLINE void handle_enc_rmi_default(
    disasm_inst_t* inst,
    disasm_operand_t* op1,
    disasm_operand_t* op2,
    disasm_operand_t* op3,
    const disasm_inst_desc_t* desc,
    disasm_u8 mod,
    disasm_u8 rm,
    disasm_bool hasSIB,
    disasm_u8 sib,
    disasm_u8 scale,
    disasm_u8 index,
    disasm_u8 base,
    disasm_s64 displacement,
    disasm_u8 dispLen,
    disasm_reg_t segmentReg,
    disasm_s64 immediate,
    disasm_u8 immLen,
    disasm_bool hasRex,
    disasm_u8 rex
) {
    (void)hasSIB; (void)sib; (void)scale; (void)index; (void)base;
    (void)displacement; (void)dispLen; (void)segmentReg;
    
    /* op1: 目标寄存器 - 使用reg字段 */
    op1->type = DISASM_OP_REG;
    if (desc->opSize == DISASM_SIZE_XMM) {
        op1->reg = (disasm_reg_t)(DISASM_REG_XMM0 + inst->reg);
    }
    else {
        op1->reg = get_reg_by_size(inst->reg, desc->opSize, hasRex && (rex & 0x08));
    }
    op1->size = (disasm_u8)desc->opSize;
    
    /* op2: 源操作数 - 使用rm字段 */
    if (mod == 3) {
        op2->type = DISASM_OP_REG;
        if (desc->opSize == DISASM_SIZE_XMM) {
            op2->reg = (disasm_reg_t)(DISASM_REG_XMM0 + inst->rm);
        }
        else {
            op2->reg = get_reg_by_size(inst->rm, desc->opSize, hasRex && (rex & 0x08));
        }
        op2->size = (disasm_u8)desc->opSize;
    }
    else {
        set_memory_operand(hasSIB, mod, rm, base, index, scale, displacement, dispLen, inst, op2, segmentReg);
        op2->size = (disasm_u8)desc->opSize;
    }
    
    /* op3: 立即数 */
    op3->type = DISASM_OP_IMM;
    op3->imm = immediate;
    op3->size = immLen;
    inst->operandCount = 3;
}

/* ============================================================================
 * ENC_RMI pextrw 处理函数 / ENC_RMI pextrw Handler
 * ============================================================================ */

static FORCE_INLINE void handle_enc_rmi_pextrw(
    disasm_inst_t* inst,
    disasm_operand_t* op1,
    disasm_operand_t* op2,
    disasm_operand_t* op3,
    disasm_s64 immediate,
    disasm_u8 immLen,
    disasm_bool hasRex,
    disasm_u8 rex
) {
    /* pextrw r32, xmm, imm8 */
    /* op1: 通用寄存器 (目标) - 使用reg字段 */
    op1->type = DISASM_OP_REG;
    if (hasRex && (rex & 0x08)) {
        op1->reg = get_reg_by_size(inst->reg, DISASM_SIZE_QWORD, DISASM_FALSE);
        op1->size = DISASM_SIZE_QWORD;
    }
    else {
        op1->reg = get_reg_by_size(inst->reg, DISASM_SIZE_DWORD, DISASM_FALSE);
        op1->size = DISASM_SIZE_DWORD;
    }
    
    /* op2: XMM寄存器 (源) - 使用rm字段 */
    op2->type = DISASM_OP_REG;
    op2->reg = (disasm_reg_t)(DISASM_REG_XMM0 + inst->rm);
    op2->size = DISASM_SIZE_XMM;
    
    /* op3: 立即数 */
    op3->type = DISASM_OP_IMM;
    op3->imm = immediate;
    op3->size = immLen;
    inst->operandCount = 3;
}

/* ============================================================================
 * ENC_RMI shrd 处理函数 / ENC_RMI shrd Handler
 * ============================================================================ */

static FORCE_INLINE void handle_enc_rmi_shrd(
    disasm_inst_t* inst,
    disasm_operand_t* op1,
    disasm_operand_t* op2,
    disasm_operand_t* op3,
    const disasm_inst_desc_t* desc,
    disasm_u8 mod,
    disasm_u8 rm,
    disasm_bool hasSIB,
    disasm_u8 sib,
    disasm_u8 scale,
    disasm_u8 index,
    disasm_u8 base,
    disasm_s64 displacement,
    disasm_u8 dispLen,
    disasm_reg_t segmentReg,
    disasm_s64 immediate,
    disasm_u8 immLen,
    disasm_bool hasRex,
    disasm_u8 rex
) {
    (void)hasSIB; (void)sib; (void)scale; (void)index; (void)base;
    (void)displacement; (void)dispLen; (void)segmentReg;
    
    /* 计算有效操作数大小，考虑REX.W前缀 */
    disasm_mem_size_t effOpSize = desc->opSize;
    if (hasRex && (rex & 0x08)) {
        effOpSize = DISASM_SIZE_QWORD;
    }
    
    /* shrd r/m, r, imm - 操作数顺序: r/m (目标), r (源), imm */
    /* op1: r/m (目标) - 使用rm字段 */
    if (mod == 3) {
        op1->type = DISASM_OP_REG;
        op1->reg = get_reg_by_size(inst->rm, effOpSize, hasRex);
        op1->size = (disasm_u8)effOpSize;
    }
    else {
        set_memory_operand(hasSIB, mod, rm, base, index, scale, displacement, dispLen, inst, op1, segmentReg);
        op1->size = (disasm_u8)effOpSize;
    }
    
    /* op2: r (源) - 使用reg字段 */
    op2->type = DISASM_OP_REG;
    op2->reg = get_reg_by_size(inst->reg, effOpSize, hasRex);
    op2->size = (disasm_u8)effOpSize;
    
    /* op3: 立即数 */
    op3->type = DISASM_OP_IMM;
    op3->imm = immediate;
    op3->size = immLen;
    inst->operandCount = 3;
}

/* ============================================================================
 * 编码分发处理函数 / Encoding Dispatch Handler
 * ============================================================================ */

static __forceinline disasm_decode_status_t dispatch_encoding(
    disasm_decoder_ctx_t* ctx,
    disasm_inst_t* inst,
    disasm_operand_t* op1,
    disasm_operand_t* op2,
    disasm_operand_t* op3,
    disasm_operand_t* op4,
    const disasm_inst_desc_t* desc,
    disasm_u8 opcode,
    disasm_u8 opcode2,
    disasm_u8 opcode3,
    disasm_bool isTwoByte,
    disasm_bool isThreeByte,
    disasm_u8 mod,
    disasm_u8 rm,
    disasm_u8 reg,
    disasm_bool hasModRM,
    disasm_bool hasSIB,
    disasm_u8 sib,
    disasm_u8 scale,
    disasm_u8 index,
    disasm_u8 base,
    disasm_s64 displacement,
    disasm_u8 dispLen,
    disasm_reg_t segmentReg,
    disasm_s64 immediate,
    disasm_u8 immLen,
    disasm_bool hasRex,
    disasm_u8 rex,
    disasm_bool hasOpSize,
    disasm_bool hasVex,
    disasm_u8 vexLen,
    disasm_u8 vexVvvv,
    disasm_u8 vexR,
    disasm_u8 vexB,
    disasm_u8 vexL,
    disasm_u8 segment
) {
    (void)op4;
    (void)hasModRM;
    (void)ctx;
    
    switch (desc->encoding) {
    case DISASM_ENC_NONE:
        handle_enc_none(inst, op1, op2, op3, desc, opcode, isTwoByte, opcode2, hasRex, rex, hasOpSize);
        break;

    case DISASM_ENC_I:
        handle_enc_i(inst, op1, op2, desc, opcode, immediate, immLen, hasRex, rex, hasOpSize);
        break;

    case DISASM_ENC_O:
        handle_enc_o(inst, op1, op2, desc, opcode, opcode2, isTwoByte, immediate, immLen, hasRex, rex, hasOpSize);
        break;

    case DISASM_ENC_M:
        handle_enc_m(inst, op1, op2, desc, opcode, mod, rm, hasSIB, sib, scale, index, base,
            displacement, dispLen, segmentReg, hasRex, rex, hasOpSize);
        break;

    case DISASM_ENC_RM:
        if (LIKELY(!isTwoByte && !isThreeByte)) {
            if (UNLIKELY(opcode == 0x8E)) {
                disasm_decode_status_t segStatus = handle_enc_rm_seg(
                    inst, op1, op2, reg, mod, rm, hasSIB, sib, scale, index, base,
                    displacement, dispLen, segmentReg, hasOpSize);
                if (segStatus != DISASM_DECODE_OK) {
                    return segStatus;
                }
            }
            else {
                handle_enc_rm_default(inst, op1, op2, desc, opcode, mod, rm, hasSIB, sib,
                    scale, index, base, displacement, dispLen, segmentReg,
                    hasRex, rex, hasOpSize);
            }
        }
        else if (isThreeByte) {
            if (hasVex) {
                if (vexVvvv == 0) {
                    handle_vex_2op(inst, op1, op2, reg, rm, mod, vexR, vexB, vexL, segmentReg, displacement, dispLen, hasSIB, sib, base, index, scale);
                }
                else {
                    handle_vex_3op(inst, op1, op2, op3, reg, rm, mod, vexR, vexB, vexVvvv, vexL, segmentReg, displacement);
                }
            }
            else {
                if (opcode2 == 0x38 && opcode3 == 0xCB) {
                    handle_sha256rnds2(inst, op1, op2, op3, mod, rm, hasSIB, sib, base, index, scale, displacement, dispLen, segmentReg);
                }
                else {
                    handle_enc_rm_default(inst, op1, op2, desc, opcode, mod, rm, hasSIB, sib,
                        scale, index, base, displacement, dispLen, segmentReg,
                        hasRex, rex, hasOpSize);
                }
            }
        }
        else {
            disasm_bool hasRexW = hasRex && (rex & 0x08);
            switch (opcode2) {
            case 0x20:
            case 0x21:
                handle_enc_rm_twobyte_cr_dr(inst, op1, op2, opcode2, reg, rm, rex);
                break;
            case 0x6E:
                if (hasRexW) {
                    inst->mnemonic = "movq"; inst->mnemonicLen = 4;
                }
                set_xmm_reg_operand(op1, inst->reg);
                if (mod == 3) {
                    set_gpr_operand_by_rexw(op2, inst->rm, hasRexW);
                }
                else {
                    set_mem_operand_by_rexw(op2, hasSIB, mod, inst->rm, inst->base, inst->index, inst->scale, displacement, dispLen, inst, segmentReg, hasRexW);
                }
                inst->operandCount = 2;
                break;
            case 0x7E:
                if (desc != NULL && desc->mnemonic != NULL) {
                    const char* m = desc->mnemonic;
                    if (m[0] == 'm' && m[1] == 'o' && m[2] == 'v' && m[3] == 'q' && m[4] == '\0') {
                        set_xmm_reg_operand(op1, inst->reg);
                        if (mod == 3) {
                            set_xmm_reg_operand(op2, inst->rm);
                        }
                        else {
                            set_memory_operand(hasSIB, mod, inst->rm, inst->base, inst->index, inst->scale, displacement, dispLen, inst, op2, segmentReg);
                            op2->size = DISASM_SIZE_QWORD;
                        }
                    }
                    else {
                        if (mod == 3) {
                            set_gpr_operand_by_rexw(op1, inst->rm, hasRexW);
                        }
                        else {
                            set_mem_operand_by_rexw(op1, hasSIB, mod, inst->rm, inst->base, inst->index, inst->scale, displacement, dispLen, inst, segmentReg, hasRexW);
                        }
                        set_xmm_reg_operand(op2, inst->reg);
                    }
                }
                else {
                    if (mod == 3) {
                        set_gpr_operand_by_rexw(op1, inst->rm, hasRexW);
                    }
                    else {
                        set_mem_operand_by_rexw(op1, hasSIB, mod, inst->rm, inst->base, inst->index, inst->scale, displacement, dispLen, inst, segmentReg, hasRexW);
                    }
                    set_xmm_reg_operand(op2, inst->reg);
                }
                inst->operandCount = 2;
                break;
            case 0x2A:
            case 0x2E:
            case 0x2F:
                set_xmm_reg_operand(op1, inst->reg);
                if (mod == 3) {
                    if (opcode2 == 0x2A) {
                        set_gpr_operand_by_rexw(op2, inst->rm, hasRexW);
                    }
                    else {
                        set_xmm_reg_operand(op2, inst->rm);
                    }
                }
                else {
                    set_memory_operand(hasSIB, mod, inst->rm, inst->base, inst->index, inst->scale, displacement, dispLen, inst, op2, segmentReg);
                    if (opcode2 == 0x2A) {
                        op2->size = hasRexW ? DISASM_SIZE_QWORD : DISASM_SIZE_DWORD;
                    }
                    else {
                        op2->size = (desc && (desc->attributes & DISASM_ATTR_SCALAR)) ? DISASM_SIZE_QWORD : DISASM_SIZE_DWORD;
                    }
                }
                inst->operandCount = 2;
                break;
            default:
                if (hasVex && opcode2 == 0x6F) {
                    handle_vex_2op(inst, op1, op2, reg, rm, mod, vexR, vexB, vexL, segmentReg, displacement, dispLen, hasSIB, sib, base, index, scale);
                }
                else if (hasVex &&
                    (opcode2 == 0x62 || opcode2 == 0x6A ||
                        opcode2 == 0x6C || opcode2 == 0x6D ||
                        opcode2 == 0xEF || opcode2 == 0xFE ||
                        opcode2 == 0xEB)) {
                    handle_vex_3op(inst, op1, op2, op3, reg, rm, mod, vexR, vexB, vexVvvv, vexL, segmentReg, displacement);
                }
                else {
                    handle_enc_rm_default_ex(inst, op1, op2, desc, opcode, opcode2, isTwoByte, mod, rm,
                        hasSIB, sib, base, index, scale, displacement, dispLen, segmentReg, hasRex, rex, hasOpSize);
                }
                break;
            }
        }
        break;

    case DISASM_ENC_MI:
        handle_enc_mi(inst, op1, op2, desc, opcode, mod, rm, hasSIB, sib, scale, index, base,
            displacement, dispLen, segmentReg, immediate, immLen, hasRex, rex, hasOpSize);
        break;

    case DISASM_ENC_MR:
        if (LIKELY(!isTwoByte && !isThreeByte)) {
            if (UNLIKELY(opcode == 0x8C)) {
                disasm_decode_status_t segStatus = handle_enc_mr_seg(
                    inst, op1, op2, reg, mod, rm, hasSIB, sib, scale, index, base,
                    displacement, dispLen, segmentReg, hasOpSize);
                if (segStatus != DISASM_DECODE_OK) {
                    return segStatus;
                }
            }
            else if (UNLIKELY(opcode == 0x87)) {
                handle_xchg_mr(inst, op1, op2, desc, mod, rm, hasSIB, sib, base, index, scale,
                    displacement, dispLen, segmentReg, hasRex, rex, hasOpSize);
            }
            else {
                handle_enc_mr_default(inst, op1, op2, desc, mod, rm, hasSIB, sib, scale, index, base,
                    displacement, dispLen, segmentReg, hasRex, rex, hasOpSize);
            }
        }
        else if (isTwoByte) {
            switch (opcode2) {
            case 0x20:
            case 0x21:
            case 0x22:
            case 0x23:
                handle_enc_mr_twobyte_cr_dr(inst, op1, op2, opcode2, reg, rm, rex);
                break;
            case 0x7F:
                if (hasVex) {
                    disasm_u8 rmCode = (rm & 0x07) | (vexB << 3);
                    disasm_u8 regCode = (reg & 0x07) | (vexR << 3);
                    set_vex_rm_operand(op1, rmCode, mod, segmentReg, displacement, vexL);
                    set_vex_reg_operand(op2, regCode, vexL);
                    inst->operandCount = 2;
                }
                else {
                    handle_enc_mr_default(inst, op1, op2, desc, mod, rm, hasSIB, sib, scale, index, base,
                        displacement, dispLen, segmentReg, hasRex, rex, hasOpSize);
                }
                break;
            default:
                handle_enc_mr_default(inst, op1, op2, desc, mod, rm, hasSIB, sib, scale, index, base,
                    displacement, dispLen, segmentReg, hasRex, rex, hasOpSize);
                break;
            }
        }
        else {
            handle_enc_mr_default(inst, op1, op2, desc, mod, rm, hasSIB, sib, scale, index, base,
                displacement, dispLen, segmentReg, hasRex, rex, hasOpSize);
        }
        break;

    case DISASM_ENC_RMI:
        if (LIKELY(!isTwoByte && !isThreeByte)) {
            handle_enc_rmi_default(inst, op1, op2, op3, desc, mod, rm, hasSIB, sib, scale, index, base,
                displacement, dispLen, segmentReg, immediate, immLen, hasRex, rex);
        }
        else if (isTwoByte) {
            switch (opcode2) {
            case 0x72:
                if (hasVex) {
                    handle_vex_shift_imm(inst, op1, op2, op3, reg, rm, vexB, vexVvvv, vexL, immediate, immLen);
                }
                else {
                    handle_enc_rmi_default(inst, op1, op2, op3, desc, mod, rm, hasSIB, sib, scale, index, base,
                        displacement, dispLen, segmentReg, immediate, immLen, hasRex, rex);
                }
                break;
            case 0xAC:
                handle_enc_rmi_shrd(inst, op1, op2, op3, desc, mod, rm, hasSIB, sib, scale, index, base,
                    displacement, dispLen, segmentReg, immediate, immLen, hasRex, rex);
                break;
            case 0xC5:
                handle_enc_rmi_pextrw(inst, op1, op2, op3, immediate, immLen, hasRex, rex);
                break;
            default:
                handle_enc_rmi_default(inst, op1, op2, op3, desc, mod, rm, hasSIB, sib, scale, index, base,
                    displacement, dispLen, segmentReg, immediate, immLen, hasRex, rex);
                break;
            }
        }
        else if (isThreeByte) {
            if (hasVex && opcode2 == 0x3A && (opcode3 == 0x18 || opcode3 == 0x46)) {
                handle_vex_insert_perm(inst, op1, op2, op3, op4, reg, rm, mod, vexR, vexB, vexVvvv, vexL,
                    opcode3, hasSIB, base, index, scale, displacement, dispLen, segmentReg, immediate, immLen);
            }
            else {
                handle_enc_rmi_default(inst, op1, op2, op3, desc, mod, rm, hasSIB, sib, scale, index, base,
                    displacement, dispLen, segmentReg, immediate, immLen, hasRex, rex);
            }
        }
        else {
            handle_enc_rmi_default(inst, op1, op2, op3, desc, mod, rm, hasSIB, sib, scale, index, base,
                displacement, dispLen, segmentReg, immediate, immLen, hasRex, rex);
        }
        break;

    case DISASM_ENC_MOFFS:
        {
            disasm_reg_t segReg = DISASM_REG_NONE;
            if (segment != 0) {
                segReg = segment_prefix_to_reg(segment);
            }
            handle_enc_moffs(inst, op1, op2, desc, opcode, displacement, segReg, hasRex, rex, hasOpSize);
        }
        break;

    default:
        break;
    }

    return DISASM_DECODE_OK;
}

/* ============================================================================
 * 操作码解析函数 / Opcode Parsing Function
 * ============================================================================ */

static __forceinline disasm_decode_status_t parse_opcode(
    disasm_decoder_ctx_t* ctx,
    disasm_inst_t* inst,
    disasm_u8 vexLen,
    disasm_u8 vexBytes1,
    disasm_u8 vexBytes2,
    disasm_u8 vexPP,
    disasm_u8 vexL,
    disasm_u8* out_opcode,
    disasm_u8* out_opcode2,
    disasm_u8* out_opcode3,
    disasm_bool* out_isTwoByte,
    disasm_bool* out_isThreeByte,
    const disasm_inst_desc_t** out_desc,
    disasm_inst_desc_t* out_descCopy,
    disasm_bool* out_isGroupInst
) {
    disasm_u8 byte;
    disasm_u8 mmmmm = 0;
    const vex_opcode2_entry_t* vex_entry = NULL;

    if (!read_u8(ctx, &byte)) {
        return DISASM_DECODE_INCOMPLETE;
    }
    *out_opcode = byte;

    if (inst->hasVex) {
        mmmmm = (vexLen == 3) ? (vexBytes1 & 0x1F) : 1;

        if (inst->hasEvex) {
            /* EVEX 指令解码 / EVEX instruction decoding */
            if (mmmmm == 1) {
                *out_isTwoByte = DISASM_TRUE;
                *out_opcode2 = byte;

                const evex_opcode2_entry_t* evex_entry = evex_0f_lookup[vexPP][byte];
                if (evex_entry != NULL) {
                    fill_evex_desc(out_descCopy, *out_opcode2, evex_entry->mnemonic,
                        evex_entry->mnemonicLen, evex_entry->encoding, evex_entry->opSize,
                        evex_entry->hasMask, evex_entry->hasZeroing);
                    *out_desc = out_descCopy;
                }
                else {
                    *out_isGroupInst = DISASM_TRUE;
                }
            }
            else {
                return DISASM_DECODE_INVALID_OPCODE;
            }
        }
        else if (mmmmm == 1) {
            *out_opcode = 0x0F;
            *out_isTwoByte = DISASM_TRUE;
            *out_opcode2 = byte;

            vex_entry = vex_0f_lookup[vexPP][byte];

            if (vex_entry != NULL) {
                fill_vex_desc_2byte(out_descCopy, *out_opcode2, vex_entry->mnemonic,
                    vex_entry->mnemonicLen, vex_entry->encoding, vex_entry->opSize,
                    vex_entry->encoding == DISASM_ENC_RMI);
                *out_desc = out_descCopy;
            }
            else {
                if (byte == 0x72 || byte == 0x73) {
                    *out_isGroupInst = DISASM_TRUE;
                }
                else {
                    *out_desc = disasm_lookup_opcode2(byte);
                }
            }

            if (byte == 0x77 && vexPP == 0 && *out_desc != NULL) {
                if (vexL) {
                    out_descCopy->mnemonic = "vzeroall";
                    out_descCopy->mnemonicLen = 8;
                }
                else {
                    out_descCopy->mnemonic = "vzeroupper";
                    out_descCopy->mnemonicLen = 10;
                }
            }
        }
        else if (mmmmm == 2) {
            *out_opcode = 0x0F;
            *out_isThreeByte = DISASM_TRUE;
            *out_opcode2 = 0x38;
            *out_opcode3 = byte;

            if (vexPP == 1) {
                const vex_opcode2_entry_t* vex_entry_38 = vex_66_0f38_lookup[byte];
                if (vex_entry_38 != NULL) {
                    fill_vex_desc_2byte(out_descCopy, *out_opcode2, vex_entry_38->mnemonic,
                        vex_entry_38->mnemonicLen,vex_entry_38->encoding, vex_entry_38->opSize,
                        vex_entry_38->encoding == DISASM_ENC_RMI);
                    *out_desc = out_descCopy;
                }
                else {
                    *out_isGroupInst = DISASM_TRUE;
                }
            }
            else {
                *out_isGroupInst = DISASM_TRUE;
            }
        }
        else if (mmmmm == 3) {
            *out_opcode = 0x0F;
            *out_isThreeByte = DISASM_TRUE;
            *out_opcode2 = 0x3A;
            *out_opcode3 = byte;

            if (vexPP == 1) {
                const vex_opcode2_entry_t* vex_entry_3a = vex_66_0f3a_lookup[byte];
                if (vex_entry_3a != NULL) {
                    fill_vex_desc_3byte(out_descCopy, *out_opcode2, vex_entry_3a->mnemonic,
                        vex_entry_3a->mnemonicLen, vex_entry_3a->encoding, vex_entry_3a->opSize, DISASM_SIZE_BYTE);
                    *out_desc = out_descCopy;
                }
                else {
                    *out_isGroupInst = DISASM_TRUE;
                }
            }
            else {
                *out_isGroupInst = DISASM_TRUE;
            }
        }
        else {
            return DISASM_DECODE_INVALID_OPCODE;
        }
        return DISASM_DECODE_OK;
    }
    else if (byte == 0x0F) {
        if (!read_u8(ctx, &byte)) {
            return DISASM_DECODE_INCOMPLETE;
        }
        *out_opcode2 = byte;

        if (byte == 0x38 || byte == 0x3A) {
            if (!read_u8(ctx, out_opcode3)) {
                return DISASM_DECODE_INCOMPLETE;
            }
            *out_isThreeByte = DISASM_TRUE;
            *out_isGroupInst = DISASM_TRUE;
        }
        else {
            *out_isTwoByte = DISASM_TRUE;
            *out_desc = disasm_lookup_opcode2(byte);
        }
    }
    else {
        *out_desc = disasm_lookup_opcode(byte);
    }

    if (*out_opcode == 0x90 && inst->hasRep && !inst->hasRepne) {
        static disasm_inst_desc_t pause_desc = {
            "pause", 5, DISASM_CAT_MISC, 0x90, 0, DISASM_ENC_NONE,
            DISASM_SIZE_UNSPECIFIED, DISASM_SIZE_UNSPECIFIED, DISASM_ATTR_NONE
        };
        *out_desc = &pause_desc;
        inst->hasRep = DISASM_FALSE;
    }

    return DISASM_DECODE_OK;
}

/* ============================================================================
 * 主解码函数 / Main Decode Function
 * ============================================================================ */

disasm_decode_status_t disasm_decode_Fast(
    disasm_decoder_ctx_t* ctx,
    disasm_inst_t* inst
) {
    disasm_u64 startOffset = ctx->offset;

    inst->operandCount = 0;
    inst->rex = 0;
    inst->segment = 0;

    /* ========== 前缀解析 / Prefix Parsing ========== */

    disasm_u8 prefixCount = 0;
    disasm_u8 legacyPrefixes[4] = {0};
    disasm_bool hasWait = DISASM_FALSE;
    disasm_bool hasVexPrefix = DISASM_FALSE;
    disasm_u8 vexLen = 0;
    //disasm_u8 vexBytes[3] = {0};
    disasm_u8 vexR = 0, vexX = 0, vexB = 0, vexW = 0, vexL = 0, vexPP = 0;
    
    //int srcP = 0;
    //if (ctx->buffer[0] == 0xF2 &&
    //    ctx->buffer[1] == 0x48 )
    //{

    //    srcP++;


    //}


    disasm_decode_status_t prefixStatus = parse_prefixes_fast(
        ctx,
        inst,
        &prefixCount,
        legacyPrefixes,
        &hasWait,
        &hasVexPrefix,
        &vexLen,
        &vexR,
        &vexX,
        &vexB,
        &vexW,
        &vexL,
        &vexPP
    );
    if (UNLIKELY(prefixStatus != DISASM_DECODE_OK)) {
        return prefixStatus;
    }

    //disasm_u8 vexBytes0 = vexBytes[0];
    //disasm_u8 vexBytes1 = vexBytes[1];
    //disasm_u8 vexBytes2 = vexBytes[2];

    //if (ctx->hasVex) {
    //    ctx->vex[0] = vexBytes[0];
    //    ctx->vex[1] = vexBytes[1];
    //    ctx->vex[2] = vexBytes[2];
    //}

    ///* ========== 操作码相关局部变量 / Opcode-related local variables ========== */
    ///* hasModRM 和 modRM 在 Layer 2 可能被设置（0F 01 特殊指令）*/

    disasm_bool hasModRM = DISASM_FALSE;
    disasm_u8 modRM = 0;
    disasm_u8 immLen = 0;
    disasm_s64 immediate = 0;
    disasm_u8 length = 0;




    /* ========== Layer 2: 操作码解析 / Opcode Parsing ========== */

    disasm_u8 opcode = 0;
    disasm_u8 opcode2 = 0;
    disasm_u8 opcode3 = 0;
    disasm_bool isTwoByte = DISASM_FALSE;
    disasm_bool isThreeByte = DISASM_FALSE;
    const disasm_inst_desc_t* desc = NULL;
    disasm_inst_desc_t descCopy;
    disasm_bool isGroupInst = DISASM_FALSE;

    disasm_decode_status_t opcodeStatus = parse_opcode(ctx, inst, vexLen, inst->vex[1], inst->vex[2], vexPP, vexL,
        &opcode, &opcode2, &opcode3, &isTwoByte, &isThreeByte, &desc, &descCopy, &isGroupInst);
    if (UNLIKELY(opcodeStatus != DISASM_DECODE_OK)) {
        return opcodeStatus;
    }

    // VEX.W 位处理：将 ps 后缀改为 pd（双精度版本）
    // VEX.W bit handling: change ps suffix to pd (double precision version)
    if (inst->hasVex && vexW && desc != NULL && desc->mnemonic != NULL) {
        disasm_u8 len = desc->mnemonicLen;
        if (len >= 2 && desc->mnemonic[len-2] == 'p' && desc->mnemonic[len-1] == 's') {
            static char vex_w_mnemonic[32];
            memcpy(vex_w_mnemonic, desc->mnemonic, len);
            vex_w_mnemonic[len-1] = 'd';
            vex_w_mnemonic[len] = '\0';
            descCopy.mnemonic = vex_w_mnemonic;
            descCopy.mnemonicLen = len;
            desc = &descCopy;
        }
    }

    // 保存原始的前缀标志，用于后续处理
    const disasm_bool original_hasRepne = inst->hasRepne;
    const disasm_bool original_hasRep = inst->hasRep;
    const disasm_bool original_hasOpSize = inst->hasOpSize;

    /* 使用查找表处理特殊情况 / Use lookup table for special cases */
    if (isTwoByte) {
        disasm_bool already_handled = DISASM_FALSE;
        special_opcode2_handler_t handler = special_opcode2_table[opcode2];
        if (handler != NULL) {
            const disasm_inst_desc_t* special_desc = handler(inst->hasRepne, inst->hasRep, inst->hasOpSize);
            if (special_desc != NULL) {
                desc = special_desc;
                already_handled = DISASM_TRUE;
            }
        }

        /* 特殊处理: 0F 16 = movhps (mod!=3) 或 movlhps (mod=3) */
        if (opcode2 == 0x16 && !inst->hasOpSize) {
            desc = NULL;
        }

        /* 使用查找表处理前缀-操作码组合 / Use lookup table for prefix-opcode combinations */
        if (!already_handled) {
            const prefix_opcode_desc_t* prefix_desc = NULL;
            if (inst->hasRepne) {
                prefix_desc = f2_opcode2_table[opcode2];
            }
            else if (inst->hasRep) {
                prefix_desc = f3_opcode2_table[opcode2];
            }
            else if (inst->hasOpSize) {
                prefix_desc = f066_opcode2_table[opcode2];
            }

            if (prefix_desc != NULL && prefix_desc->mnemonic != NULL) {
                descCopy.mnemonic = prefix_desc->mnemonic;
                descCopy.mnemonicLen = prefix_desc->mnemonicLen;
                descCopy.category = DISASM_CAT_MISC;
                descCopy.opcode = 0x0F;
                descCopy.opcode2 = opcode2;
                descCopy.encoding = prefix_desc->encoding;
                descCopy.opSize = prefix_desc->opSize;
                descCopy.immSize = (inst->hasRep && opcode2 == 0x7E) ? DISASM_SIZE_QWORD : DISASM_SIZE_UNSPECIFIED;
                descCopy.attributes = inst->hasRepne ? DISASM_ATTR_SCALAR : DISASM_ATTR_NONE;
                desc = &descCopy;

                if (prefix_desc->clearPrefix) {
                    if (inst->hasRepne) inst->hasRepne = DISASM_FALSE;
                    else if (inst->hasRep) inst->hasRep = DISASM_FALSE;
                    else if (inst->hasOpSize) inst->hasOpSize = DISASM_FALSE;
                }
            }
        }

        /* 检查特殊情况：0F 01 的特殊指令 */
        if (opcode2 == 0x01 && ctx->offset < ctx->bufferSize) {
            disasm_u8 next_byte = ctx->buffer[ctx->offset];
            const of01_entry_t* entry = NULL;

            /* F3 0F 01 CET影子栈指令 / F3 0F 01 CET Shadow Stack instructions */
            if (inst->hasRep) {
                entry = &f3_of01_special_table[next_byte];
                /* F3 0F 01 /5 = rstorssp (ModRM reg=5) */
                if (entry->mnemonic == NULL && (next_byte >> 3 & 0x07) == 5 && (next_byte >> 6) != 3) {
                    static disasm_inst_desc_t rstorssp_desc = {
                        "rstorssp", 8, DISASM_CAT_MISC, 0x0F, 0x01, DISASM_ENC_M,
                        DISASM_SIZE_QWORD, DISASM_SIZE_UNSPECIFIED, DISASM_ATTR_NONE
                    };
                    desc = &rstorssp_desc;
                    read_u8(ctx, &next_byte);
                    modRM = next_byte;
                    hasModRM = DISASM_TRUE;
                    inst->hasRep = DISASM_FALSE;
                    already_handled = DISASM_TRUE;
                }
                /* F3 0F 01 /6 = clrssbsy (ModRM reg=6) */
                else if (entry->mnemonic == NULL && (next_byte >> 3 & 0x07) == 6 && (next_byte >> 6) != 3) {
                    static disasm_inst_desc_t clrssbsy_desc = {
                        "clrssbsy", 8, DISASM_CAT_MISC, 0x0F, 0x01, DISASM_ENC_M,
                        DISASM_SIZE_QWORD, DISASM_SIZE_UNSPECIFIED, DISASM_ATTR_NONE
                    };
                    desc = &clrssbsy_desc;
                    read_u8(ctx, &next_byte);
                    modRM = next_byte;
                    hasModRM = DISASM_TRUE;
                    inst->hasRep = DISASM_FALSE;
                    already_handled = DISASM_TRUE;
                }
            }
            else {
                entry = &of01_special_table[next_byte];
            }

            if (entry != NULL && entry->mnemonic != NULL) {
                static  disasm_inst_desc_t of01_desc = {
                    NULL, 0, DISASM_CAT_MISC, 0x0F, 0x01, DISASM_ENC_NONE,
                    DISASM_SIZE_UNSPECIFIED, DISASM_SIZE_UNSPECIFIED, DISASM_ATTR_NONE
                };
                of01_desc.mnemonic = entry->mnemonic;
                of01_desc.mnemonicLen = entry->mnemonicLen;
                of01_desc.encoding = entry->encoding;
                desc = &of01_desc;

                read_u8(ctx, &next_byte);
                modRM = next_byte;
                hasModRM = DISASM_TRUE;
                if (inst->hasRep) inst->hasRep = DISASM_FALSE;
            }
        }

        /* F3 0F 1E ENDBR/RDSSP 指令 / F3 0F 1E ENDBR/RDSSP instructions */
        if (opcode2 == 0x1E && inst->hasRep && ctx->offset < ctx->bufferSize) {
            disasm_u8 next_byte = ctx->buffer[ctx->offset];
            if (next_byte == 0xFA) {
                static disasm_inst_desc_t endbr64_desc = {
                    "endbr64", 7, DISASM_CAT_MISC, 0x0F, 0x1E, DISASM_ENC_NONE,
                    DISASM_SIZE_UNSPECIFIED, DISASM_SIZE_UNSPECIFIED, DISASM_ATTR_NONE
                };
                desc = &endbr64_desc;
                read_u8(ctx, &next_byte);
                modRM = next_byte;
                hasModRM = DISASM_TRUE;
                inst->hasRep = DISASM_FALSE;
                already_handled = DISASM_TRUE;
            }
            else if (next_byte == 0xFB) {
                static disasm_inst_desc_t endbr32_desc = {
                    "endbr32", 7, DISASM_CAT_MISC, 0x0F, 0x1E, DISASM_ENC_NONE,
                    DISASM_SIZE_UNSPECIFIED, DISASM_SIZE_UNSPECIFIED, DISASM_ATTR_NONE
                };
                desc = &endbr32_desc;
                read_u8(ctx, &next_byte);
                modRM = next_byte;
                hasModRM = DISASM_TRUE;
                inst->hasRep = DISASM_FALSE;
                already_handled = DISASM_TRUE;
            }
            /* F3 0F 1E /1 (mod=11) = rdsspd/rdsspq (ModRM reg=1, mod=11) */
            else if (((next_byte >> 3 & 0x07) == 1) && ((next_byte >> 6) == 3)) {
                if (inst->hasRex && (inst->rex & 0x08)) {
                    static disasm_inst_desc_t rdsspq_desc = {
                        "rdsspq", 6, DISASM_CAT_MISC, 0x0F, 0x1E, DISASM_ENC_M,
                        DISASM_SIZE_QWORD, DISASM_SIZE_UNSPECIFIED, DISASM_ATTR_NONE
                    };
                    desc = &rdsspq_desc;
                }
                else {
                    static disasm_inst_desc_t rdsspd_desc = {
                        "rdsspd", 6, DISASM_CAT_MISC, 0x0F, 0x1E, DISASM_ENC_M,
                        DISASM_SIZE_DWORD, DISASM_SIZE_UNSPECIFIED, DISASM_ATTR_NONE
                    };
                    desc = &rdsspd_desc;
                }
                read_u8(ctx, &next_byte);
                modRM = next_byte;
                hasModRM = DISASM_TRUE;
                inst->hasRep = DISASM_FALSE;
                already_handled = DISASM_TRUE;
            }
        }
    }
    else if (!inst->hasVex && !isThreeByte) {
        special_opcode_handler_t handler = special_opcode_table[opcode];
        if (handler != NULL) {
            const disasm_inst_desc_t* special_desc = handler(inst->hasRex, inst->rex);
            if (special_desc != NULL) {
                desc = special_desc;
            }
        }

        /* 单字节操作码特殊处理 / Single-byte opcode special handling */
        if (opcode == 0xAA) {
            static disasm_inst_desc_t stosb_desc = {
                "stosb", 5, DISASM_CAT_DATA_TRANSFER, 0xAA, 0, DISASM_ENC_NONE,
                DISASM_SIZE_BYTE, DISASM_SIZE_UNSPECIFIED, DISASM_ATTR_NONE
            };
            desc = &stosb_desc;
        }
        else if (opcode == 0xAD && inst->hasRex && (inst->rex & 0x08)) {
            static disasm_inst_desc_t lodsq_desc = {
                "lodsq", 5, DISASM_CAT_DATA_TRANSFER, 0xAD, 0, DISASM_ENC_NONE,
                DISASM_SIZE_QWORD, DISASM_SIZE_UNSPECIFIED, DISASM_ATTR_NONE
            };
            desc = &lodsq_desc;
        }
        else if (opcode == 0xAB) {
            if (inst->hasRex && (inst->rex & 0x08)) {
                static disasm_inst_desc_t stosq_desc = {
                    "stosq", 5, DISASM_CAT_DATA_TRANSFER, 0xAB, 0, DISASM_ENC_NONE,
                    DISASM_SIZE_QWORD, DISASM_SIZE_UNSPECIFIED, DISASM_ATTR_NONE
                };
                desc = &stosq_desc;
            }
            else if (inst->hasOpSize) {
                static disasm_inst_desc_t stosw_desc = {
                    "stosw", 5, DISASM_CAT_DATA_TRANSFER, 0xAB, 0, DISASM_ENC_NONE,
                    DISASM_SIZE_WORD, DISASM_SIZE_UNSPECIFIED, DISASM_ATTR_NONE
                };
                desc = &stosw_desc;
            }
            else {
                static disasm_inst_desc_t stosd_desc = {
                    "stosd", 5, DISASM_CAT_DATA_TRANSFER, 0xAB, 0, DISASM_ENC_NONE,
                    DISASM_SIZE_DWORD, DISASM_SIZE_UNSPECIFIED, DISASM_ATTR_NONE
                };
                desc = &stosd_desc;
            }
        }
    }

    /* 检查是否为分组指令 / Check if group instruction */
    if (desc == NULL || desc->mnemonic == NULL) {
        isGroupInst = DISASM_TRUE;
        desc = NULL;
    }
    else {
        isGroupInst = DISASM_FALSE;
    }

















    /* ========== Layer 3: 操作数结构解析 / Operand Structure Parsing ========== */

    disasm_u8 byte;
    disasm_bool needModRM = DISASM_FALSE;
    disasm_bool hasSIB = DISASM_FALSE;
    disasm_u8 dispLen = 0;


    disasm_u8 mod = 0, reg = 0, rm = 0;
    disasm_u8 sib = 0, scale = 1, index = 0, base = 0;
    disasm_s64 displacement = 0;

    /* ModRM/SIB 相关变量 - 仅在需要时初始化 / ModRM/SIB variables - initialized only when needed */
    /* 注意: hasModRM 和 modRM 已在前面定义，可能被 Layer 2 设置 */

    /* 3.1 判断是否需要 ModR/M / Determine if ModR/M is needed */
    /* 优化: 优先检查确定需要ModR/M的情况，减少分支 / Optimized: check definite cases first */

    if (isGroupInst || (inst->hasVex && isThreeByte)) {
        /* 分组指令和三字节VEX指令一定需要ModR/M / Group and 3-byte VEX always need ModR/M */
        needModRM = DISASM_TRUE;
    }
    else if (desc != NULL) {
        /* 使用描述符中的编码信息 / Use descriptor encoding info */
        needModRM = encoding_needs_modrm(desc->encoding);
    }
    else if (inst->hasVex || isTwoByte) {
        /* VEX两字节指令或普通两字节指令：查表确定 / VEX 2-byte or normal 2-byte: check table */
        needModRM = opcode_needs_modrm(opcode2, DISASM_TRUE);
    }

    // 3.2 解析 ModR/M 和 SIB / Parse ModR/M and SIB
    // ModRM/SIB 变量 - 仅在需要时定义和初始化

    if (needModRM || hasModRM) {

        if (needModRM && !hasModRM) {
            disasm_decode_status_t modrmStatus = parse_modrm_sib_fast(
                ctx, needModRM,
                &hasModRM, &modRM, &mod, &reg, &rm,
                &hasSIB, &sib, &scale, &index, &base
            );
            if (UNLIKELY(modrmStatus != DISASM_DECODE_OK)) {
                return modrmStatus;
            }
        }
        else {
            // hasModRM 已在 Layer 2 设置，解析 mod/reg/rm
            mod = (modRM >> 6) & 0x03;
            reg = (modRM >> 3) & 0x07;
            rm = modRM & 0x07;
            
            if (mod != 3 && rm == 4) {
                // 需要 SIB / Need SIB
                if (!read_u8(ctx, &byte)) {
                    return DISASM_DECODE_INCOMPLETE;
                }
                sib = byte;
                scale = 1 << ((byte >> 6) & 0x03);
                index = (byte >> 3) & 0x07;
                base = byte & 0x07;
                hasSIB = DISASM_TRUE;
            }
        }

        // 如果是分组指令，解析真实描述符
        if (isGroupInst && hasModRM) {
            const disasm_inst_desc_t* found = NULL;
            if (isThreeByte) {
                found = disasm_lookup_opcode3_modrm(opcode2, opcode3, modRM, &descCopy);
            }
            else if (isTwoByte) {
                found = disasm_lookup_opcode2_modrm(opcode2, modRM, &descCopy);
            }
            else {
                found = disasm_lookup_modrm(opcode, modRM);
            }

            if (found != NULL) {
                desc = found;
                isGroupInst = DISASM_FALSE;

                // 特殊处理: VEX 0F 72/73 Group 指令
                if (inst->hasVex && isTwoByte &&
                    (opcode2 == 0x72 || opcode2 == 0x73)) {
                    static char vex_mnemonic[16];
                    const char* base_mnemonic = descCopy.mnemonic;
                    if (base_mnemonic && base_mnemonic[0] != 'v') {
                        vex_mnemonic[0] = 'v';
                        disasm_u8 i = 0;
                        while (base_mnemonic[i] && i < 14) {
                            vex_mnemonic[i + 1] = base_mnemonic[i];
                            i++;
                        }
                        vex_mnemonic[i + 1] = '\0';
                        descCopy.mnemonic = vex_mnemonic;
                        descCopy.mnemonicLen = (disasm_u8)(i + 1);
                    }
                    descCopy.opSize = vexL ? DISASM_SIZE_YMM : DISASM_SIZE_XMM;
                    descCopy.encoding = DISASM_ENC_RMI;
                }

                // 特殊处理: 两字节操作码
                if (isTwoByte) {
                    switch (opcode2) {
                    case 0x16:
                        if (mod == 3) {
                            descCopy.mnemonic = "movlhps";
                            descCopy.mnemonicLen = 7;
                            descCopy.encoding = DISASM_ENC_RM;
                            descCopy.opSize = DISASM_SIZE_XMM;
                            desc = &descCopy;
                        }
                        break;
                    case 0x2A:
                        if (original_hasRepne) {
                            descCopy.mnemonic = "cvtsi2sd";
                            descCopy.mnemonicLen = 9;
                            descCopy.encoding = DISASM_ENC_RM;
                            descCopy.opSize = DISASM_SIZE_XMM;
                            descCopy.attributes = DISASM_ATTR_SCALAR;
                            desc = &descCopy;
                        }
                        else if (original_hasRep) {
                            descCopy.mnemonic = "cvtsi2ss";
                            descCopy.mnemonicLen = 9;
                            descCopy.encoding = DISASM_ENC_RM;
                            descCopy.opSize = DISASM_SIZE_XMM;
                            desc = &descCopy;
                        }
                        break;
                    case 0x2E:
                        if (original_hasOpSize) {
                            descCopy.mnemonic = "ucomisd";
                            descCopy.mnemonicLen = 7;
                            descCopy.opSize = DISASM_SIZE_XMM;
                            descCopy.attributes = DISASM_ATTR_SCALAR;
                            desc = &descCopy;
                        }
                        break;
                    case 0x2F:
                        if (original_hasOpSize) {
                            descCopy.mnemonic = "comisd";
                            descCopy.mnemonicLen = 6;
                            descCopy.opSize = DISASM_SIZE_XMM;
                            descCopy.attributes = DISASM_ATTR_SCALAR;
                            desc = &descCopy;
                        }
                        break;
                    case 0x7E:
                        if (!inst->hasOpSize && !inst->hasRepne) {
                            descCopy.mnemonic = "movq";
                            descCopy.mnemonicLen = 4;
                            descCopy.encoding = DISASM_ENC_RM;
                            descCopy.opSize = DISASM_SIZE_XMM;
                            descCopy.immSize = DISASM_SIZE_QWORD;
                            desc = &descCopy;
                        }
                        break;
                    case 0xAE:
                        if (inst->hasOpSize) {
                            reg = (modRM >> 3) & 0x07;
                            if (reg == 6) {
                                descCopy.mnemonic = "clwb";
                                descCopy.mnemonicLen = 4;
                                desc = &descCopy;
                            }
                            else if (reg == 7) {
                                descCopy.mnemonic = "clflushopt";
                                descCopy.mnemonicLen = 10;
                                desc = &descCopy;
                            }
                        }
                        else if (original_hasRep) {
                            reg = (modRM >> 3) & 0x07;
                            if (reg == 5) {
                                if (inst->hasRex && (inst->rex & 0x08)) {
                                    descCopy.mnemonic = "incsspq";
                                    descCopy.mnemonicLen = 7;
                                    descCopy.opSize = DISASM_SIZE_QWORD;
                                }
                                else {
                                    descCopy.mnemonic = "incsspd";
                                    descCopy.mnemonicLen = 7;
                                    descCopy.opSize = DISASM_SIZE_DWORD;
                                }
                                descCopy.encoding = DISASM_ENC_M;
                                desc = &descCopy;
                                inst->hasRep = DISASM_FALSE;
                            }
                            else if (reg == 7) {
                                descCopy.mnemonic = "rdpid";
                                descCopy.mnemonicLen = 5;
                                descCopy.encoding = DISASM_ENC_M;
                                descCopy.opSize = DISASM_SIZE_QWORD;
                                desc = &descCopy;
                                inst->hasRep = DISASM_FALSE;
                            }
                        }
                        break;
                    case 0xC7:
                        reg = (modRM >> 3) & 0x07;
                        if (mod == 3 && reg == 7 && original_hasRep) {
                            descCopy.mnemonic = "rdpid";
                            descCopy.mnemonicLen = 5;
                            descCopy.encoding = DISASM_ENC_M;
                            descCopy.opSize = DISASM_SIZE_QWORD;
                            desc = &descCopy;
                            inst->hasRep = DISASM_FALSE;
                        }
                        else if (reg == 1 && mod != 3 && inst->hasRex && (inst->rex & 0x08)) {
                            descCopy.mnemonic = "cmpxchg16b";
                            descCopy.mnemonicLen = 10;
                            desc = &descCopy;
                        }
                        break;
                    }
                }
                else if (isThreeByte && opcode2 == 0x38 && opcode3 == 0xF5 && inst->hasOpSize) {
                    if (inst->hasRex && (inst->rex & 0x08)) {
                        descCopy.mnemonic = "wrussq";
                        descCopy.mnemonicLen = 6;
                        descCopy.encoding = DISASM_ENC_MR;
                        descCopy.opSize = DISASM_SIZE_QWORD;
                    }
                    else {
                        descCopy.mnemonic = "wrussd";
                        descCopy.mnemonicLen = 6;
                        descCopy.encoding = DISASM_ENC_MR;
                        descCopy.opSize = DISASM_SIZE_DWORD;
                    }
                    desc = &descCopy;
                    inst->hasOpSize = DISASM_FALSE;
                }
                else if (isThreeByte && opcode2 == 0x38 && opcode3 == 0xF6) {
                    if (inst->hasRex && (inst->rex & 0x08)) {
                        descCopy.mnemonic = "wrssq";
                        descCopy.mnemonicLen = 5;
                        descCopy.encoding = DISASM_ENC_MR;
                        descCopy.opSize = DISASM_SIZE_QWORD;
                    }
                    else {
                        descCopy.mnemonic = "wrssd";
                        descCopy.mnemonicLen = 5;
                        descCopy.encoding = DISASM_ENC_MR;
                        descCopy.opSize = DISASM_SIZE_DWORD;
                    }
                    desc = &descCopy;
                }
            }
            else {
                // 特殊处理: REX.W前缀 + cmpxchg8b = cmpxchg16b
                 // 0F C7 /1 = cmpxchg8b/cmpxchg16b
                // 必须在分组指令解析之后执行，因为分组指令解析会覆盖 desc
                if (isTwoByte && hasModRM && inst->hasRex && (inst->rex & 0x08) &&
                    opcode2 == 0xC7 && reg == 1 && mod != 3) {
                    static disasm_inst_desc_t cmpxchg16b_desc = {
                        "cmpxchg16b", 10, DISASM_CAT_MISC, 0x0F, 0xC7, DISASM_ENC_M,
                        DISASM_SIZE_UNSPECIFIED, DISASM_SIZE_UNSPECIFIED, DISASM_ATTR_NONE
                    };
                    desc = &cmpxchg16b_desc;
                }
                else
                {
                    return DISASM_DECODE_INVALID_OPCODE;
                }

                
            }
        }


        // 清除前缀标志，确保不会影响其他代码
        if (isTwoByte && opcode2 == 0x2A) {
            if (original_hasRepne) inst->hasRepne = DISASM_FALSE;
            else if (original_hasRep) inst->hasRep = DISASM_FALSE;
        }
        else if (isTwoByte && (opcode2 == 0x2E || opcode2 == 0x2F)) {
            if (original_hasOpSize) inst->hasOpSize = DISASM_FALSE;
        }

        // 3.4 解析位移
        // 只有需要ModR/M的指令才有位移
        if (needModRM) {
            dispLen = calc_disp_len(mod, rm, hasSIB, base);
            if (dispLen > 0) {
                if (!has_bytes(ctx, dispLen)) {
                    return DISASM_DECODE_INCOMPLETE;
                }

                switch (dispLen) {
                case 1:
                    read_u8(ctx, &byte);
                    displacement = (disasm_s8)byte;
                    break;
                case 4: {
                    disasm_u32 disp32;
                    if (!read_u32(ctx, &disp32)) {
                        return DISASM_DECODE_INCOMPLETE;
                    }
                    displacement = (disasm_s32)disp32;
                    break;
                }
                case 8:
                    if (!read_u64(ctx, (disasm_u64*)&displacement)) {
                        return DISASM_DECODE_INCOMPLETE;
                    }
                    break;
                }
            }
        }

    }

    // 3.5 解析立即数或MOFFS地址
    // 注意：立即数解析不依赖 ModRM，必须在条件块外

    if (desc != NULL) {
        disasm_bool hasRexW = (inst->hasRex && (inst->rex & 0x08)) ? DISASM_TRUE : DISASM_FALSE;

        if (desc->encoding == DISASM_ENC_MOFFS) {
            if (!has_bytes(ctx, 8)) {
                return DISASM_DECODE_INCOMPLETE;
            }
            if (!read_u64(ctx, (disasm_u64*)&displacement)) {
                return DISASM_DECODE_INCOMPLETE;
            }
            dispLen = 8;
        }
        else {
            disasm_u8 opcodeForImm;
            if (inst->hasVex) {
                opcodeForImm = isThreeByte ? opcode3 : opcode2;
            }
            else {
                opcodeForImm = opcode;
            }
            immLen = calc_imm_len(desc->immSize, desc->encoding,
                opcodeForImm, inst->hasOpSize, hasRexW);

            if (immLen > 0) {
                if (!has_bytes(ctx, immLen)) {
                    return DISASM_DECODE_INCOMPLETE;
                }

                switch (immLen) {
                case 1:
                    read_u8(ctx, &byte);
                    immediate = byte;
                    break;
                case 2: {
                    disasm_u16 imm16;
                    if (!read_u16(ctx, &imm16)) {
                        return DISASM_DECODE_INCOMPLETE;
                    }
                    immediate = imm16;
                    break;
                }
                case 4: {
                    disasm_u32 imm32;
                    if (!read_u32(ctx, &imm32)) {
                        return DISASM_DECODE_INCOMPLETE;
                    }
                    immediate = imm32;
                    break;
                }
                case 8:
                    if (!read_u64(ctx, (disasm_u64*)&immediate)) {
                        return DISASM_DECODE_INCOMPLETE;
                    }
                    break;
                }
            }
        }
    }

    // 3.5b 处理VEX指令的立即数
    // VEX指令的立即数处理独立于描述符
    // 注意：如果3.5a已经读取了立即数，这里不再读取
    if (inst->hasVex && immLen == 0) {
        // 某些VEX指令有立即数
        disasm_u8 vexImmLen = 0;
        // VEX指令的操作码存储在opcode2中
        disasm_u8 vexOpcode = isThreeByte ? opcode3 : opcode2;

        switch (vexOpcode) {
        case 0x18: // VINSERTF128 (0F 3A) - 1 byte immediate; vbroadcastss (0F 38) - no immediate
            if (isThreeByte && opcode2 == 0x3A) {
                vexImmLen = 1;
            }
            break;
        case 0x46: // VPERM2I128 - 1 byte immediate
        case 0x44: // VPCLMULQDQ - 1 byte immediate
        case 0x70: // VPSHUFD - 1 byte immediate
            vexImmLen = 1;
            break;
        case 0x73: // VPSRLQ/VPSLLQ等 - 1 byte immediate
            if (hasModRM) {
                reg = (modRM >> 3) & 0x07;
                if (reg == 2 || reg == 6 || reg == 7) {
                    vexImmLen = 1;
                }
            }
            break;
        default:
            break;
        }

        if (vexImmLen > 0) {
            if (!has_bytes(ctx, vexImmLen)) {
                return DISASM_DECODE_INCOMPLETE;
            }
            read_u8(ctx, &byte);
            immediate = byte;
            immLen = vexImmLen;
        }
    }






    

    /* 计算操作码长度 / Calculate opcode length */
    /* 3.6 计算总长度 / Calculate total length */

    disasm_u8 opcodeLen;
    if (inst->hasVex) {
        /* VEX指令: 操作码就是VEX后的那个字节 / VEX: opcode is the byte after VEX */
        opcodeLen = 1;
    }
    else if (isThreeByte) {
        opcodeLen = 3;  /* 0F 38 xx 或 0F 3A xx */
    }
    else if (isTwoByte) {
        opcodeLen = 2;  /* 0F xx */
    }
    else {
        opcodeLen = 1;  /* xx */
    }

    length = prefixCount +
        opcodeLen +
        (hasModRM ? 1 : 0) +
        (hasSIB ? 1 : 0) +
        dispLen +
        immLen;


    /* ========== Layer 4: 语义解析 / Semantic Parsing ========== */

    disasm_u64 totalLen = length;
    if (totalLen > 15) totalLen = 15;
    
    inst->length = (disasm_u8)totalLen;
    inst->displacement = displacement;
    inst->dispSize = dispLen;
    inst->immediate = immediate;
    inst->immSize = immLen;

    startOffset = ctx->offset - totalLen;

    /* 仅在需要时复制原始字节 / Copy raw bytes only if requested */
    if (inst->copyBytes) {
        memcpy(inst->bytes, ctx->buffer + startOffset, totalLen);
    }

    /* 设置基本字段 / Set basic fields */
    inst->opcode = opcode;
    inst->opcode2 = opcode2;
    inst->address = ctx->baseAddress + startOffset;

    /* 设置 ModR/M 相关字段（仅当有 ModR/M 时）/ Set ModR/M fields only if present */
    if (hasModRM) {
        inst->hasModRM = 1;
        inst->modRM = modRM;
        inst->mod = mod;
        inst->reg = reg;
        inst->rm = rm;
    }

    /* 设置 SIB 相关字段（仅当有 SIB 时）/ Set SIB fields only if present */
    if (hasSIB) {
        inst->hasSIB = 1;
        inst->sib = sib;
        inst->scale = scale;
        inst->index = index;
        inst->base = base;
    }



    /* 应用 REX 扩展（仅当有 REX 且有 ModRM/SIB 时）/ Apply REX extension only when needed */
    if (inst->hasRex && (hasModRM || hasSIB)) {
        apply_rex_extension_ex(inst, inst->hasRex, inst->rex, hasModRM, reg, rm, hasSIB, index, base);
    }

    /* 设置前缀标志 / Set prefix flags */
    inst->hasLock = inst->hasLock;
    inst->hasRep = inst->hasRep;
    inst->hasRepne = inst->hasRepne;

    /* 设置描述符信息 / Set descriptor info */

    if (desc != NULL) {
        inst->mnemonic = desc->mnemonic;
        inst->mnemonicLen = desc->mnemonicLen;
        inst->immSize = (disasm_u8)desc->immSize;

        /* 设置操作数大小 / Set operand size */
        /* 使用有效操作数大小（考虑66前缀和REX.W前缀） */
        /* Use effective operand size (considering 66 prefix and REX.W prefix) */
        disasm_mem_size_t effOpSize = get_effective_op_size(desc, inst->hasRex, inst->rex, inst->hasOpSize);
        inst->opSize = (disasm_u8)effOpSize;

        /* 特殊处理: 9B前缀将fn*指令变为f*指令（等待版本） */
        /* Special handling: 9B prefix converts fn* instructions to f* (wait versions) */
        if (hasWait && inst->mnemonic != NULL) {
            const char* mnem = inst->mnemonic;
            disasm_u8 len = inst->mnemonicLen;
            if (len >= 4 && mnem[0] == 'f' && mnem[1] == 'n') {
                switch (mnem[2]) {
                    case 's':
                        if (mnem[3] == 't') {
                            static char wait_mnemonic[16];
                            wait_mnemonic[0] = 'f';
                            if (len > 2) {
                                memcpy(wait_mnemonic + 1, mnem + 2, len - 2);
                            }
                            wait_mnemonic[len - 1] = '\0';
                            inst->mnemonic = wait_mnemonic;
                            inst->mnemonicLen = (disasm_u8)(len - 1);
                        }
                        else if (len >= 6 && mnem[3] == 'a' && mnem[4] == 'v' && mnem[5] == 'e') {
                            inst->mnemonic = "fsave"; inst->mnemonicLen = 5;
                        }
                        break;
                    case 'c':
                        if (len >= 6 && mnem[3] == 'l' && mnem[4] == 'e' && mnem[5] == 'x') {
                            inst->mnemonic = "fclex"; inst->mnemonicLen = 5;
                        }
                        break;
                    case 'i':
                        if (len >= 6 && mnem[3] == 'n' && mnem[4] == 'i' && mnem[5] == 't') {
                            inst->mnemonic = "finit"; inst->mnemonicLen = 5;
                        }
                        break;
                    case 'r':
                        if (len >= 7 && mnem[3] == 's' && mnem[4] == 't' && mnem[5] == 'o' && mnem[6] == 'r') {
                            inst->mnemonic = "frstor"; inst->mnemonicLen = 6;
                        }
                        break;
                }
            }
        }

        /* 特殊处理: 特定 opcode 的助记符选择 */
        /* Special handling: mnemonic selection for specific opcodes */
        if (!isTwoByte) {
            switch (opcode) {
            case 0x98:
                /* 0x98: cwde/cdqe 根据REX.W前缀选择 */
                /* 0x98: cwde/cdqe based on REX.W prefix */
                inst->mnemonic = (inst->hasRex && (inst->rex & 0x08)) ? "cdqe" : "cwde";
                inst->mnemonicLen = (inst->hasRex && (inst->rex & 0x08)) ? 4 : 4;
                break;
            case 0x9C:
                /* 0x9C: 在64位模式下使用 pushfq */
                /* 0x9C: use pushfq in 64-bit mode */
                inst->mnemonic = "pushfq"; inst->mnemonicLen = 6;
                break;
            case 0x9D:
                /* 0x9D: 在64位模式下使用 popfq */
                /* 0x9D: use popfq in 64-bit mode */
                inst->mnemonic = "popfq"; inst->mnemonicLen = 5;
                break;
            default:
                break;
            }
        }
        else if (opcode2 == 0x7E) {
            if (desc == NULL || desc->mnemonic == NULL) {
                if (inst->hasRex && (inst->rex & 0x08)) {
                    inst->mnemonic = "movq"; inst->mnemonicLen = 4;
                } else {
                    inst->mnemonic = "movd"; inst->mnemonicLen = 4;
                }
            }
            else {
                const char* m = desc->mnemonic;
                if (!(m[0] == 'm' && m[1] == 'o' && m[2] == 'v' && m[3] == 'q' && m[4] == '\0')) {
                    if (inst->hasRex && (inst->rex & 0x08)) {
                        inst->mnemonic = "movq"; inst->mnemonicLen = 4;
                    } else {
                        inst->mnemonic = "movd"; inst->mnemonicLen = 4;
                    }
                }
            }
        }
    }

    /* 设置操作数 / Set operands */
        //set_operands(state, inst);

    //disasm_operand_t* op1 = &inst->operands[0];
    //disasm_operand_t* op2 = &inst->operands[1];
    //disasm_operand_t* op3 = &inst->operands[2];
    //disasm_operand_t* op4 = &inst->operands[3];
    disasm_reg_t segmentReg = DISASM_REG_NONE;

    disasm_u8 segment = inst->segment;
    disasm_bool hasOpSize = inst->hasOpSize;
    disasm_bool hasRex = inst->hasRex;
    disasm_u8 rex = inst->rex;
    disasm_bool hasVex = inst->hasVex;


    /* 获取段寄存器（如果有段前缀）/ Get segment register (if segment prefix present) */

    if (segment != 0) {
        segmentReg = segment_prefix_to_reg(segment);
    }

    if (desc == NULL) {
        return DISASM_ERROR_DECODE;;
    }

    disasm_u8 vexVvvv = 0;
    if (hasVex) {
        disasm_u8 vexByte = (vexLen == 3) ? inst->vex[2] : inst->vex[1];
        disasm_u8 vvvvComplement = (vexByte >> 3) & 0x0F;
        vexVvvv = (~vvvvComplement) & 0x0F;
    }

    disasm_decode_status_t encStatus = dispatch_encoding(ctx, inst, &inst->operands[0], &inst->operands[1], &inst->operands[2], &inst->operands[3], 
        desc, opcode, opcode2, opcode3,
        isTwoByte, isThreeByte, mod, rm, reg, hasModRM, hasSIB, sib, scale, index, base,
        displacement, dispLen, segmentReg, immediate, immLen, hasRex, rex, hasOpSize,
        hasVex, vexLen, vexVvvv, vexR, vexB, vexL, segment);
    if (encStatus != DISASM_DECODE_OK) {
        return encStatus;
    }

    /* 计算属性 / Calculate attributes */
    calc_inst_attributes_ex(inst, desc, hasModRM, mod, rm, hasSIB);

    /* 注意：符号查找移至格式化阶段，不在解码阶段进行 */
    /* Note: Symbol lookup moved to formatting stage, not done in decode stage */

    return DISASM_DECODE_OK;
}

disasm_decode_status_t disasm_decode_fast_batch(
    disasm_decoder_ctx_t* ctx,
    disasm_inst_t* insts,
    disasm_u64 count,
    disasm_u64* decoded_count
) {
    if (!ctx || !insts || count == 0) {
        if (decoded_count) *decoded_count = 0;
        return DISASM_DECODE_ERROR;
    }

    disasm_u64 decoded = 0;
    disasm_decode_status_t status = DISASM_DECODE_OK;

    while (decoded < count && disasm_decoder_remaining(ctx) > 0) {
        status = disasm_decode_Fast(ctx, &insts[decoded]);
        if (status != DISASM_DECODE_OK) {
            break;
        }
        decoded++;
    }

    if (decoded_count) {
        *decoded_count = decoded;
    }

    return status;
}