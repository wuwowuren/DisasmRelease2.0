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
 * 调试和错误追踪 / Debug and Error Tracing
 * ============================================================================ */

#ifdef DECODER_DEBUG
/* Debug模式：运行时控制调试打印 / Debug mode: runtime control */

/* 调试控制变量 / Debug control variables */
static int g_debug_print_count = 0;     /* 已打印次数 / Print count */
static int g_debug_max_prints = 50;     /* 最大打印次数 / Max prints */
static disasm_bool g_debug_enabled = DISASM_FALSE;  /* 是否启用调试 / Debug enabled */

/* 启用调试打印 / Enable debug printing */
static void debug_enable(void) {
    g_debug_enabled = DISASM_TRUE;
    g_debug_print_count = 0;
}

/* 禁用调试打印 / Disable debug printing */
static void debug_disable(void) {
    g_debug_enabled = DISASM_FALSE;
}

/* 条件调试打印 / Conditional debug print */
#ifdef SYMBOL_PARSER_KERNEL_MODE
    #define DBG_PRINT(fmt, ...) do { \
        if (g_debug_enabled && g_debug_print_count < g_debug_max_prints) { \
            DbgPrint("[DECODER] " fmt "\n", ##__VA_ARGS__); \
            g_debug_print_count++; \
        } \
    } while(0)

    #define DBG_LAYER(layer, fmt, ...) do { \
        if (g_debug_enabled && g_debug_print_count < g_debug_max_prints) { \
            DbgPrint("[L%d] " fmt "\n", layer, ##__VA_ARGS__); \
            g_debug_print_count++; \
        } \
    } while(0)

    #define TRACE_ERROR(ctx, code, msg) do { \
        if (g_debug_enabled && g_debug_print_count < g_debug_max_prints) { \
            DbgPrint("[ERROR] %s at offset %llu: %s\n", msg, (ctx)->offset, #code); \
            g_debug_print_count++; \
        } \
    } while(0)
#else
    #define DBG_PRINT(fmt, ...) do { \
        if (g_debug_enabled && g_debug_print_count < g_debug_max_prints) { \
            printf("[DECODER] " fmt "\n", ##__VA_ARGS__); \
            g_debug_print_count++; \
        } \
    } while(0)

    #define DBG_LAYER(layer, fmt, ...) do { \
        if (g_debug_enabled && g_debug_print_count < g_debug_max_prints) { \
            printf("[L%d] " fmt "\n", layer, ##__VA_ARGS__); \
            g_debug_print_count++; \
        } \
    } while(0)

    #define TRACE_ERROR(ctx, code, msg) do { \
        if (g_debug_enabled && g_debug_print_count < g_debug_max_prints) { \
            printf("[ERROR] %s at offset %llu: %s\n", msg, (ctx)->offset, #code); \
            g_debug_print_count++; \
        } \
    } while(0)
#endif

#else
/* Release模式：完全消除调试代码 / Release mode: eliminate debug code */

#define DBG_PRINT(fmt, ...) ((void)0)
#define DBG_LAYER(layer, fmt, ...) ((void)0)
#define TRACE_ERROR(ctx, code, msg) ((void)0)

/* 内联空函数 / Inline empty functions */
static void debug_enable(void) { }
static void debug_disable(void) { }

#endif /* DECODER_DEBUG */

/* ============================================================================
 * 错误码到字符串映射 / Error Code to String Mapping
 * ============================================================================ */
static const char* decode_status_to_string(disasm_decode_status_t status) {
    switch (status) {
        case DISASM_DECODE_OK:           return "OK";
        case DISASM_DECODE_ERROR:        return "GENERAL_ERROR";
        case DISASM_DECODE_INCOMPLETE:   return "INCOMPLETE_DATA";
        case DISASM_DECODE_INVALID_OPCODE: return "INVALID_OPCODE";
        case DISASM_DECODE_INVALID_PREFIX: return "INVALID_PREFIX";
        case DISASM_DECODE_INVALID_MODRM:  return "INVALID_MODRM";
        case DISASM_DECODE_INVALID_SIB:    return "INVALID_SIB";
        default:                         return "UNKNOWN";
    }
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
    disasm_op_enc_t encoding;    /* 编码类型 */
    disasm_mem_size_t opSize;    /* 操作数大小 */
    disasm_bool is3Operand;      /* 是否是3操作数VEX指令 */
} vex_opcode2_entry_t;

/* VEX 0F 操作码查找表优化说明 / VEX 0F opcode lookup table optimization notes:
 * 使用256项直接查找表替代线性搜索，实现O(1)访问复杂度
 * Using 256-entry direct lookup tables instead of linear search for O(1) access
 */

/* VEX 0F 直接查找表 (256项) - 用 opcode2 直接索引 / VEX 0F direct lookup table (256 entries) - index by opcode2 directly */
/* 4个表分别对应 pp=00, 01, 10, 11，NULL 表示该位置无指令 */
static const vex_opcode2_entry_t* vex_0f_lookup[4][256] = {
    /* pp=00: 无前缀 */
    {
        [0x77] = &(const vex_opcode2_entry_t){0x77, "vzeroall", DISASM_ENC_NONE, DISASM_SIZE_UNSPECIFIED, DISASM_FALSE}
    },
    /* pp=01: 66前缀 */
    {
        [0x6F] = &(const vex_opcode2_entry_t){0x6F, "vmovdqa", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_FALSE},
        [0x7F] = &(const vex_opcode2_entry_t){0x7F, "vmovdqa", DISASM_ENC_MR, DISASM_SIZE_XMM, DISASM_FALSE},
        [0x6E] = &(const vex_opcode2_entry_t){0x6E, "vmovd", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_FALSE},
        [0x7E] = &(const vex_opcode2_entry_t){0x7E, "vmovd", DISASM_ENC_MR, DISASM_SIZE_XMM, DISASM_FALSE},
        [0xEF] = &(const vex_opcode2_entry_t){0xEF, "vpxor", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE},
        [0xEB] = &(const vex_opcode2_entry_t){0xEB, "vpor", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE},
        [0xDB] = &(const vex_opcode2_entry_t){0xDB, "vpand", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE},
        [0xDF] = &(const vex_opcode2_entry_t){0xDF, "vpandn", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE},
        [0xFE] = &(const vex_opcode2_entry_t){0xFE, "vpaddd", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE},
        [0xFA] = &(const vex_opcode2_entry_t){0xFA, "vpsubd", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE},
        [0xF8] = &(const vex_opcode2_entry_t){0xF8, "vpsubb", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE},
        [0xF9] = &(const vex_opcode2_entry_t){0xF9, "vpsubw", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE},
        [0xFC] = &(const vex_opcode2_entry_t){0xFC, "vpaddb", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE},
        [0xFD] = &(const vex_opcode2_entry_t){0xFD, "vpaddw", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE},
        [0xF1] = &(const vex_opcode2_entry_t){0xF1, "vpsllw", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE},
        [0xF2] = &(const vex_opcode2_entry_t){0xF2, "vpslld", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE},
        [0xF3] = &(const vex_opcode2_entry_t){0xF3, "vpsllq", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE},
        [0xD1] = &(const vex_opcode2_entry_t){0xD1, "vpsrlw", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE},
        [0xD2] = &(const vex_opcode2_entry_t){0xD2, "vpsrld", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE},
        [0xD3] = &(const vex_opcode2_entry_t){0xD3, "vpsrlq", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE},
        [0xE1] = &(const vex_opcode2_entry_t){0xE1, "vpsraw", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE},
        [0xE2] = &(const vex_opcode2_entry_t){0xE2, "vpsrad", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE},
        [0x62] = &(const vex_opcode2_entry_t){0x62, "vpunpckldq", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE},
        [0x6A] = &(const vex_opcode2_entry_t){0x6A, "vpunpckhdq", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE},
        [0x6C] = &(const vex_opcode2_entry_t){0x6C, "vpunpcklqdq", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE},
        [0x6D] = &(const vex_opcode2_entry_t){0x6D, "vpunpckhqdq", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE},
        [0x74] = &(const vex_opcode2_entry_t){0x74, "vpcmpeqb", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE},
        [0x75] = &(const vex_opcode2_entry_t){0x75, "vpcmpeqw", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE},
        [0x76] = &(const vex_opcode2_entry_t){0x76, "vpcmpeqd", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE},
        [0x70] = &(const vex_opcode2_entry_t){0x70, "vpshufd", DISASM_ENC_RMI, DISASM_SIZE_XMM, DISASM_FALSE},
        [0x77] = &(const vex_opcode2_entry_t){0x77, "vzeroupper", DISASM_ENC_NONE, DISASM_SIZE_UNSPECIFIED, DISASM_FALSE}
    },
    /* pp=10: F3前缀 */
    {
        [0x6F] = &(const vex_opcode2_entry_t){0x6F, "vmovdqu", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_FALSE},
        [0x7F] = &(const vex_opcode2_entry_t){0x7F, "vmovdqu", DISASM_ENC_MR, DISASM_SIZE_XMM, DISASM_FALSE},
        [0x7E] = &(const vex_opcode2_entry_t){0x7E, "vmovq", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_FALSE},
        [0xD6] = &(const vex_opcode2_entry_t){0xD6, "vmovq", DISASM_ENC_MR, DISASM_SIZE_XMM, DISASM_FALSE},
        [0xE6] = &(const vex_opcode2_entry_t){0xE6, "vcvtdq2pd", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_FALSE}
    },
    /* pp=11: F2前缀 */
    {
        [0xF0] = &(const vex_opcode2_entry_t){0xF0, "vlddqu", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_FALSE}
    }
};

/* VEX.66.0F38 256项直接查找表 - O(1) 复杂度 */
static const vex_opcode2_entry_t* vex_66_0f38_lookup[256] = {
    [0x00] = &(const vex_opcode2_entry_t){0x00, "vpshufb", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE},
    [0x01] = &(const vex_opcode2_entry_t){0x01, "vphaddw", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE},
    [0x02] = &(const vex_opcode2_entry_t){0x02, "vphaddd", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE},
    [0x03] = &(const vex_opcode2_entry_t){0x03, "vphaddsw", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE},
    [0x04] = &(const vex_opcode2_entry_t){0x04, "vpmaddubsw", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE},
    [0x05] = &(const vex_opcode2_entry_t){0x05, "vphsubw", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE},
    [0x06] = &(const vex_opcode2_entry_t){0x06, "vphsubd", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE},
    [0x07] = &(const vex_opcode2_entry_t){0x07, "vphsubsw", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE},
    [0x08] = &(const vex_opcode2_entry_t){0x08, "vpsignb", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE},
    [0x09] = &(const vex_opcode2_entry_t){0x09, "vpsignw", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE},
    [0x0A] = &(const vex_opcode2_entry_t){0x0A, "vpsignd", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE},
    [0x0B] = &(const vex_opcode2_entry_t){0x0B, "vpmulhrsw", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE},
    [0x1C] = &(const vex_opcode2_entry_t){0x1C, "vpabsb", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_FALSE},
    [0x1D] = &(const vex_opcode2_entry_t){0x1D, "vpabsw", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_FALSE},
    [0x1E] = &(const vex_opcode2_entry_t){0x1E, "vpabsd", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_FALSE}
};

/* VEX.66.0F3A 256项直接查找表 - O(1) 复杂度 */
static const vex_opcode2_entry_t* vex_66_0f3a_lookup[256] = {
    [0x00] = &(const vex_opcode2_entry_t){0x00, "vpermq", DISASM_ENC_RMI, DISASM_SIZE_XMM, DISASM_FALSE},
    [0x01] = &(const vex_opcode2_entry_t){0x01, "vpermpd", DISASM_ENC_RMI, DISASM_SIZE_XMM, DISASM_FALSE},
    [0x02] = &(const vex_opcode2_entry_t){0x02, "vpblendd", DISASM_ENC_RMI, DISASM_SIZE_XMM, DISASM_TRUE},
    [0x04] = &(const vex_opcode2_entry_t){0x04, "vpermilps", DISASM_ENC_RMI, DISASM_SIZE_XMM, DISASM_FALSE},
    [0x05] = &(const vex_opcode2_entry_t){0x05, "vpermilpd", DISASM_ENC_RMI, DISASM_SIZE_XMM, DISASM_FALSE},
    [0x06] = &(const vex_opcode2_entry_t){0x06, "vperm2f128", DISASM_ENC_RMI, DISASM_SIZE_XMM, DISASM_TRUE},
    [0x08] = &(const vex_opcode2_entry_t){0x08, "vroundps", DISASM_ENC_RMI, DISASM_SIZE_XMM, DISASM_FALSE},
    [0x09] = &(const vex_opcode2_entry_t){0x09, "vroundpd", DISASM_ENC_RMI, DISASM_SIZE_XMM, DISASM_FALSE},
    [0x0A] = &(const vex_opcode2_entry_t){0x0A, "vroundss", DISASM_ENC_RMI, DISASM_SIZE_XMM, DISASM_FALSE},
    [0x0B] = &(const vex_opcode2_entry_t){0x0B, "vroundsd", DISASM_ENC_RMI, DISASM_SIZE_XMM, DISASM_FALSE},
    [0x0C] = &(const vex_opcode2_entry_t){0x0C, "vblendps", DISASM_ENC_RMI, DISASM_SIZE_XMM, DISASM_TRUE},
    [0x0D] = &(const vex_opcode2_entry_t){0x0D, "vblendpd", DISASM_ENC_RMI, DISASM_SIZE_XMM, DISASM_TRUE},
    [0x0E] = &(const vex_opcode2_entry_t){0x0E, "vblendw", DISASM_ENC_RMI, DISASM_SIZE_XMM, DISASM_TRUE},
    [0x0F] = &(const vex_opcode2_entry_t){0x0F, "vpalignr", DISASM_ENC_RMI, DISASM_SIZE_XMM, DISASM_TRUE},
    [0x14] = &(const vex_opcode2_entry_t){0x14, "vpextrb", DISASM_ENC_RMI, DISASM_SIZE_XMM, DISASM_FALSE},
    [0x15] = &(const vex_opcode2_entry_t){0x15, "vpextrw", DISASM_ENC_RMI, DISASM_SIZE_XMM, DISASM_FALSE},
    [0x16] = &(const vex_opcode2_entry_t){0x16, "vpextrd", DISASM_ENC_RMI, DISASM_SIZE_XMM, DISASM_FALSE},
    [0x17] = &(const vex_opcode2_entry_t){0x17, "vextractps", DISASM_ENC_RMI, DISASM_SIZE_XMM, DISASM_FALSE},
    [0x18] = &(const vex_opcode2_entry_t){0x18, "vinsertf128", DISASM_ENC_RMI, DISASM_SIZE_XMM, DISASM_TRUE},
    [0x19] = &(const vex_opcode2_entry_t){0x19, "vextractf128", DISASM_ENC_RMI, DISASM_SIZE_XMM, DISASM_FALSE},
    [0x38] = &(const vex_opcode2_entry_t){0x38, "vinserti128", DISASM_ENC_RMI, DISASM_SIZE_XMM, DISASM_TRUE},
    [0x39] = &(const vex_opcode2_entry_t){0x39, "vextracti128", DISASM_ENC_RMI, DISASM_SIZE_XMM, DISASM_FALSE},
    [0x46] = &(const vex_opcode2_entry_t){0x46, "vperm2i128", DISASM_ENC_RMI, DISASM_SIZE_XMM, DISASM_TRUE}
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
static inline disasm_bool is_legacy_prefix(disasm_u8 byte) {
    disasm_u8 type = prefix_type_table[byte];
    return (type >= PREFIX_LOCK && type <= PREFIX_FWAIT) ? DISASM_TRUE : DISASM_FALSE;
}

/* 判断是否为 REX 前缀 / Check if byte is REX prefix */
static inline disasm_bool is_rex_prefix(disasm_u8 byte) {
    return prefix_type_table[byte] == PREFIX_REX;
}

/* 判断是否为前缀字节 / Check if byte is any prefix */
static inline disasm_bool is_prefix_byte(disasm_u8 byte) {
    return prefix_type_table[byte] != PREFIX_NONE;
}

/* 判断是否为 VEX 前缀开始 / Check if byte is VEX prefix start */
static inline disasm_bool is_vex_start(disasm_u8 byte) {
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

/* 特殊情况处理函数类型 / Special case handler function type */
typedef void (*special_opcode_handler_t)(decode_state_t* state, disasm_u8 byte);

/* 处理 0F 2A 特殊情况 / Handle 0F 2A special case */
static FORCE_INLINE void handle_0f_2a(decode_state_t* state, disasm_u8 byte) {
    (void)byte;
    if (state->hasRepne) {
        static disasm_inst_desc_t cvtsi2sd_desc = {
            "cvtsi2sd", DISASM_CAT_MISC, 0x0F, 0x2A, DISASM_ENC_RM,
            DISASM_SIZE_XMM, DISASM_SIZE_UNSPECIFIED, DISASM_ATTR_NONE
        };
        state->desc = &cvtsi2sd_desc;
        state->hasRepne = DISASM_FALSE;
    } else if (state->hasRep) {
        static disasm_inst_desc_t cvtsi2ss_desc = {
            "cvtsi2ss", DISASM_CAT_MISC, 0x0F, 0x2A, DISASM_ENC_RM,
            DISASM_SIZE_XMM, DISASM_SIZE_UNSPECIFIED, DISASM_ATTR_NONE
        };
        state->desc = &cvtsi2ss_desc;
        state->hasRep = DISASM_FALSE;
    }
}

/* 处理 0F 2E 特殊情况 / Handle 0F 2E special case */
static FORCE_INLINE void handle_0f_2e(decode_state_t* state, disasm_u8 byte) {
    (void)byte;
    if (state->hasOpSize) {
        static disasm_inst_desc_t ucomisd_desc = {
            "ucomisd", DISASM_CAT_MISC, 0x0F, 0x2E, DISASM_ENC_RM,
            DISASM_SIZE_XMM, DISASM_SIZE_UNSPECIFIED, DISASM_ATTR_NONE
        };
        state->desc = &ucomisd_desc;
        state->hasOpSize = DISASM_FALSE;
    }
}

/* 处理 0F 2F 特殊情况 / Handle 0F 2F special case */
static FORCE_INLINE void handle_0f_2f(decode_state_t* state, disasm_u8 byte) {
    (void)byte;
    if (state->hasOpSize) {
        static disasm_inst_desc_t comisd_desc = {
            "comisd", DISASM_CAT_MISC, 0x0F, 0x2F, DISASM_ENC_RM,
            DISASM_SIZE_XMM, DISASM_SIZE_UNSPECIFIED, DISASM_ATTR_NONE
        };
        state->desc = &comisd_desc;
        state->hasOpSize = DISASM_FALSE;
    }
}

/* 处理 REX.W + 0x99 (cqo) / Handle REX.W + 0x99 */
static FORCE_INLINE void handle_rex_99(decode_state_t* state, disasm_u8 byte) {
    (void)byte;
    if (state->hasRex && (state->rex & 0x08)) {
        static disasm_inst_desc_t cqo_desc = {
            "cqo", DISASM_CAT_DATA_TRANSFER, 0x99, 0, DISASM_ENC_NONE,
            DISASM_SIZE_UNSPECIFIED, DISASM_SIZE_UNSPECIFIED, DISASM_ATTR_NONE
        };
        state->desc = &cqo_desc;
    }
}

/* 处理 REX.W + 0xCF (iretq) / Handle REX.W + 0xCF */
static FORCE_INLINE void handle_rex_cf(decode_state_t* state, disasm_u8 byte) {
    (void)byte;
    if (state->hasRex && (state->rex & 0x08) && !state->isTwoByte) {
        static disasm_inst_desc_t iretq_desc = {
            "iretq", DISASM_CAT_CONTROL_TRANSFER, 0xCF, 0, DISASM_ENC_NONE,
            DISASM_SIZE_UNSPECIFIED, DISASM_SIZE_UNSPECIFIED, DISASM_ATTR_NONE
        };
        state->desc = &iretq_desc;
    }
}

/* 处理 REX.W + 0xCA (retfq) / Handle REX.W + 0xCA */
static FORCE_INLINE void handle_rex_ca(decode_state_t* state, disasm_u8 byte) {
    (void)byte;
    if (state->hasRex && (state->rex & 0x08) && !state->isTwoByte) {
        static disasm_inst_desc_t retfq_desc = {
            "retfq", DISASM_CAT_CONTROL_TRANSFER, 0xCA, 0, DISASM_ENC_I,
            DISASM_SIZE_UNSPECIFIED, DISASM_SIZE_WORD, DISASM_ATTR_NONE
        };
        state->desc = &retfq_desc;
    }
}

/* 处理 REX.W + 0xCB (retfq) / Handle REX.W + 0xCB */
static FORCE_INLINE void handle_rex_cb(decode_state_t* state, disasm_u8 byte) {
    (void)byte;
    if (state->hasRex && (state->rex & 0x08) && !state->isTwoByte) {
        static disasm_inst_desc_t retfq_desc = {
            "retfq", DISASM_CAT_CONTROL_TRANSFER, 0xCB, 0, DISASM_ENC_NONE,
            DISASM_SIZE_UNSPECIFIED, DISASM_SIZE_UNSPECIFIED, DISASM_ATTR_NONE
        };
        state->desc = &retfq_desc;
    }
}

/* 前缀-操作码组合描述符 / Prefix-Opcode combination descriptor */
typedef struct {
    const char* mnemonic;
    disasm_op_enc_t encoding;
    disasm_mem_size_t opSize;
    disasm_bool clearPrefix;  /* 是否清除前缀 / Whether to clear prefix */
} prefix_opcode_desc_t;

/* F2前缀 + 两字节操作码查找表 (0F xx) / F2 prefix + two-byte opcode lookup table */
/* 用于SSE标量双精度指令 / For SSE scalar double-precision instructions */
static const prefix_opcode_desc_t* const f2_opcode2_table[256] = {
    [0x10] = &(prefix_opcode_desc_t){"movsd", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE},
    [0x11] = &(prefix_opcode_desc_t){"movsd", DISASM_ENC_MR, DISASM_SIZE_XMM, DISASM_TRUE},
    [0x5A] = &(prefix_opcode_desc_t){"cvtsd2ss", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE},
    [0x58] = &(prefix_opcode_desc_t){"addsd", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE},
};

/* F3前缀 + 两字节操作码查找表 (0F xx) / F3 prefix + two-byte opcode lookup table */
/* 用于SSE标量单精度指令 / For SSE scalar single-precision instructions */
static const prefix_opcode_desc_t* const f3_opcode2_table[256] = {
    [0x10] = &(prefix_opcode_desc_t){"movss", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE},
    [0x11] = &(prefix_opcode_desc_t){"movss", DISASM_ENC_MR, DISASM_SIZE_XMM, DISASM_TRUE},
    [0x58] = &(prefix_opcode_desc_t){"addss", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE},
    [0x6F] = &(prefix_opcode_desc_t){"movdqu", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE},
    [0x7F] = &(prefix_opcode_desc_t){NULL, DISASM_ENC_NONE, DISASM_SIZE_UNSPECIFIED, DISASM_TRUE}, /* 仅清除前缀 */
    [0x7E] = &(prefix_opcode_desc_t){"movq", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE},
    [0xE6] = &(prefix_opcode_desc_t){"cvtdq2pd", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE},
};

/* 66前缀 + 两字节操作码查找表 (0F xx) / 66 prefix + two-byte opcode lookup table */
static const prefix_opcode_desc_t* const f066_opcode2_table[256] = {
    [0x6E] = &(prefix_opcode_desc_t){NULL, DISASM_ENC_NONE, DISASM_SIZE_UNSPECIFIED, DISASM_TRUE}, /* 仅清除前缀 */
    [0x6F] = &(prefix_opcode_desc_t){"movdqa", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE}, /* 66 0F 6F = movdqa xmm, xmm/m128 */
    [0x7F] = &(prefix_opcode_desc_t){"movdqa", DISASM_ENC_MR, DISASM_SIZE_XMM, DISASM_TRUE}, /* 66 0F 7F = movdqa xmm/m128, xmm */
    [0x16] = &(prefix_opcode_desc_t){"movhpd", DISASM_ENC_RM, DISASM_SIZE_XMM, DISASM_TRUE},
};

/* 两字节操作码特殊情况查找表 (0F xx) / Two-byte opcode special case lookup table */
static const special_opcode_handler_t special_opcode2_table[256] = {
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

static FORCE_INLINE disasm_decode_status_t layer1_parse_prefixes(
    disasm_decoder_ctx_t* ctx,
    disasm_inst_t* inst,
    decode_state_t* state
) {
    disasm_u8 byte;
    
    DBG_LAYER(1, "开始解析前缀 / Start parsing prefixes");
    
#if HAS_SSE2
    /* SIMD 快速路径：如果缓冲区有足够数据，使用 SSE2 批量扫描 / SIMD fast path */
    if (ctx->offset + 16 <= ctx->bufferSize) {
        disasm_u8 prefix_mask;
        disasm_u8 prefix_count = simd_scan_prefixes_sse2(ctx->buffer + ctx->offset, &prefix_mask);
        
        /* 处理扫描到的前缀 / Process scanned prefixes */
        for (disasm_u8 i = 0; i < prefix_count && state->prefixCount < 15; i++) {
            byte = ctx->buffer[ctx->offset];
            disasm_u8 prefix_type = prefix_type_table[byte];
            
            ctx->offset++;
            
            if (LIKELY(prefix_type <= PREFIX_FWAIT)) {
                /* 传统前缀 / Legacy prefixes */
                state->prefixCount++;
                process_legacy_prefix_fast(state, byte, prefix_type);
                DBG_LAYER(1, "Legacy prefix: %02X (type=%d)", byte, prefix_type);
            }
            else if (prefix_type == PREFIX_REX) {
                /* REX 前缀 / REX prefix */
                state->rex = byte;
                state->prefixCount++;
                state->hasRex = DISASM_TRUE;
                DBG_LAYER(1, "REX prefix: %02X", state->rex);
            }
            else {
                /* VEX 前缀 - 需要特殊处理 / VEX prefix - needs special handling */
                /* 回退到字节处理 / Fall back to byte processing */
                ctx->offset--; /* 回退 / Back up */
                /* 不要减少 prefixCount，因为 VEX 前缀还没有被计数 / Don't decrement prefixCount, VEX prefix not counted yet */
                break;
            }
        }
        
        /* 如果 SIMD 扫描满了16字节且全是前缀，继续扫描 / If SIMD scanned 16 prefixes, continue */
        if (prefix_count == 16 && state->prefixCount < 15) {
            /* 继续字节处理 / Continue with byte processing */
        }
    }
#endif /* HAS_SSE2 */
    
    /* 标准字节处理 / Standard byte processing */
    while (state->prefixCount < 15) {
        if (UNLIKELY(ctx->offset >= ctx->bufferSize)) {
            TRACE_ERROR(ctx, DISASM_DECODE_INCOMPLETE, "Unexpected end while parsing prefixes");
            return DISASM_DECODE_INCOMPLETE;
        }
        
        byte = ctx->buffer[ctx->offset];
        disasm_u8 prefix_type = prefix_type_table[byte];
        
        if (prefix_type == PREFIX_NONE) {
            /* 非前缀字节，前缀解析结束 / Non-prefix byte, end of prefix parsing */
            break;
        }
        
        ctx->offset++;
        
        if (LIKELY(prefix_type <= PREFIX_FWAIT)) {
            /* 传统前缀 (1-12) / Legacy prefixes */
            state->prefixCount++;
            process_legacy_prefix_fast(state, byte, prefix_type);
            DBG_LAYER(1, "Legacy prefix: %02X (type=%d)", byte, prefix_type);
        }
        else if (prefix_type == PREFIX_REX) {
            /* REX 前缀 / REX prefix */
            state->rex = byte;
            state->prefixCount++;
            state->hasRex = DISASM_TRUE;
            DBG_LAYER(1, "REX prefix: %02X", state->rex);
        }
        else {
            /* VEX 前缀 (14-15) / VEX prefix */
            state->vexLen = (byte == 0xC4) ? 3 : 2;
            if (UNLIKELY(ctx->offset + state->vexLen - 1 > ctx->bufferSize)) {
                TRACE_ERROR(ctx, DISASM_DECODE_INCOMPLETE, "Incomplete VEX prefix");
                return DISASM_DECODE_INCOMPLETE;
            }
            
            /* 保存VEX前缀字节 / Save VEX prefix bytes */
            state->vexBytes[0] = byte;
            state->vexBytes[1] = ctx->buffer[ctx->offset++];
            if (state->vexLen == 3) {
                state->vexBytes[2] = ctx->buffer[ctx->offset++];
            }
            
            state->prefixCount += state->vexLen;
            state->hasVex = DISASM_TRUE;
            
            /* 从VEX前缀提取REX信息 / Extract REX info from VEX */
            if (state->vexLen == 3) {
                state->vexR = (~state->vexBytes[1] >> 7) & 0x01;
                state->vexX = (~state->vexBytes[1] >> 6) & 0x01;
                state->vexB = (~state->vexBytes[1] >> 5) & 0x01;
                state->vexW = (state->vexBytes[2] >> 7) & 0x01;
                state->vexL = (state->vexBytes[2] >> 2) & 0x01;
                state->vexPP = state->vexBytes[2] & 0x03;
            } else {
                state->vexR = (~state->vexBytes[1] >> 7) & 0x01;
                state->vexX = 0;
                state->vexB = 0;
                state->vexW = 0;
                state->vexL = (state->vexBytes[1] >> 2) & 0x01;
                state->vexPP = state->vexBytes[1] & 0x03;
            }
            
            if (state->vexPP == 1) {
                state->hasOpSize = DISASM_TRUE;
            }
            
            DBG_LAYER(1, "VEX prefix: %d bytes, W=%d, L=%d, PP=%d", 
                      state->vexLen, state->vexW, state->vexL, state->vexPP);
            break; /* VEX 前缀后面紧跟操作码 / VEX prefix followed by opcode */
        }
    }
    
    /* 同步到解码器上下文 / Sync to decoder context */
    inst->hasLock = state->hasLock;
    inst->hasRepne = state->hasRepne;
    inst->hasRep = state->hasRep;
    inst->hasOpSize = state->hasOpSize;
    inst->hasAddrSize = state->hasAddrSize;
    inst->hasRex = state->hasRex;
    inst->rex = state->rex;
    inst->segment = state->segment;
    inst->hasVex = state->hasVex;
    
    DBG_LAYER(1, "前缀解析完成: %d 字节 / Prefix parsing complete: %d bytes", state->prefixCount);
    
    return DISASM_DECODE_OK;
}

/* ============================================================================
 * 第2层：操作码解析层 / Layer 2: Opcode Parsing Layer
 * ============================================================================ */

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
    decode_state_t* state,
    const char* mnemonic,
    disasm_op_enc_t encoding,
    disasm_mem_size_t opSize,
    disasm_bool hasImm
) {
    desc->mnemonic = mnemonic;
    desc->category = DISASM_CAT_MISC;
    desc->opcode = 0x0F;
    desc->opcode2 = state->opcode2;
    desc->encoding = encoding;
    desc->opSize = opSize;
    desc->immSize = hasImm ? DISASM_SIZE_BYTE : DISASM_SIZE_UNSPECIFIED;
    desc->attributes = DISASM_ATTR_NONE;
    state->desc = desc;
    state->isGroupInst = DISASM_FALSE;
}

/* 填充 VEX 描述符 - 三字节操作码 / Fill VEX descriptor for three-byte opcode */
static FORCE_INLINE void fill_vex_desc_3byte(
    disasm_inst_desc_t* desc,
    decode_state_t* state,
    const char* mnemonic,
    disasm_op_enc_t encoding,
    disasm_mem_size_t opSize,
    disasm_mem_size_t immSize
) {
    desc->mnemonic = mnemonic;
    desc->category = DISASM_CAT_MISC;
    desc->opcode = 0x0F;
    desc->opcode2 = state->opcode2;
    desc->encoding = encoding;
    desc->opSize = opSize;
    desc->immSize = immSize;
    desc->attributes = DISASM_ATTR_NONE;
    state->desc = desc;
    state->isGroupInst = DISASM_FALSE;
}

static FORCE_INLINE disasm_decode_status_t layer2_parse_opcode(
    disasm_decoder_ctx_t* ctx,
    decode_state_t* state
) {
    disasm_u8 byte;
    disasm_u8 mmmmm = 0;
    const vex_opcode2_entry_t* vex_entry = NULL;
    
    DBG_LAYER(2, "开始解析操作码 / Start parsing opcode");
    
    /* 读取第一个操作码字节 / Read first opcode byte */
    if (!read_u8(ctx, &byte)) {
        TRACE_ERROR(ctx, DISASM_DECODE_INCOMPLETE, "Cannot read opcode byte");
        return DISASM_DECODE_INCOMPLETE;
    }
    state->opcode = byte;
    
    /* VEX指令处理 / VEX instruction handling */
    if (state->hasVex) {
        /* VEX指令使用压缩操作码格式 / VEX uses compressed opcode format */
        /* m-mmmm字段决定操作码映射 / m-mmmm field determines opcode map */
        mmmmm = (state->vexLen == 3) ? (state->vexBytes[1] & 0x1F) : 1;
        
        if (mmmmm == 1) {
            /* m-mmmm=1: 0F操作码映射 / 0F opcode map */
            state->isTwoByte = DISASM_TRUE;
            state->isThreeByte = DISASM_FALSE;
            state->opcode2 = byte;
            
            DBG_LAYER(2, "VEX两字节操作码 / VEX two-byte opcode: 0F %02X", byte);
            
            /* 使用256项直接查找表优化 - O(1) 复杂度 / Use 256-entry direct lookup table - O(1) complexity */
            vex_entry = vex_0f_lookup[state->vexPP][byte];
            
            /* 如果找到 VEX 指令，使用它 / If VEX instruction found, use it */

            if (vex_entry != NULL) {
                fill_vex_desc_2byte(&state->descCopy, state, vex_entry->mnemonic,
                    vex_entry->encoding, vex_entry->opSize,
                    vex_entry->encoding == DISASM_ENC_RMI);
            } else {
                /* 回退到标准查找 / Fall back to standard lookup */
                /* 特殊处理 VEX Group 指令: 0F 72, 0F 73 */
                /* Special handling for VEX Group instructions: 0F 72, 0F 73 */
                if (byte == 0x72 || byte == 0x73) {
                    /* VEX 0F 72/73 是 Group 指令，需要ModR/M解析 / VEX 0F 72/73 are Group instructions, need ModR/M parsing */
                    state->isGroupInst = DISASM_TRUE;
                    state->desc = NULL;  /* 将在ModR/M解析后确定 / Will be determined after ModR/M parsing */
                } else {
                    state->desc = disasm_lookup_opcode2(byte);
                    state->isGroupInst = DISASM_FALSE;
                }
            }
            
            /* vzeroall/vzeroupper 在查找表中已设置基础信息，这里根据L位调整助记符 */
            /* vzeroall/vzeroupper base info set in lookup table, adjust mnemonic based on L bit here */
            if (byte == 0x77 && state->vexPP == 0 && state->desc != NULL) {
                state->descCopy.mnemonic = state->vexL ? "vzeroall" : "vzeroupper";
            }
        } else if (mmmmm == 2) {
            /* m-mmmm=2: 0F38操作码映射 / 0F38 opcode map */
            state->isTwoByte = DISASM_FALSE;
            state->isThreeByte = DISASM_TRUE;
            state->opcode2 = 0x38;
            state->opcode3 = byte;
            
            DBG_LAYER(2, "VEX三字节操作码 / VEX three-byte opcode: 0F 38 %02X", byte);
            
            /* 使用256项直接查找表 - O(1) 复杂度 / Use 256-entry direct lookup table */
            if (state->vexPP == 1) {
                const vex_opcode2_entry_t* vex_entry_38 = vex_66_0f38_lookup[byte];
                if (vex_entry_38 != NULL) {
                    fill_vex_desc_2byte(&state->descCopy, state, vex_entry_38->mnemonic,
                        vex_entry_38->encoding, vex_entry_38->opSize,
                        vex_entry_38->encoding == DISASM_ENC_RMI);
                } else {
                    state->desc = NULL;
                    state->isGroupInst = DISASM_TRUE;
                }
            } else {
                state->desc = NULL;
                state->isGroupInst = DISASM_TRUE;
            }
            return DISASM_DECODE_OK;
        } else if (mmmmm == 3) {
            /* m-mmmm=3: 0F3A操作码映射 / 0F3A opcode map */
            state->isTwoByte = DISASM_FALSE;
            state->isThreeByte = DISASM_TRUE;
            state->opcode2 = 0x3A;
            state->opcode3 = byte;
            
            DBG_LAYER(2, "VEX三字节操作码 / VEX three-byte opcode: 0F 3A %02X", byte);
            
            /* 使用256项直接查找表 - O(1) 复杂度 / Use 256-entry direct lookup table */
            if (state->vexPP == 1) {
                const vex_opcode2_entry_t* vex_entry_3a = vex_66_0f3a_lookup[byte];
                if (vex_entry_3a != NULL) {
                    fill_vex_desc_3byte(&state->descCopy, state, vex_entry_3a->mnemonic,
                        vex_entry_3a->encoding, vex_entry_3a->opSize, DISASM_SIZE_BYTE);
                } else {
                    state->desc = NULL;
                    state->isGroupInst = DISASM_TRUE;
                }
            } else {
                state->desc = NULL;
                state->isGroupInst = DISASM_TRUE;
            }
            return DISASM_DECODE_OK;
        } else {
            TRACE_ERROR(ctx, DISASM_DECODE_INVALID_OPCODE, "Invalid VEX m-mmmm value");
            return DISASM_DECODE_INVALID_OPCODE;
        }
    } else if (byte == 0x0F) {
        /* 两字节或三字节操作码 / Two-byte or three-byte opcode */
        if (!read_u8(ctx, &byte)) {
            TRACE_ERROR(ctx, DISASM_DECODE_INCOMPLETE, "Cannot read second opcode byte");
            return DISASM_DECODE_INCOMPLETE;
        }
        state->opcode2 = byte;
        
        /* 检查是否为三字节操作码 / Check for three-byte opcode */
        if (byte == 0x38 || byte == 0x3A) {
            /* 三字节操作码 / Three-byte opcode (0F 38 xx or 0F 3A xx) */
            disasm_u8 opcode3;
            if (!read_u8(ctx, &opcode3)) {
                TRACE_ERROR(ctx, DISASM_DECODE_INCOMPLETE, "Cannot read third opcode byte");
                return DISASM_DECODE_INCOMPLETE;
            }
            state->opcode3 = opcode3;
            state->isThreeByte = DISASM_TRUE;
            state->isTwoByte = DISASM_FALSE;
            
            DBG_LAYER(2, "三字节操作码 / Three-byte opcode: 0F %02X %02X", byte, opcode3);
            
            /* 三字节操作码需要ModR/M / Three-byte opcodes need ModR/M */
            state->desc = NULL;
            state->isGroupInst = DISASM_TRUE;
            DBG_LAYER(2, "三字节操作码设置完成 / Three-byte opcode setup complete");
            return DISASM_DECODE_OK;
        }
        
        state->isTwoByte = DISASM_TRUE;
        state->isThreeByte = DISASM_FALSE;
        
        DBG_LAYER(2, "两字节操作码 / Two-byte opcode: 0F %02X", byte);
        
        /* 查找描述符 / Lookup descriptor */
        state->desc = disasm_lookup_opcode2(byte);
    } else {
        /* 单字节操作码 / Single-byte opcode */
        state->isTwoByte = DISASM_FALSE;
        state->isThreeByte = DISASM_FALSE;
        
        DBG_LAYER(2, "单字节操作码 / Single-byte opcode: %02X", byte);
        
        /* 查找描述符 / Lookup descriptor */
        state->desc = disasm_lookup_opcode(byte);
    }
    
    /* 检查特殊情况：F3 90 = pause / Check special case: F3 90 = pause */
    if (byte == 0x90 && state->hasRep && !state->hasRepne) {
        /* F3 90 是 pause 指令，不是 rep nop */
        /* F3 90 is pause instruction, not rep nop */
        static disasm_inst_desc_t pause_desc = {
            "pause", DISASM_CAT_MISC, 0x90, 0, DISASM_ENC_NONE,
            DISASM_SIZE_UNSPECIFIED, DISASM_SIZE_UNSPECIFIED, DISASM_ATTR_NONE
        };
        state->desc = &pause_desc;
        state->hasRep = DISASM_FALSE;  /* pause 指令不显示 rep 前缀 */
    }
    
    /* 使用查找表处理特殊情况 / Use lookup table for special cases */
    if (state->isTwoByte) {
        special_opcode_handler_t handler = special_opcode2_table[byte];
        if (handler != NULL) {
            handler(state, byte);
        }
    } else {
        special_opcode_handler_t handler = special_opcode_table[byte];
        if (handler != NULL) {
            handler(state, byte);
        }
    }
    
    /* 检查特殊情况：48 0F 07 = sysret (REX.W前缀表示64位模式，但助记符保持为sysret) */
    /* Check special case: 48 0F 07 = sysret (REX.W prefix indicates 64-bit mode, but mnemonic stays sysret) */
    /* 注意：某些汇编器使用sysretq，但IDA使用sysret */
    /* Note: Some assemblers use sysretq, but IDA uses sysret */
    /* 保持默认的sysret助记符 / Keep default sysret mnemonic */
    
    /* 检查特殊情况：F3 AA = rep stosb / Check special case: F3 AA = rep stosb */
    if (byte == 0xAA && !state->isTwoByte) {
        static disasm_inst_desc_t stosb_desc = {
            "stosb", DISASM_CAT_DATA_TRANSFER, 0xAA, 0, DISASM_ENC_NONE,
            DISASM_SIZE_BYTE, DISASM_SIZE_UNSPECIFIED, DISASM_ATTR_NONE
        };
        state->desc = &stosb_desc;
    }
    
    /* 检查特殊情况：48 AD = lodsq (REX.W前缀将lods变为lodsq) */
    /* Check special case: 48 AD = lodsq (REX.W prefix changes lods to lodsq) */
    if (byte == 0xAD && state->hasRex && (state->rex & 0x08) && !state->isTwoByte) {
        static disasm_inst_desc_t lodsq_desc = {
            "lodsq", DISASM_CAT_DATA_TRANSFER, 0xAD, 0, DISASM_ENC_NONE,
            DISASM_SIZE_QWORD, DISASM_SIZE_UNSPECIFIED, DISASM_ATTR_NONE
        };
        state->desc = &lodsq_desc;
    }
    /* 检查特殊情况：F3 48 AB = rep stosq (REX.W前缀将stos变为stosq) */
    /* Check special case: F3 48 AB = rep stosq (REX.W prefix changes stos to stosq) */
    /* 注意：只有在不是双字节操作码(0F)的情况下才处理 / Note: only handle if not two-byte opcode (0F) */
    else if (byte == 0xAB && state->hasRex && (state->rex & 0x08) && !state->isTwoByte) {
        static disasm_inst_desc_t stosq_desc = {
            "stosq", DISASM_CAT_DATA_TRANSFER, 0xAB, 0, DISASM_ENC_NONE,
            DISASM_SIZE_QWORD, DISASM_SIZE_UNSPECIFIED, DISASM_ATTR_NONE
        };
        state->desc = &stosq_desc;
        /* 保留rep前缀，因为rep stosq是正确的 / Keep rep prefix as rep stosq is correct */
    }
    /* 检查特殊情况：F3 66 AB = rep stosw (66前缀将stosd变为stosw) */
    /* Check special case: F3 66 AB = rep stosw (66 prefix changes stosd to stosw) */
    else if (byte == 0xAB && state->hasOpSize && !state->isTwoByte) {
        static disasm_inst_desc_t stosw_desc = {
            "stosw", DISASM_CAT_DATA_TRANSFER, 0xAB, 0, DISASM_ENC_NONE,
            DISASM_SIZE_WORD, DISASM_SIZE_UNSPECIFIED, DISASM_ATTR_NONE
        };
        state->desc = &stosw_desc;
        /* 保留rep前缀 / Keep rep prefix */
    }
    /* 检查特殊情况：F3 AB = rep stosd (默认32位) */
    /* Check special case: F3 AB = rep stosd (default 32-bit) */
    else if (byte == 0xAB && !state->isTwoByte) {
        static disasm_inst_desc_t stosd_desc = {
            "stosd", DISASM_CAT_DATA_TRANSFER, 0xAB, 0, DISASM_ENC_NONE,
            DISASM_SIZE_DWORD, DISASM_SIZE_UNSPECIFIED, DISASM_ATTR_NONE
        };
        state->desc = &stosd_desc;
        /* 保留rep前缀 / Keep rep prefix */
    }
    
    /* 特殊处理: 0F 16 = movhps (mod!=3) 或 movlhps (mod=3) */
    /* Special handling: 0F 16 = movhps (mod!=3) or movlhps (mod=3) */
    /* 注意：66前缀 + 0F 16 = movhpd 已在f066_opcode2_table中处理，不要覆盖 */
    /* Note: 66 prefix + 0F 16 = movhpd is handled in f066_opcode2_table, don't override */
    if (state->isTwoByte && byte == 0x16 && !state->hasOpSize) {
        /* 无66前缀的0F 16需要等待ModR/M来确定是movhps还是movlhps */
        /* 0F 16 without 66 prefix needs ModR/M to determine movhps or movlhps */
        state->desc = NULL;  /* 清除描述符以强制进入分组指令处理 */
        DBG_LAYER(3, "0F 16: 等待ModR/M解析 / 0F 16: waiting for ModR/M");
    }
    
    /* 使用查找表处理前缀-操作码组合 / Use lookup table for prefix-opcode combinations */
    if (state->isTwoByte) {
        const prefix_opcode_desc_t* prefix_desc = NULL;
        
        /* 按优先级检查前缀：F2 > F3 > 66 / Check prefixes by priority: F2 > F3 > 66 */
        if (state->hasRepne) {
            prefix_desc = f2_opcode2_table[byte];
            if (prefix_desc != NULL) {
                if (prefix_desc->mnemonic != NULL) {
                    state->descCopy.mnemonic = prefix_desc->mnemonic;
                    state->descCopy.category = DISASM_CAT_MISC;
                    state->descCopy.opcode = 0x0F;
                    state->descCopy.opcode2 = byte;
                    state->descCopy.encoding = prefix_desc->encoding;
                    state->descCopy.opSize = prefix_desc->opSize;
                    state->descCopy.immSize = DISASM_SIZE_UNSPECIFIED;
                    state->descCopy.attributes = DISASM_ATTR_NONE;
                    state->desc = &state->descCopy;
                }
                if (prefix_desc->clearPrefix) {
                    state->hasRepne = DISASM_FALSE;
                }
            }
        } else if (state->hasRep) {
            prefix_desc = f3_opcode2_table[byte];
            if (prefix_desc != NULL) {
                if (prefix_desc->mnemonic != NULL) {
                    state->descCopy.mnemonic = prefix_desc->mnemonic;
                    state->descCopy.category = DISASM_CAT_MISC;
                    state->descCopy.opcode = 0x0F;
                    state->descCopy.opcode2 = byte;
                    state->descCopy.encoding = prefix_desc->encoding;
                    state->descCopy.opSize = prefix_desc->opSize;
                    state->descCopy.immSize = (byte == 0x7E) ? DISASM_SIZE_QWORD : DISASM_SIZE_UNSPECIFIED;
                    state->descCopy.attributes = DISASM_ATTR_NONE;
                    state->desc = &state->descCopy;
                    DBG_LAYER(2, "F3 0F %02X: 设置为%s / F3 0F %02X: set to %s", byte, prefix_desc->mnemonic, byte, prefix_desc->mnemonic);
                }
                if (prefix_desc->clearPrefix) {
                    state->hasRep = DISASM_FALSE;
                }
            }
        } else if (state->hasOpSize) {
            prefix_desc = f066_opcode2_table[byte];
            if (prefix_desc != NULL) {
                if (prefix_desc->mnemonic != NULL) {
                    state->descCopy.mnemonic = prefix_desc->mnemonic;
                    state->descCopy.category = DISASM_CAT_MISC;
                    state->descCopy.opcode = 0x0F;
                    state->descCopy.opcode2 = byte;
                    state->descCopy.encoding = prefix_desc->encoding;
                    state->descCopy.opSize = prefix_desc->opSize;
                    state->descCopy.immSize = DISASM_SIZE_UNSPECIFIED;
                    state->descCopy.attributes = DISASM_ATTR_NONE;
                    state->desc = &state->descCopy;
                    DBG_LAYER(3, "66 0F %02X: 设置为%s / 66 0F %02X: set to %s", byte, prefix_desc->mnemonic, byte, prefix_desc->mnemonic);
                }
                if (prefix_desc->clearPrefix) {
                    state->hasOpSize = DISASM_FALSE;
                }
            }
        }
    }
    
    /* 检查特殊情况：REX.W前缀 + cmpxchg8b = cmpxchg16b */
    /* Check special case: REX.W prefix + cmpxchg8b = cmpxchg16b */
    if (state->hasRex && (state->rex & 0x08) && state->isTwoByte && byte == 0xC7) {
        /* 只有在mod!=11（内存操作数）时才改变 */
        /* Only change when mod!=11 (memory operand) */
        if (state->mod != 3) {
            static disasm_inst_desc_t cmpxchg16b_desc = {
                "cmpxchg16b", DISASM_CAT_MISC, 0x0F, 0xC7, DISASM_ENC_M,
                DISASM_SIZE_UNSPECIFIED, DISASM_SIZE_UNSPECIFIED, DISASM_ATTR_NONE
            };
            state->desc = &cmpxchg16b_desc;
        }
    }
    
    /* 检查特殊情况：0F 01 的特殊指令 */
    /* Check special case: 0F 01 special instructions */
    if (state->isTwoByte && byte == 0x01) {
        /* 需要读取下一个字节来检查 */
        /* Need to read next byte to check */
        if (ctx->offset < ctx->bufferSize) {
            disasm_u8 next_byte = ctx->buffer[ctx->offset];
            disasm_bool recognized = DISASM_FALSE;
            if (next_byte == 0xF8) {
                /* 0F 01 F8 = swapgs */
                static disasm_inst_desc_t swapgs_desc = {
                    "swapgs", DISASM_CAT_MISC, 0x0F, 0x01, DISASM_ENC_NONE,
                    DISASM_SIZE_UNSPECIFIED, DISASM_SIZE_UNSPECIFIED, DISASM_ATTR_NONE
                };
                state->desc = &swapgs_desc;
                recognized = DISASM_TRUE;
            } else if (next_byte == 0xF9) {
                /* 0F 01 F9 = rdtscp */
                static disasm_inst_desc_t rdtscp_desc = {
                    "rdtscp", DISASM_CAT_MISC, 0x0F, 0x01, DISASM_ENC_NONE,
                    DISASM_SIZE_UNSPECIFIED, DISASM_SIZE_UNSPECIFIED, DISASM_ATTR_NONE
                };
                state->desc = &rdtscp_desc;
                recognized = DISASM_TRUE;
            } else if (next_byte == 0xCA) {
                /* 0F 01 CA = clac */
                static disasm_inst_desc_t clac_desc = {
                    "clac", DISASM_CAT_MISC, 0x0F, 0x01, DISASM_ENC_NONE,
                    DISASM_SIZE_UNSPECIFIED, DISASM_SIZE_UNSPECIFIED, DISASM_ATTR_NONE
                };
                state->desc = &clac_desc;
                recognized = DISASM_TRUE;
            } else if (next_byte == 0xCB) {
                /* 0F 01 CB = stac */
                static disasm_inst_desc_t stac_desc = {
                    "stac", DISASM_CAT_MISC, 0x0F, 0x01, DISASM_ENC_NONE,
                    DISASM_SIZE_UNSPECIFIED, DISASM_SIZE_UNSPECIFIED, DISASM_ATTR_NONE
                };
                state->desc = &stac_desc;
                recognized = DISASM_TRUE;
            } else if (next_byte == 0xD0) {
                /* 0F 01 D0 = xgetbv */
                static disasm_inst_desc_t xgetbv_desc = {
                    "xgetbv", DISASM_CAT_MISC, 0x0F, 0x01, DISASM_ENC_NONE,
                    DISASM_SIZE_UNSPECIFIED, DISASM_SIZE_UNSPECIFIED, DISASM_ATTR_NONE
                };
                state->desc = &xgetbv_desc;
                recognized = DISASM_TRUE;
            } else if (next_byte == 0xD5) {
                /* 0F 01 D5 = xend */
                static disasm_inst_desc_t xend_desc = {
                    "xend", DISASM_CAT_MISC, 0x0F, 0x01, DISASM_ENC_NONE,
                    DISASM_SIZE_UNSPECIFIED, DISASM_SIZE_UNSPECIFIED, DISASM_ATTR_NONE
                };
                state->desc = &xend_desc;
                recognized = DISASM_TRUE;
            }
            /* 如果识别了特殊指令，消耗ModR/M字节 */
            /* If recognized special instruction, consume ModR/M byte */
            if (recognized) {
                read_u8(ctx, &next_byte);  /* 消耗ModR/M字节 / Consume ModR/M byte */
                state->modRM = next_byte;
                state->hasModRM = DISASM_TRUE;
            }
        }
    }
    
    /* 检查是否为分组指令 / Check if group instruction */
    if (state->desc == NULL || state->desc->mnemonic == NULL) {
        /* 分组指令 - 需要 ModR/M 来解析 / Group instruction - need ModR/M to resolve */
        state->isGroupInst = DISASM_TRUE;
        state->desc = NULL;
        DBG_LAYER(2, "分组指令，等待 ModR/M 解析 / Group instruction, waiting for ModR/M");
    } else {
        state->isGroupInst = DISASM_FALSE;
        /* 额外的空指针检查 / Extra null pointer check */
        if (state->desc != NULL && state->desc->mnemonic != NULL) {
            DBG_LAYER(2, "找到描述符: %s / Found descriptor: %s", state->desc->mnemonic, state->desc->mnemonic);
        } else {
            DBG_LAYER(2, "找到描述符: (invalid) / Found descriptor: (invalid)");
        }
    }
    
    return DISASM_DECODE_OK;
}

/* ============================================================================
 * 第3层：操作数结构解析层 / Layer 3: Operand Structure Parsing Layer
 * ============================================================================ */

/* 计算位移长度 / Calculate displacement length */
static inline disasm_u8 calc_disp_len(disasm_u8 mod, disasm_u8 rm, disasm_bool hasSIB, disasm_u8 base) {
    /* Mod = 11: 寄存器操作数，无位移 / Mod = 11: register operand, no displacement */
    if (mod == 3) {
        return 0;
    }
    
    /* SIB base = 101 (EBP/RBP) 且 mod = 00: 需要 32 位位移 */
    /* SIB base = 101 and mod = 00: need 32-bit displacement */
    if (hasSIB && base == 5 && mod == 0) {
        return 4;
    }
    
    /* RIP-relative 或绝对地址: 需要 32 位位移 */
    /* RIP-relative or absolute address: need 32-bit displacement */
    if (rm == 5 && mod == 0) {
        return 4;
    }
    
    /* 根据 mod 字段确定位移长度 / Determine displacement length from mod field */
    switch (mod) {
        case 0: return 0;  /* 无位移 / No displacement */
        case 1: return 1;  /* 8 位位移 / 8-bit displacement */
        case 2: return 4;  /* 32 位位移 / 32-bit displacement */
        default: return 0;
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
                    /* push/pop等O编码指令无立即数 */
                    /* push/pop O-encoding instructions have no immediate */
                    return 0;
                default:
                    return 0;
            }
    }
}

static FORCE_INLINE disasm_decode_status_t layer3_parse_operands(
    disasm_decoder_ctx_t* ctx,
    decode_state_t* state
) {
    disasm_u8 byte;
    disasm_bool needModRM = DISASM_FALSE;
    
    DBG_LAYER(3, "开始解析操作数结构 / Start parsing operand structure");
    DBG_LAYER(3, "初始offset: %llu, bufferSize: %llu", ctx->offset, ctx->bufferSize);
    
    /* 清零操作数结构状态 / Clear operand structure state */
    /* 注意：hasModRM 可能在 Layer2 中已设置（如 0F 01 特殊指令），这里不清零 */
    /* Note: hasModRM may be set in Layer2 (e.g., 0F 01 special instructions), don't clear it here */
    state->hasSIB = DISASM_FALSE;
    state->dispLen = 0;
    state->displacement = 0;
    state->immLen = 0;
    state->immediate = 0;
    
    /* 3.1 判断是否需要 ModR/M / Determine if ModR/M is needed */
    DBG_LAYER(3, "Layer 3开始: offset=%llu, bufferSize=%llu", ctx->offset, ctx->bufferSize);
    DBG_LAYER(3, "检查ModR/M需求: hasVex=%d, isThreeByte=%d, opcode2=%02X, opcode3=%02X",
              state->hasVex, state->isThreeByte, state->opcode2, state->opcode3);
    if (state->hasVex) {
        /* VEX指令优先处理 / VEX instructions take precedence */
        /* VEX指令对应于SSE/AVX指令集，使用双字节操作码表 / VEX instructions correspond to SSE/AVX, use two-byte opcode table */
        /* VEX指令的操作码存储在opcode2中 / VEX instruction opcode stored in opcode2 */
        if (state->isThreeByte) {
            /* 三字节VEX指令使用0F38或0F3A映射，都需要ModR/M */
            needModRM = DISASM_TRUE;
            DBG_LAYER(3, "三字节VEX指令需要ModR/M / Three-byte VEX needs ModR/M");
        } else {
            needModRM = opcode_needs_modrm(state->opcode2, DISASM_TRUE);
            DBG_LAYER(3, "两字节VEX指令ModR/M需求: %d / Two-byte VEX needs ModR/M: %d", needModRM, needModRM);
        }
    } else if (state->isGroupInst) {
        /* 分组指令一定需要 ModR/M / Group instructions always need ModR/M */
        needModRM = DISASM_TRUE;
    } else if (state->desc != NULL) {
        /* 优先使用描述符中的编码信息（包括0F 01特殊指令）/ Use descriptor encoding info first (including 0F 01 special instructions) */
        needModRM = encoding_needs_modrm(state->desc->encoding);
        DBG_LAYER(3, "描述符指定ModR/M需求: %d / Descriptor ModR/M needed: %d", needModRM, needModRM);
    } else if (state->isTwoByte) {
        /* 两字节操作码：查表确定是否需要ModR/M / Two-byte opcodes: check table */
        needModRM = opcode_needs_modrm(state->opcode2, DISASM_TRUE);
        DBG_LAYER(3, "两字节操作码ModR/M需求: %d / Two-byte opcode needs ModR/M: %d", needModRM, needModRM);
    }
    
    /* 3.2 解析 ModR/M / Parse ModR/M */
    if (needModRM && !state->hasModRM) {
        /* 只有在还没有读取ModR/M的情况下才读取 */
        /* Only read ModR/M if not already read */
        if (!read_u8(ctx, &byte)) {
            TRACE_ERROR(ctx, DISASM_DECODE_INCOMPLETE, "Cannot read ModR/M byte");
            return DISASM_DECODE_INCOMPLETE;
        }
        state->modRM = byte;
        state->mod = (byte >> 6) & 0x03;
        state->reg = (byte >> 3) & 0x07;
        state->rm = byte & 0x07;
        state->hasModRM = DISASM_TRUE;
        
        DBG_LAYER(3, "ModR/M: %02X (mod=%d, reg=%d, rm=%d)", 
                  byte, state->mod, state->reg, state->rm);
    }
    
    /* 如果是分组指令，解析真实描述符 / If group instruction, resolve real descriptor */
    if (state->isGroupInst && state->hasModRM) {
        const disasm_inst_desc_t* found = NULL;
        if (state->isThreeByte) {
            /* 三字节操作码 / Three-byte opcode */
            found = disasm_lookup_opcode3_modrm(state->opcode2, state->opcode3, state->modRM, &state->instCopy);
        } else if (state->isTwoByte) {
            found = disasm_lookup_opcode2_modrm(state->opcode2, state->modRM, &state->instCopy);
        } else {
            found = disasm_lookup_modrm(state->opcode, state->modRM);
        }
        
        if (found != NULL) {
            /* 复制描述符到本地存储 / Copy descriptor to local storage */
            memcpy(&state->descCopy, found, sizeof(disasm_inst_desc_t));
            state->desc = &state->descCopy;
            state->isGroupInst = DISASM_FALSE;
            DBG_LAYER(3, "分组指令解析为: %s / Group instruction resolved to: %s",
                      found->mnemonic ? found->mnemonic : "(null)");
            
            /* 特殊处理: VEX 0F 72/73 Group 指令 */
            /* Special handling: VEX 0F 72/73 Group instructions */
            if (state->hasVex && state->isTwoByte && 
                (state->opcode2 == 0x72 || state->opcode2 == 0x73)) {
                /* VEX 0F 72/73: 添加 'v' 前缀并设置正确的操作数大小 */
                /* VEX 0F 72/73: add 'v' prefix and set correct operand size */
                static char vex_mnemonic[16];
                const char* base_mnemonic = state->descCopy.mnemonic;
                if (base_mnemonic && base_mnemonic[0] != 'v') {
#ifdef SYMBOL_PARSER_KERNEL_MODE
                    /* 内核模式：手动拼接字符串 / Kernel mode: manual string concatenation */
                    vex_mnemonic[0] = 'v';
                    vex_mnemonic[1] = '\0';
                    size_t base_len = strlen(base_mnemonic);
                    if (base_len < sizeof(vex_mnemonic) - 1) {
                        memcpy(vex_mnemonic + 1, base_mnemonic, base_len + 1);
                    }
#else
                    snprintf(vex_mnemonic, sizeof(vex_mnemonic), "v%s", base_mnemonic);
#endif
                    state->descCopy.mnemonic = vex_mnemonic;
                }
                /* 设置操作数大小为 YMM (如果 L=1) 或 XMM (如果 L=0) */
                /* Set operand size to YMM (if L=1) or XMM (if L=0) */
                state->descCopy.opSize = state->vexL ? DISASM_SIZE_YMM : DISASM_SIZE_XMM;
                /* 设置编码为 RMI，以便后续操作数解析能正确处理 VEX 3操作数 */
                /* Set encoding to RMI so operand parsing handles VEX 3-operand correctly */
                state->descCopy.encoding = DISASM_ENC_RMI;
            }
            
            /* 特殊处理: F3 0F 7E = movq xmm, xmm/m64 */
            /* Special handling: F3 0F 7E = movq xmm, xmm/m64 */
            /* 注意: F3前缀在opcode解析时已经被清除，所以不检查hasRep */
            /* Note: F3 prefix was cleared during opcode parsing, so don't check hasRep */
            if (state->isTwoByte && state->opcode2 == 0x7E && 
                !state->hasOpSize && !state->hasRepne) {
                /* F3 0F 7E: 使用movq而不是movd */
                /* F3 0F 7E: use movq instead of movd */
                /* F3 0F 7E是RM编码: xmm目标, 内存源 */
                /* F3 0F 7E is RM encoding: xmm dest, memory source */
                state->descCopy.mnemonic = "movq";
                state->descCopy.encoding = DISASM_ENC_RM;  /* RM编码: reg=dest, rm=source */
                state->descCopy.opSize = DISASM_SIZE_XMM;  /* 目标操作数大小: XMM */
                state->descCopy.immSize = DISASM_SIZE_QWORD;  /* 源操作数大小: 64位 */
                state->desc = &state->descCopy;
                DBG_LAYER(3, "F3 0F 7E: 覆盖为movq / F3 0F 7E: override to movq");
            }
            
            /* 特殊处理: 0F 16 根据前缀改变指令 */
            /* Special handling: 0F 16 changes instruction based on prefix */
            if (state->isTwoByte && state->opcode2 == 0x16) {
                if (state->mod == 3) {
                    /* mod=3: movlhps xmm, xmm (无66前缀) 或 movhps xmm, xmm (有66前缀但mod=3) */
                    /* 实际上movhpd没有mod=3形式，所以mod=3时总是movlhps */
                    state->descCopy.mnemonic = "movlhps";
                    state->descCopy.encoding = DISASM_ENC_RM;
                    state->descCopy.opSize = DISASM_SIZE_XMM;
                    state->desc = &state->descCopy;
                    DBG_LAYER(3, "0F 16 mod=3: 覆盖为movlhps / 0F 16 mod=3: override to movlhps");
                }
                /* 注意: 66 0F 16 (mod!=3) 已在f066_opcode2_table中处理为movhpd */
                /* Note: 66 0F 16 (mod!=3) is already handled in f066_opcode2_table as movhpd */
            }
            
            /* 特殊处理: 0F 2A/2E/2F 根据前缀改变指令 */
            /* Special handling: 0F 2A/2E/2F change instruction based on prefix */
            if (state->isTwoByte && state->opcode2 == 0x2A) {
                /* 0F 2A: cvtpi2ps (默认) */
                /* F2 0F 2A: cvtsi2sd (scalar int to double) */
                /* F3 0F 2A: cvtsi2ss (scalar int to single) */
                if (state->hasRepne) {
                    state->descCopy.mnemonic = "cvtsi2sd";
                    state->descCopy.opSize = DISASM_SIZE_XMM;
                    state->desc = &state->descCopy;
                    DBG_LAYER(3, "F2 0F 2A: 覆盖为cvtsi2sd / F2 0F 2A: override to cvtsi2sd");
                } else if (state->hasRep) {
                    state->descCopy.mnemonic = "cvtsi2ss";
                    state->descCopy.opSize = DISASM_SIZE_XMM;
                    state->desc = &state->descCopy;
                    DBG_LAYER(3, "F3 0F 2A: 覆盖为cvtsi2ss / F3 0F 2A: override to cvtsi2ss");
                }
            } else if (state->isTwoByte && state->opcode2 == 0x2E) {
                /* 0F 2E: ucomiss (默认) */
                /* 66 0F 2E: ucomisd (unordered compare scalar double) */
                if (state->hasOpSize) {
                    state->descCopy.mnemonic = "ucomisd";
                    state->descCopy.opSize = DISASM_SIZE_XMM;
                    state->desc = &state->descCopy;
                    DBG_LAYER(3, "66 0F 2E: 覆盖为ucomisd / 66 0F 2E: override to ucomisd");
                }
            } else if (state->isTwoByte && state->opcode2 == 0x2F) {
                /* 0F 2F: comiss (默认) */
                /* 66 0F 2F: comisd (compare scalar double) */
                if (state->hasOpSize) {
                    state->descCopy.mnemonic = "comisd";
                    state->descCopy.opSize = DISASM_SIZE_XMM;
                    state->desc = &state->descCopy;
                    DBG_LAYER(3, "66 0F 2F: 覆盖为comisd / 66 0F 2F: override to comisd");
                }
            }
            
            /* 特殊处理: 66 0F 38 F5 = WRUSSQ (用户模式影子栈写入) */
            /* Special handling: 66 0F 38 F5 = WRUSSQ (User Shadow Stack Write) */
            if (state->isThreeByte && state->opcode2 == 0x38 && state->opcode3 == 0xF5 &&
                state->hasOpSize) {
                /* 66 0F 38 F5: WRUSSQ - 需要操作数大小前缀 */
                /* 66 0F 38 F5: WRUSSQ - requires operand size prefix */
                state->descCopy.mnemonic = "wrussq";
                state->descCopy.encoding = DISASM_ENC_MR;  /* MR编码: modrm=dest, reg=source */
                    state->descCopy.opSize = DISASM_SIZE_QWORD;  /* 操作数大小: 64位 */
                    state->desc = &state->descCopy;
                    DBG_LAYER(3, "66 0F 38 F5: 覆盖为wrussq / 66 0F 38 F5: override to wrussq");
                }
                
                /* 特殊处理: 66 0F AE = CLFLUSHOPT/CLWB (缓存行刷新优化/写回) */
                /* Special handling: 66 0F AE = CLFLUSHOPT/CLWB (Cache Line Flush Optimized/Write Back) */
                if (state->isTwoByte && state->opcode2 == 0xAE && state->hasOpSize) {
                    /* 66 0F AE: 根据reg字段区分不同指令 */
                    /* 66 0F AE: distinguish different instructions based on reg field */
                    disasm_u8 reg = (state->modRM >> 3) & 0x07;
                    if (reg == 6) {
                        /* reg=6: clwb (有66前缀) 而不是 xsaveopt */
                        /* reg=6: clwb (with 66 prefix) instead of xsaveopt */
                        state->descCopy.mnemonic = "clwb";
                        state->desc = &state->descCopy;
                        DBG_LAYER(3, "66 0F AE reg=6: 覆盖为clwb / 66 0F AE reg=6: override to clwb");
                    } else if (reg == 7) {
                        /* reg=7: clflushopt (有66前缀) 而不是 clflush */
                        /* reg=7: clflushopt (with 66 prefix) instead of clflush */
                        state->descCopy.mnemonic = "clflushopt";
                        state->desc = &state->descCopy;
                        DBG_LAYER(3, "66 0F AE reg=7: 覆盖为clflushopt / 66 0F AE reg=7: override to clflushopt");
                    }
                }
            } else {
                TRACE_ERROR(ctx, DISASM_DECODE_INVALID_OPCODE, "Cannot resolve group instruction");
                return DISASM_DECODE_INVALID_OPCODE;
            }
        }
   // }
    
    /* 3.3 解析 SIB / Parse SIB */
    if (state->hasModRM && state->mod != 3 && state->rm == 4) {
        /* 需要 SIB (rm = 4) / Need SIB (rm = 4) */
        if (!read_u8(ctx, &byte)) {
            TRACE_ERROR(ctx, DISASM_DECODE_INCOMPLETE, "Cannot read SIB byte");
            return DISASM_DECODE_INCOMPLETE;
        }
        state->sib = byte;
        state->scale = 1 << ((byte >> 6) & 0x03);
        state->index = (byte >> 3) & 0x07;
        state->base = byte & 0x07;
        state->hasSIB = DISASM_TRUE;
        
        DBG_LAYER(3, "SIB: %02X (scale=%d, index=%d, base=%d)", 
                  byte, state->scale, state->index, state->base);
    }
    
    /* 3.4 解析位移 / Parse displacement */
    /* 只有需要ModR/M的指令才有位移 / Only instructions that need ModR/M have displacement */
    if (needModRM) {
        state->dispLen = calc_disp_len(state->mod, state->rm, state->hasSIB, state->base);
        if (state->dispLen > 0) {
            if (!has_bytes(ctx, state->dispLen)) {
                TRACE_ERROR(ctx, DISASM_DECODE_INCOMPLETE, "Incomplete displacement");
                return DISASM_DECODE_INCOMPLETE;
            }
            
            state->displacement = 0;
            for (disasm_u8 i = 0; i < state->dispLen; i++) {
                read_u8(ctx, &byte);
                state->displacement |= ((disasm_s64)byte << (i * 8));
            }
            
            /* 符号扩展位移 / Sign-extend displacement */
            if (state->dispLen == 1) {
                /* 8位位移符号扩展到64位 / Sign-extend 8-bit to 64-bit */
                state->displacement = (disasm_s8)state->displacement;
            } else if (state->dispLen == 4) {
                /* 32位位移符号扩展到64位 / Sign-extend 32-bit to 64-bit */
                state->displacement = (disasm_s32)state->displacement;
            }
            
            DBG_LAYER(3, "位移 / Displacement: %016llX (%d bytes)", state->displacement, state->dispLen);
        }
    }
    
    /* 3.5 解析立即数或MOFFS地址 / Parse immediate or MOFFS address */
    DBG_LAYER(3, "检查state->desc: %p, opcode: %02X, hasAddrSize: %d", state->desc, state->opcode, state->hasAddrSize);
    if (state->desc != NULL) {
        DBG_LAYER(3, "state->desc->mnemonic: %s, encoding: %d", state->desc->mnemonic, state->desc->encoding);
        disasm_bool hasRexW = (state->hasRex && (state->rex & 0x08)) ? DISASM_TRUE : DISASM_FALSE;
        
        /* 处理MOFFS编码（A0-A3指令）/ Handle MOFFS encoding (A0-A3 instructions) */
        if (state->desc->encoding == DISASM_ENC_MOFFS) {
            DBG_LAYER(3, "进入MOFFS处理分支，hasAddrSize: %d", state->hasAddrSize);
            /* MOFFS地址长度：64位模式下默认64位，有67h前缀时为32位 */
            /* MOFFS address length: default 64-bit in 64-bit mode, 32-bit with 67h prefix */
            disasm_u8 moffsLen = state->hasAddrSize ? 4 : 8;
            DBG_LAYER(3, "moffsLen: %d, ctx->offset: %llu, bufferSize: %llu", moffsLen, ctx->offset, ctx->bufferSize);
            
            /* 强制使用8字节moffs，因为我们在64位模式下 */
            moffsLen = 8;
            DBG_LAYER(3, "强制使用8字节moffs: %d", moffsLen);
            
            if (!has_bytes(ctx, moffsLen)) {
                TRACE_ERROR(ctx, DISASM_DECODE_INCOMPLETE, "Incomplete MOFFS address");
                return DISASM_DECODE_INCOMPLETE;
            }
            
            state->displacement = 0;
            for (disasm_u8 i = 0; i < moffsLen; i++) {
                read_u8(ctx, &byte);
                state->displacement |= ((disasm_s64)byte << (i * 8));
                DBG_LAYER(3, "读取字节 %d: 0x%02X, displacement: 0x%016llX", i, byte, state->displacement);
            }
            state->dispLen = moffsLen;
            
            DBG_LAYER(3, "MOFFS地址 / MOFFS address: %016llX (%d bytes)", state->displacement, moffsLen);
        } else {
            /* 普通立即数 / Normal immediate */
            /* VEX指令使用正确的操作码 / VEX instructions use correct opcode */
            disasm_u8 opcodeForImm;
            if (state->hasVex) {
                /* VEX指令: 三字节使用opcode3，两字节使用opcode2 / VEX: three-byte uses opcode3, two-byte uses opcode2 */
                opcodeForImm = state->isThreeByte ? state->opcode3 : state->opcode2;
            } else {
                opcodeForImm = state->opcode;
            }
            state->immLen = calc_imm_len(state->desc->immSize, state->desc->encoding, 
                                         opcodeForImm, state->hasOpSize, hasRexW);
            
            if (state->immLen > 0) {
                if (!has_bytes(ctx, state->immLen)) {
                    TRACE_ERROR(ctx, DISASM_DECODE_INCOMPLETE, "Incomplete immediate");
                    return DISASM_DECODE_INCOMPLETE;
                }
                
                state->immediate = 0;
                for (disasm_u8 i = 0; i < state->immLen; i++) {
                    read_u8(ctx, &byte);
                    state->immediate |= ((disasm_s64)byte << (i * 8));
                }
                
                DBG_LAYER(3, "立即数 / Immediate: %016llX (%d bytes)", state->immediate, state->immLen);
            }
        }
    }
    
    /* 3.5b 处理VEX指令的立即数 / Handle VEX instruction immediates */
    /* VEX指令的立即数处理独立于描述符 / VEX immediate handling is independent of descriptor */
    /* 注意：如果3.5a已经读取了立即数，这里不再读取 / Note: if 3.5a already read immediate, skip here */
    if (state->hasVex && state->immLen == 0) {
        /* 某些VEX指令有立即数 / Some VEX instructions have immediates */
        disasm_u8 vexImmLen = 0;
        /* VEX指令的操作码存储在opcode2中 / VEX instruction opcode stored in opcode2 */
        disasm_u8 vexOpcode = state->isThreeByte ? state->opcode3 : state->opcode2;
        
        switch (vexOpcode) {
            case 0x18: /* VINSERTF128 - 1 byte immediate */
            case 0x46: /* VPERM2I128 - 1 byte immediate */
            case 0x44: /* VPCLMULQDQ - 1 byte immediate */
                vexImmLen = 1;
                DBG_LAYER(3, "VEX opcode %02X needs 1 byte immediate", vexOpcode);
                break;
            case 0x73: /* VPSRLQ/VPSLLQ等 - 1 byte immediate */
                if (state->hasModRM) {
                    disasm_u8 reg = (state->modRM >> 3) & 0x07;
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
                TRACE_ERROR(ctx, DISASM_DECODE_INCOMPLETE, "Incomplete VEX immediate");
                return DISASM_DECODE_INCOMPLETE;
            }
            
            state->immediate = 0;
            for (disasm_u8 i = 0; i < vexImmLen; i++) {
                read_u8(ctx, &byte);
                state->immediate |= ((disasm_s64)byte << (i * 8));
            }
            state->immLen = vexImmLen;
            
            DBG_LAYER(3, "VEX立即数 / VEX Immediate: %016llX (%d bytes)", state->immediate, state->immLen);
        }
    }
    
    /* 3.6 计算总长度 / Calculate total length */
    {
        disasm_u8 opcodeLen;
        if (state->hasVex) {
            /* VEX指令: 操作码就是VEX后的那个字节 / VEX: opcode is the byte after VEX */
            opcodeLen = 1;  /* VEX映射只需要1字节操作码 */
        } else if (state->isThreeByte) {
            opcodeLen = 3;  /* 0F 38 xx 或 0F 3A xx */
        } else if (state->isTwoByte) {
            opcodeLen = 2;  /* 0F xx */
        } else {
            opcodeLen = 1;  /* xx */
        }
        state->length = state->prefixCount + 
                        opcodeLen +
                        (state->hasModRM ? 1 : 0) +
                        (state->hasSIB ? 1 : 0) +
                        state->dispLen +
                        state->immLen;
        
        DBG_LAYER(3, "长度计算: prefix=%d, opcode=%d, modrm=%d, sib=%d, disp=%d, imm=%d, total=%d",
                  state->prefixCount, opcodeLen, (state->hasModRM ? 1 : 0), 
                  (state->hasSIB ? 1 : 0), state->dispLen, state->immLen, state->length);
        
        if (state->hasVex) {
            DBG_LAYER(3, "VEX详情: hasVex=%d, vexLen=%d, opcode2=%02X, isTwoByte=%d, isThreeByte=%d",
                      state->hasVex, state->vexLen, state->opcode2, state->isTwoByte, state->isThreeByte);
        }
    }
    DBG_LAYER(3, "总长度 / Total length: %d bytes", state->length);
    
    return DISASM_DECODE_OK;
}

/* ============================================================================
 * 第4层：语义解析层 / Layer 4: Semantic Parsing Layer
 * ============================================================================ */

/* REX 前缀扩展 / REX prefix extension */
static FORCE_INLINE void apply_rex_extension(decode_state_t* state, disasm_inst_t* inst) {
    if (!state->hasRex) return;
    
    disasm_u8 rex_r = (state->rex >> 2) & 0x01; /* 扩展 reg 字段 / Extend reg field */
    disasm_u8 rex_x = (state->rex >> 1) & 0x01; /* 扩展 index 字段 / Extend index field */
    disasm_u8 rex_b = state->rex & 0x01;        /* 扩展 rm/base 字段 / Extend rm/base field */
    
    /* 应用扩展 / Apply extensions */
    if (state->hasModRM) {
        inst->reg = (state->reg & 0x07) | (rex_r << 3);
        inst->rm = (state->rm & 0x07) | (rex_b << 3);
    }
    
    if (state->hasSIB) {
        inst->index = (state->index & 0x07) | (rex_x << 3);
        inst->base = (state->base & 0x07) | (rex_b << 3);
    }
    
    DBG_LAYER(4, "REX 扩展应用 / REX extension applied (r=%d, x=%d, b=%d)", rex_r, rex_x, rex_b);
}

/* 将段前缀字节转换为段寄存器枚举 / Convert segment prefix byte to segment register enum */
static disasm_reg_t segment_prefix_to_reg(disasm_u8 segment) {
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
static disasm_mem_size_t get_effective_op_size(decode_state_t* state) {
    disasm_mem_size_t opSize = state->desc->opSize;
    
    /* REX.W前缀将操作数大小改为64位（对于字符串指令等） */
    /* REX.W prefix changes operand size to 64-bit (for string instructions etc.) */
    if (state->hasRex && (state->rex & 0x08)) {
        return DISASM_SIZE_QWORD;
    }
    
    /* 66前缀将32位操作数大小改为16位 / 66 prefix changes 32-bit operand size to 16-bit */
    if (state->hasOpSize && opSize == DISASM_SIZE_DWORD) {
        return DISASM_SIZE_WORD;
    }
    
    return opSize;
}

static disasm_reg_t get_reg_by_size(disasm_u8 regCode, disasm_mem_size_t size, disasm_bool hasRexW) {
    /* 如果有REX.W前缀，强制使用64位寄存器 / If REX.W prefix present, force 64-bit registers */
    if (hasRexW) {
        return (disasm_reg_t)(DISASM_REG_RAX + regCode);
    }
    
    switch (size) {
        case DISASM_SIZE_BYTE:
            /* 8位寄存器: AL, CL, DL, BL, AH, CH, DH, BH, SPL, BPL, SIL, DIL, R8B-R15B */
            if (regCode >= 4 && regCode <= 7) {
                /* AH, CH, DH, BH */
                return (disasm_reg_t)(DISASM_REG_AH + (regCode - 4));
            }
            return (disasm_reg_t)(DISASM_REG_AL + regCode);
        case DISASM_SIZE_WORD:
            /* 16位寄存器: AX, CX, DX, BX, SP, BP, SI, DI, R8W-R15W */
            return (disasm_reg_t)(DISASM_REG_AX + regCode);
        case DISASM_SIZE_DWORD:
            /* 32位寄存器: EAX, ECX, EDX, EBX, ESP, EBP, ESI, EDI, R8D-R15D */
            return (disasm_reg_t)(DISASM_REG_EAX + regCode);
        case DISASM_SIZE_XMM:
            /* XMM寄存器: XMM0-XMM15 */
            return (disasm_reg_t)(DISASM_REG_XMM0 + regCode);
        case DISASM_SIZE_QWORD:
        default:
            /* 64位寄存器: RAX, RCX, RDX, RBX, RSP, RBP, RSI, RDI, R8-R15 */
            return (disasm_reg_t)(DISASM_REG_RAX + regCode);
    }
}

/* 设置内存操作数 / Set memory operand */
static FORCE_INLINE void set_memory_operand(decode_state_t* state, disasm_inst_t* inst, disasm_operand_t* op, disasm_reg_t segmentReg) {
    op->type = DISASM_OP_MEM;
    
    if (state->hasSIB) {
        /* SIB base = 101 (EBP/RBP) 且 mod = 00: 绝对地址，无基址寄存器 */
        /* SIB base = 101 and mod = 00: absolute address, no base register */
        if (state->base == 5 && state->mod == 0) {
            op->mem.base = DISASM_REG_NONE;
        } else {
            op->mem.base = (disasm_reg_t)(DISASM_REG_RAX + inst->base);
        }
        /* SIB index = 100: 无索引寄存器 */
        /* SIB index = 100: no index register */
        if (state->index == 4) {
            op->mem.index = DISASM_REG_NONE;
        } else {
            op->mem.index = (disasm_reg_t)(DISASM_REG_RAX + inst->index);
        }
        op->mem.scale = state->scale;
    } else {
        /* 没有SIB时，rm字段就是基址寄存器 */
        /* Without SIB, rm field is the base register */
        /* 但 rm = 5 且 mod = 0 时是RIP相对或绝对地址 */
        /* But rm = 5 and mod = 0 is RIP-relative or absolute address */
        if (state->rm == 5 && state->mod == 0) {
            op->mem.base = DISASM_REG_NONE;
        } else {
            op->mem.base = (disasm_reg_t)(DISASM_REG_RAX + inst->rm);
        }
        op->mem.index = DISASM_REG_NONE;
        op->mem.scale = 1;
    }
    
    op->mem.disp = (disasm_s32)state->displacement;
    op->mem.segment = segmentReg;
    
    /* 设置指令的位移大小 / Set instruction's displacement size */
    inst->dispSize = state->dispLen;
}

/* 设置操作数 / Set operands */
static FORCE_INLINE void set_operands(decode_state_t* state, disasm_inst_t* inst) {
    disasm_operand_t* op1 = &inst->operands[0];
    disasm_operand_t* op2 = &inst->operands[1];
    disasm_operand_t* op3 = &inst->operands[2];
    disasm_operand_t* op4 = &inst->operands[3];
    disasm_reg_t segmentReg = DISASM_REG_NONE;
    
    /* 清零操作数 / Clear operands */
    memset(inst->operands, 0, sizeof(inst->operands));
    inst->operandCount = 0;
    
    /* 获取段寄存器（如果有段前缀）/ Get segment register (if segment prefix present) */
    if (state->segment != 0) {
        segmentReg = segment_prefix_to_reg(state->segment);
    }
    
    if (state->desc == NULL) {
        DBG_LAYER(4, "无描述符，跳过操作数设置 / No descriptor, skip operand setup");
        return;
    }
    
    switch (state->desc->encoding) {
        case DISASM_ENC_NONE:
            /* 无操作数 / No operands */
            /* 特殊处理: movs/movsb/movsw/movsd/movsq 指令 */
            /* Special handling: movs/movsb/movsw/movsd/movsq instructions */
            if (state->opcode == 0xA4 || state->opcode == 0xA5) {
                /* A4 = movsb (byte), A5 = movs (word/dword/qword) */
                /* 根据操作数大小设置正确的助记符 */
                /* Set correct mnemonic based on operand size */
                disasm_mem_size_t opSize = get_effective_op_size(state);
                if (state->hasRex && (state->rex & 0x08)) {
                    opSize = DISASM_SIZE_QWORD;  /* REX.W = 64-bit */
                }
                switch (opSize) {
                    case DISASM_SIZE_BYTE:
                        inst->mnemonic = "movsb"; inst->mnemonicLen = 5;
                        break;
                    case DISASM_SIZE_WORD:
                        inst->mnemonic = "movsw"; inst->mnemonicLen = 5;
                        break;
                    case DISASM_SIZE_DWORD:
                        inst->mnemonic = "movsd"; inst->mnemonicLen = 5;
                        break;
                    case DISASM_SIZE_QWORD:
                        inst->mnemonic = "movsq"; inst->mnemonicLen = 5;
                        break;
                    default:
                        break;
                }
            }
            /* 特殊处理: in/out 固定端口指令 */
            /* Special handling: in/out fixed port instructions */
            else if (state->opcode == 0xEC) {
                /* EC: in al, dx - 从DX端口读取字节到AL */
                /* op1: AL (目标), op2: DX (源端口) */
                op1->type = DISASM_OP_REG;
                op1->reg = DISASM_REG_AL;
                op1->size = DISASM_SIZE_BYTE;
                op2->type = DISASM_OP_REG;
                op2->reg = DISASM_REG_DX;
                op2->size = DISASM_SIZE_WORD;
                inst->operandCount = 2;
            }
            else if (state->opcode == 0xED) {
                /* ED: in eax, dx - 从DX端口读取dword到EAX */
                /* 66 ED: in ax, dx - 从DX端口读取word到AX */
                /* op1: EAX/AX (目标), op2: DX (源端口) */
                op1->type = DISASM_OP_REG;
                if (state->hasOpSize) {
                    /* 66前缀: 16位 */
                    op1->reg = DISASM_REG_AX;
                    op1->size = DISASM_SIZE_WORD;
                } else {
                    /* 默认: 32位 */
                    op1->reg = DISASM_REG_EAX;
                    op1->size = DISASM_SIZE_DWORD;
                }
                op2->type = DISASM_OP_REG;
                op2->reg = DISASM_REG_DX;
                op2->size = DISASM_SIZE_WORD;
                inst->operandCount = 2;
            }
            else if (state->opcode == 0xEE) {
                /* EE: out dx, al - 将AL字节写入DX端口 */
                /* op1: DX (目标端口), op2: AL (源) */
                op1->type = DISASM_OP_REG;
                op1->reg = DISASM_REG_DX;
                op1->size = DISASM_SIZE_WORD;
                op2->type = DISASM_OP_REG;
                op2->reg = DISASM_REG_AL;
                op2->size = DISASM_SIZE_BYTE;
                inst->operandCount = 2;
            }
            else if (state->opcode == 0xEF) {
                /* EF: out dx, eax - 将EAX dword写入DX端口 */
                /* 66 EF: out dx, ax - 将AX word写入DX端口 */
                /* op1: DX (目标端口), op2: EAX/AX (源) */
                op1->type = DISASM_OP_REG;
                op1->reg = DISASM_REG_DX;
                op1->size = DISASM_SIZE_WORD;
                op2->type = DISASM_OP_REG;
                if (state->hasOpSize) {
                    /* 66前缀: 16位 */
                    op2->reg = DISASM_REG_AX;
                    op2->size = DISASM_SIZE_WORD;
                } else {
                    /* 默认: 32位 */
                    op2->reg = DISASM_REG_EAX;
                    op2->size = DISASM_SIZE_DWORD;
                }
                inst->operandCount = 2;
            }
            /* 特殊处理: monitorx 和 mwaitx 指令的隐含操作数 */
            /* Special handling: monitorx and mwaitx implicit operands */
            else if (state->isTwoByte && state->opcode2 == 0x01 && state->desc != NULL &&
                     state->desc->mnemonic != NULL) {
                if (strcmp(state->desc->mnemonic, "monitorx") == 0) {
                    /* monitorx rax, rcx, rdx */
                    op1->type = DISASM_OP_REG;
                    op1->reg = DISASM_REG_RAX;
                    op1->size = DISASM_SIZE_QWORD;
                    op2->type = DISASM_OP_REG;
                    op2->reg = DISASM_REG_RCX;
                    op2->size = DISASM_SIZE_QWORD;
                    op3->type = DISASM_OP_REG;
                    op3->reg = DISASM_REG_RDX;
                    op3->size = DISASM_SIZE_QWORD;
                    inst->operandCount = 3;
                } else if (strcmp(state->desc->mnemonic, "mwaitx") == 0) {
                    /* mwaitx rax, rcx, rbx */
                    op1->type = DISASM_OP_REG;
                    op1->reg = DISASM_REG_RAX;
                    op1->size = DISASM_SIZE_QWORD;
                    op2->type = DISASM_OP_REG;
                    op2->reg = DISASM_REG_RCX;
                    op2->size = DISASM_SIZE_QWORD;
                    op3->type = DISASM_OP_REG;
                    op3->reg = DISASM_REG_RBX;
                    op3->size = DISASM_SIZE_QWORD;
                    inst->operandCount = 3;
                }
            }
            break;
            
        case DISASM_ENC_I:
            /* 立即数操作数 / Immediate operand
             * 对于0x04/0x05 (add al/eax, imm), 0x24/0x25 (and al/eax, imm)等指令
             * 需要添加隐含的寄存器操作数
             */
            if (state->opcode == 0x04 || state->opcode == 0x05 ||
                state->opcode == 0x14 || state->opcode == 0x15 ||
                state->opcode == 0x24 || state->opcode == 0x25 ||
                state->opcode == 0xA8 || state->opcode == 0xA9 ||
                state->opcode == 0x0C || state->opcode == 0x0D ||
                state->opcode == 0x1C || state->opcode == 0x1D ||
                state->opcode == 0x2C || state->opcode == 0x2D ||
                state->opcode == 0x34 || state->opcode == 0x35 ||
                state->opcode == 0x3C || state->opcode == 0x3D) {
                /* AL/AX/EAX/RAX与立即数运算指令 - 隐含AL/AX/EAX/RAX寄存器 */
                /* 0x0C/0x0D: or al/eax, imm */
                /* 0x1C/0x1D: sbb al/eax, imm */
                /* 0x24/0x25: and al/eax, imm */
                /* 0x2C/0x2D: sub al/eax, imm */
                /* 0x34/0x35: xor al/eax, imm */
                /* 0x3C/0x3D: cmp al/eax, imm */
                /* 0xA8/0xA9: test al/eax, imm */
                /* 使用有效操作数大小（考虑66前缀） */
                /* Use effective operand size (considering 66 prefix) */
                disasm_mem_size_t effOpSize = get_effective_op_size(state);
                op1->type = DISASM_OP_REG;
                op1->reg = get_reg_by_size(0, effOpSize, state->hasRex && (state->rex & 0x08));
                op1->size = (disasm_u8)effOpSize;
                
                op2->type = DISASM_OP_IMM;
                op2->imm = state->immediate;
                op2->size = state->immLen;
                inst->operandCount = 2;
            } else if (state->opcode == 0x6A) {
                /* 6A: PUSH imm8 - 需要符号扩展到64位 */
                /* 6A: PUSH imm8 - needs sign extension to 64-bit */
                op1->type = DISASM_OP_IMM;
                /* 符号扩展8位立即数到64位 */
                /* Sign extend 8-bit immediate to 64-bit */
                op1->imm = (disasm_s64)((disasm_s8)(state->immediate & 0xFF));
                op1->size = DISASM_SIZE_QWORD;  /* push在64位模式下始终是64位 */
                inst->operandCount = 1;
            } else if (state->opcode == 0x68) {
                /* 68: PUSH imm16/32 - 需要符号扩展到64位 */
                /* 68: PUSH imm16/32 - needs sign extension to 64-bit */
                op1->type = DISASM_OP_IMM;
                if (state->immLen == 2) {
                    /* 16位立即数符号扩展到64位 */
                    op1->imm = (disasm_s64)((disasm_s16)(state->immediate & 0xFFFF));
                } else {
                    /* 32位立即数符号扩展到64位 */
                    op1->imm = (disasm_s64)((disasm_s32)(state->immediate & 0xFFFFFFFF));
                }
                op1->size = DISASM_SIZE_QWORD;
                inst->operandCount = 1;
            } else if (state->desc->category == DISASM_CAT_CONTROL_TRANSFER &&
                       state->opcode != 0xCD && state->opcode != 0xCC && state->opcode != 0xCE) {
                /* 控制转移指令（跳转/调用）- 使用相对地址 / Control transfer instructions (jump/call) - use relative address */
                /* 排除 int (0xCD), int3 (0xCC), into (0xCE) - 它们使用立即数而非相对地址 */
                /* Exclude int (0xCD), int3 (0xCC), into (0xCE) - they use immediate not relative address */
                op1->type = DISASM_OP_REL;
                op1->size = state->immLen;
                /* 计算目标地址：当前指令地址 + 指令长度 + 相对偏移 / Calculate target address: current address + instruction length + relative offset */
                LONG64 relOffset;
                if (state->immLen == 1) {
                    /* 8位相对偏移，符号扩展 / 8-bit relative offset, sign-extend */
                    relOffset = (LONG64)((disasm_s8)(state->immediate & 0xFF));
                } else {
                    /* 32位相对偏移，符号扩展 / 32-bit relative offset, sign-extend */
                    relOffset = (LONG64)((disasm_s32)(state->immediate & 0xFFFFFFFF));
                }
                op1->rel.target = (disasm_s32)(inst->address + inst->length + relOffset);
                op1->rel.offset = (disasm_s32)relOffset;
                inst->operandCount = 1;
            } else {
                /* 其他I编码指令 */
                op1->type = DISASM_OP_IMM;
                op1->imm = state->immediate;
                op1->size = state->immLen;
                inst->operandCount = 1;
            }
            break;
            
        case DISASM_ENC_O:
            /* 操作码中的寄存器 / Register in opcode */
            op1->type = DISASM_OP_REG;
            {
                /* 对于双字节操作码，使用opcode2；否则使用opcode */
                /* For two-byte opcodes, use opcode2; otherwise use opcode */
                disasm_u8 opcodeByte = state->isTwoByte ? state->opcode2 : state->opcode;
                disasm_u8 regCode = opcodeByte & 0x07;
                DBG_LAYER(4, "O编码: isTwoByte=%d, opcode=0x%02X, opcode2=0x%02X, hasRex=%d, rex=0x%02X, regCode=%d", 
                          state->isTwoByte, state->opcode, state->opcode2, state->hasRex, state->rex, regCode);
                if (state->hasRex) {
                    regCode = regCode | ((state->rex & 0x01) << 3);
                    DBG_LAYER(4, "O编码: REX扩展后 regCode=%d", regCode);
                }
                
                /* 获取实际的操作数大小，考虑66前缀和REX.W前缀 */
                /* Get effective operand size considering 66 prefix and REX.W prefix */
                disasm_mem_size_t opSize = get_effective_op_size(state);
                if (state->hasRex && (state->rex & 0x08)) {
                    /* REX.W前缀将操作数大小提升为64位 / REX.W prefix promotes operand size to 64-bit */
                    opSize = DISASM_SIZE_QWORD;
                }
                
                /* 根据操作数大小选择寄存器类型 / Select register type based on operand size */
                switch (opSize) {
                    case DISASM_SIZE_BYTE:
                        if (regCode >= 4 && regCode <= 7 && !state->hasRex) {
                            /* AH, CH, DH, BH (no REX) */
                            op1->reg = (disasm_reg_t)(DISASM_REG_AH + (regCode - 4));
                        } else {
                            /* AL, CL, DL, BL, SPL, BPL, SIL, DIL, R8B-R15B */
                            op1->reg = (disasm_reg_t)(DISASM_REG_AL + regCode);
                        }
                        break;
                    case DISASM_SIZE_WORD:
                        op1->reg = (disasm_reg_t)(DISASM_REG_AX + regCode);
                        break;
                    case DISASM_SIZE_DWORD:
                        op1->reg = (disasm_reg_t)(DISASM_REG_EAX + regCode);
                        break;
                    case DISASM_SIZE_QWORD:
                    default:
                        op1->reg = (disasm_reg_t)(DISASM_REG_RAX + regCode);
                        break;
                }
            }
            op1->size = (disasm_u8)((state->opcode >= 0xB8 && state->opcode <= 0xBF && state->hasRex && (state->rex & 0x08)) ? DISASM_SIZE_QWORD : get_effective_op_size(state));
            inst->operandCount = 1;
            
            /* 对于xchg指令(0x90-0x97)，调整操作数顺序为 eax/rax, reg / For xchg (0x90-0x97), adjust operand order to eax/rax, reg */
            if (state->opcode >= 0x90 && state->opcode <= 0x97 && state->desc != NULL && 
                state->desc->mnemonic != NULL && strcmp(state->desc->mnemonic, "xchg") == 0) {
                /* 保存原来的op1（reg字段）到op2 */
                *op2 = *op1;
                /* op1设置为eax/rax */
                op1->type = DISASM_OP_REG;
                disasm_mem_size_t opSize = get_effective_op_size(state);
                if (state->hasRex && (state->rex & 0x08)) {
                    opSize = DISASM_SIZE_QWORD;
                }
                switch (opSize) {
                    case DISASM_SIZE_WORD:
                        op1->reg = DISASM_REG_AX;
                        break;
                    case DISASM_SIZE_QWORD:
                        op1->reg = DISASM_REG_RAX;
                        break;
                    case DISASM_SIZE_DWORD:
                    default:
                        op1->reg = DISASM_REG_EAX;
                        break;
                }
                op1->size = (disasm_u8)opSize;
                inst->operandCount = 2;
                DBG_LAYER(4, "O编码: xchg指令调整操作数顺序为eax/rax, reg / O encoding: xchg adjusted operand order to eax/rax, reg");
            }
            
            /* 对于mov r, imm指令(0xB0-0xBF)，添加立即数操作数 / For mov r, imm (0xB0-0xBF), add immediate operand */
            if (state->opcode >= 0xB0 && state->opcode <= 0xBF && state->immLen > 0) {
                op2->type = DISASM_OP_IMM;
                op2->imm = state->immediate;
                op2->size = state->immLen;
                inst->operandCount = 2;
                DBG_LAYER(4, "O编码: 添加立即数操作数 / O encoding: added immediate operand, imm=%016llX", state->immediate);
            }
            break;
            
        case DISASM_ENC_M:
            /* ModR/M 中的内存操作数（单操作数）/ Memory operand in ModR/M (single operand) */
            {
                disasm_mem_size_t effOpSize = get_effective_op_size(state);
                if (state->mod == 3) {
                    /* 寄存器操作数 / Register operand */
                    /* 特殊处理: FPU指令使用FPU寄存器(st(0)-st(7)) */
                    /* Special handling: FPU instructions use FPU registers (st(0)-st(7)) */
                    if (state->desc != NULL && state->desc->mnemonic != NULL &&
                        state->opcode >= 0xD8 && state->opcode <= 0xDF) {
                        /* FPU指令 / FPU instruction */
                        /* 检查是否使用FPU寄存器 */
                        /* Check if it uses FPU registers */
                        if (strcmp(state->desc->mnemonic, "ffree") == 0 ||
                            strcmp(state->desc->mnemonic, "fld") == 0 ||
                            strcmp(state->desc->mnemonic, "fst") == 0 ||
                            strcmp(state->desc->mnemonic, "fstp") == 0) {
                            /* FPU寄存器: st(0) - st(7)，由rm字段指定 */
                            /* FPU register: st(0) - st(7), specified by rm field */
                            op1->type = DISASM_OP_REG;
                            op1->reg = (disasm_reg_t)(DISASM_REG_ST0 + inst->rm);
                            op1->size = DISASM_SIZE_UNSPECIFIED;
                            inst->operandCount = 1;
                            break;  /* 跳出switch，避免后续处理 */
                        }
                        /* fnstsw ax 使用AX寄存器，不是FPU寄存器 */
                        /* fnstsw ax uses AX register, not FPU register */
                        if (strcmp(state->desc->mnemonic, "fnstsw") == 0 && inst->rm == 0) {
                            /* fnstsw ax - 使用AX寄存器 */
                            op1->type = DISASM_OP_REG;
                            op1->reg = DISASM_REG_AX;
                            op1->size = DISASM_SIZE_WORD;
                            inst->operandCount = 1;
                            break;
                        }
                    }
                    op1->type = DISASM_OP_REG;
                    /* 对于8位寄存器，需要考虑REX前缀来选择正确的寄存器 */
                    if (effOpSize == DISASM_SIZE_BYTE && state->hasRex) {
                        op1->reg = (disasm_reg_t)(DISASM_REG_AL + inst->rm);
                    } else {
                        op1->reg = get_reg_by_size(inst->rm, effOpSize, state->hasRex && (state->rex & 0x08));
                    }
                    op1->size = (disasm_u8)effOpSize;
                } else {
                    /* 内存操作数 / Memory operand */
                    set_memory_operand(state, inst, op1, segmentReg);
                    op1->size = (disasm_u8)effOpSize;
                }
                inst->operandCount = 1;
            }
            
            /* 对于移位指令0xD0/0xD1，添加隐含的1操作数 / For shift instructions 0xD0/0xD1, add implicit 1 operand */
            if (state->opcode == 0xD0 || state->opcode == 0xD1) {
                op2->type = DISASM_OP_IMM;
                op2->imm = 1;
                op2->size = DISASM_SIZE_BYTE;
                inst->operandCount = 2;
            }
            /* 对于移位指令0xD2/0xD3，添加隐含的CL操作数 / For shift instructions 0xD2/0xD3, add implicit CL operand */
            if (state->opcode == 0xD2 || state->opcode == 0xD3) {
                op2->type = DISASM_OP_REG;
                op2->reg = DISASM_REG_CL;
                op2->size = DISASM_SIZE_BYTE;
                inst->operandCount = 2;
            }
            break;
            
        case DISASM_ENC_RM:
            /* RM编码: reg是目标, ModR/M是源 / RM encoding: reg is destination, ModR/M is source
             * 例如: mov rcx, [rdx] (48 8B 0A) -> mov reg, rm
             * op1 (目标): reg字段
             * op2 (源): ModR/M (rm字段或内存)
             * 
             * 特殊处理: mov r, cr/dr 指令 (0F 20/21)
             * 对于mov r, cr/dr, reg字段是通用寄存器, rm字段是cr/dr
             * 
             * 特殊处理: 8E mov seg, r/m 指令
             * 对于8E, reg字段是段寄存器, rm字段是通用寄存器或内存
             * 
             * 特殊处理: 0F 7E MOVD/MOVQ 指令
             * 对于movd/movq, reg字段是通用寄存器, rm字段是XMM寄存器
             */
            if (!state->isTwoByte && state->opcode == 0x8E) {
                /* 8E: MOV seg, r/m - 加载段寄存器 */
                /* reg字段指定段寄存器: 0=ES, 1=CS, 2=SS, 3=DS, 4=FS, 5=GS */
                /* rm字段指定通用寄存器或内存 */
                static const disasm_reg_t seg_regs[] = {
                    DISASM_REG_ES, DISASM_REG_CS, DISASM_REG_SS, DISASM_REG_DS,
                    DISASM_REG_FS, DISASM_REG_GS
                };
                disasm_u8 segCode = state->reg & 0x07;
                if (segCode < 6) {
                    /* op1: 段寄存器 (目标) */
                    op1->type = DISASM_OP_REG;
                    op1->reg = seg_regs[segCode];
                    op1->size = DISASM_SIZE_WORD;
                    
                    /* op2: 通用寄存器或内存 (源) */
                    /* 操作数大小由操作数大小前缀决定 (66前缀 = 16位, 无 = 32位) */
                    /* Operand size determined by operand size prefix (66 prefix = 16-bit, none = 32-bit) */
                    disasm_mem_size_t opSize = state->hasOpSize ? DISASM_SIZE_WORD : DISASM_SIZE_DWORD;
                    if (state->mod == 3) {
                        /* 寄存器模式 */
                        op2->type = DISASM_OP_REG;
                        op2->reg = get_reg_by_size(inst->rm, opSize, DISASM_FALSE);
                        op2->size = opSize;
                    } else {
                        /* 内存模式 */
                        set_memory_operand(state, inst, op2, segmentReg);
                        op2->size = opSize;
                    }
                    inst->operandCount = 2;
                } else {
                    /* 无效的段寄存器编码 - 跳过此指令 */
                    /* Invalid segment register code - skip this instruction */
                    DBG_LAYER(4, "Invalid segment register code: %d", segCode);
                    return;
                }
            } else if (state->isTwoByte && (state->opcode2 == 0x20 || state->opcode2 == 0x21)) {
                /* mov r, cr (0F 20) or mov r, dr (0F 21)
                 * 对于0F 20/21指令:
                 * - reg字段 = 控制/调试寄存器
                 * - rm字段 = 通用寄存器(目标)
                 * REX.R扩展控制寄存器(reg字段), REX.B扩展通用寄存器(rm字段)
                 */
                disasm_u8 rex_r = (state->rex >> 2) & 0x01;  /* 扩展控制寄存器 */
                disasm_u8 rex_b = state->rex & 0x01;         /* 扩展通用寄存器 */
                
                disasm_u8 crCode = (state->reg & 0x07) | (rex_r << 3);      /* 控制寄存器 = reg字段 + REX.R */
                disasm_u8 genRegCode = (state->rm & 0x07) | (rex_b << 3);   /* 通用寄存器 = rm字段 + REX.B */
                
                /* op1: 通用寄存器 (目标) */
                op1->type = DISASM_OP_REG;
                op1->reg = get_reg_by_size(genRegCode, DISASM_SIZE_QWORD, DISASM_FALSE);
                op1->size = DISASM_SIZE_QWORD;
                
                /* op2: cr/dr寄存器 (源) */
                op2->type = DISASM_OP_REG;
                if (state->opcode2 == 0x20) {
                    op2->reg = (disasm_reg_t)(DISASM_REG_CR0 + crCode);
                } else {
                    op2->reg = (disasm_reg_t)(DISASM_REG_DR0 + crCode);
                }
                op2->size = DISASM_SIZE_QWORD;
                inst->operandCount = 2;
            } else if (state->isTwoByte && state->opcode2 == 0x6E) {
                /* 0F 6E: MOVD/MOVQ - mov xmm, r32/r64/m32/m64 */
                /* 注意：对于0F 6E，reg字段是XMM寄存器（目标），rm字段是通用寄存器或内存（源） */
                /* Note: For 0F 6E, reg field is XMM register (destination), rm field is general register or memory (source) */
                /* 当REX.W=1时，助记符变为movq */
                /* When REX.W=1, mnemonic becomes movq */
                if (state->hasRex && (state->rex & 0x08)) {
                    inst->mnemonic = "movq"; inst->mnemonicLen = 4;
                }
                /* op1: XMM寄存器 (目标) - 使用reg字段 */
                op1->type = DISASM_OP_REG;
                op1->reg = (disasm_reg_t)(DISASM_REG_XMM0 + inst->reg);
                op1->size = DISASM_SIZE_XMM;
                
                /* op2: 根据mod字段判断是寄存器还是内存 */
                if (state->mod == 3) {
                    /* 寄存器模式: rm字段是通用寄存器 */
                    op2->type = DISASM_OP_REG;
                    if (state->hasRex && (state->rex & 0x08)) {
                        /* REX.W = 1: 64位寄存器 */
                        op2->reg = get_reg_by_size(inst->rm, DISASM_SIZE_QWORD, DISASM_FALSE);
                        op2->size = DISASM_SIZE_QWORD;
                    } else {
                        /* REX.W = 0: 32位寄存器 */
                        op2->reg = get_reg_by_size(inst->rm, DISASM_SIZE_DWORD, DISASM_FALSE);
                        op2->size = DISASM_SIZE_DWORD;
                    }
                } else {
                    /* 内存模式: rm字段是内存地址 */
                    set_memory_operand(state, inst, op2, segmentReg);
                    if (state->hasRex && (state->rex & 0x08)) {
                        /* REX.W = 1: 64位内存操作数 */
                        op2->size = DISASM_SIZE_QWORD;
                    } else {
                        /* REX.W = 0: 32位内存操作数 */
                        op2->size = DISASM_SIZE_DWORD;
                    }
                }
                inst->operandCount = 2;
            } else if (state->isTwoByte && state->opcode2 == 0x7E) {
                /* 0F 7E: MOVD/MOVQ */
                /* 检查助记符来区分不同的形式 */
                /* Check mnemonic to distinguish different forms */
                if (state->desc != NULL && state->desc->mnemonic != NULL &&
                    strcmp(state->desc->mnemonic, "movq") == 0) {
                    /* F3 0F 7E: movq xmm, xmm/m64 */
                    /* reg字段是XMM寄存器（目标），rm字段是内存（源） */
                    /* reg field is XMM register (destination), rm field is memory (source) */
                    /* op1: XMM寄存器 (目标) - 使用reg字段 */
                    op1->type = DISASM_OP_REG;
                    op1->reg = (disasm_reg_t)(DISASM_REG_XMM0 + inst->reg);
                    op1->size = DISASM_SIZE_XMM;
                    
                    /* op2: 内存或XMM寄存器 (源) - 使用rm字段 */
                    if (state->mod == 3) {
                        /* 寄存器模式: rm字段是XMM寄存器 */
                        op2->type = DISASM_OP_REG;
                        op2->reg = (disasm_reg_t)(DISASM_REG_XMM0 + inst->rm);
                        op2->size = DISASM_SIZE_XMM;
                    } else {
                        /* 内存模式: rm字段是内存地址 */
                        set_memory_operand(state, inst, op2, segmentReg);
                        op2->size = DISASM_SIZE_QWORD;  /* 64位内存操作数 */
                    }
                    inst->operandCount = 2;
                } else {
                    /* 0F 7E: movd r32/r64/m32/m64, xmm */
                    /* reg字段是XMM寄存器（源），rm字段是通用寄存器或内存（目标） */
                    /* reg field is XMM register (source), rm field is general register or memory (destination) */
                    if (state->mod == 3) {
                        /* 寄存器模式: rm字段是通用寄存器（目标） */
                        /* op1: 通用寄存器 (目标) - 使用rm字段 */
                        op1->type = DISASM_OP_REG;
                        if (state->hasRex && (state->rex & 0x08)) {
                            /* REX.W = 1: 64位寄存器 */
                            op1->reg = get_reg_by_size(inst->rm, DISASM_SIZE_QWORD, DISASM_FALSE);
                            op1->size = DISASM_SIZE_QWORD;
                        } else {
                            /* REX.W = 0: 32位寄存器 */
                            op1->reg = get_reg_by_size(inst->rm, DISASM_SIZE_DWORD, DISASM_FALSE);
                            op1->size = DISASM_SIZE_DWORD;
                        }
                    } else {
                        /* 内存模式: rm字段是内存地址（目标） */
                        set_memory_operand(state, inst, op1, segmentReg);
                        if (state->hasRex && (state->rex & 0x08)) {
                            /* REX.W = 1: 64位内存操作数 */
                            op1->size = DISASM_SIZE_QWORD;
                        } else {
                            /* REX.W = 0: 32位内存操作数 */
                            op1->size = DISASM_SIZE_DWORD;
                        }
                    }
                    
                    /* op2: XMM寄存器 (源) - 使用reg字段 */
                    op2->type = DISASM_OP_REG;
                    op2->reg = (disasm_reg_t)(DISASM_REG_XMM0 + inst->reg);
                    op2->size = DISASM_SIZE_XMM;
                    inst->operandCount = 2;
                }
            } else if (state->isTwoByte && (state->opcode2 == 0x2A || state->opcode2 == 0x2E || state->opcode2 == 0x2F)) {
                /* 0F 2A: cvtsi2sd/cvtsi2ss/cvtpi2ps */
                /* 0F 2E: ucomiss/ucomisd */
                /* 0F 2F: comiss/comisd */
                /* reg字段是XMM寄存器（目标），rm字段是通用寄存器或内存（源） */
                /* reg field is XMM register (destination), rm field is general register or memory (source) */
                
                /* op1: XMM寄存器 (目标) - 使用reg字段 */
                op1->type = DISASM_OP_REG;
                op1->reg = (disasm_reg_t)(DISASM_REG_XMM0 + inst->reg);
                op1->size = DISASM_SIZE_XMM;
                
                /* op2: 根据mod字段判断是寄存器还是内存 */
                if (state->mod == 3) {
                    /* 寄存器模式: rm字段是通用寄存器 */
                    op2->type = DISASM_OP_REG;
                    /* 对于cvtsi2sd/cvtsi2ss，源操作数大小由REX.W决定 */
                    if (state->opcode2 == 0x2A && state->hasRex && (state->rex & 0x08)) {
                        /* REX.W = 1: 64位寄存器 */
                        op2->reg = get_reg_by_size(inst->rm, DISASM_SIZE_QWORD, DISASM_FALSE);
                        op2->size = DISASM_SIZE_QWORD;
                    } else if (state->opcode2 == 0x2A) {
                        /* REX.W = 0: 32位寄存器 */
                        op2->reg = get_reg_by_size(inst->rm, DISASM_SIZE_DWORD, DISASM_FALSE);
                        op2->size = DISASM_SIZE_DWORD;
                    } else {
                        /* ucomiss/ucomisd/comiss/comisd: 32位寄存器（单精度） */
                        op2->reg = (disasm_reg_t)(DISASM_REG_XMM0 + inst->rm);
                        op2->size = DISASM_SIZE_XMM;
                    }
                } else {
                    /* 内存模式: rm字段是内存地址 */
                    set_memory_operand(state, inst, op2, segmentReg);
                    if (state->opcode2 == 0x2A && state->hasRex && (state->rex & 0x08)) {
                        /* cvtsi2sd/cvtsi2ss with REX.W: 64位内存操作数 */
                        op2->size = DISASM_SIZE_QWORD;
                    } else if (state->opcode2 == 0x2A) {
                        /* cvtsi2sd/cvtsi2ss without REX.W: 32位内存操作数 */
                        op2->size = DISASM_SIZE_DWORD;
                    } else {
                        /* ucomiss/ucomisd/comiss/comisd: 32位内存操作数（单精度）或64位（双精度） */
                        /* 根据指令决定大小 */
                        if (state->desc != NULL && state->desc->mnemonic != NULL &&
                            (strstr(state->desc->mnemonic, "sd") != NULL)) {
                            /* 双精度: ucomisd, comisd */
                            op2->size = DISASM_SIZE_QWORD;
                        } else {
                            /* 单精度: ucomiss, comiss */
                            op2->size = DISASM_SIZE_DWORD;
                        }
                    }
                }
                inst->operandCount = 2;
            } else if (state->hasVex && state->isTwoByte && state->opcode2 == 0x6F) {
                /* VEX vmovdqu/vmovdqa 指令 */
                /* VEX.vvvv 是额外的源操作数，但 vmovdqu/vmovdqa 只有2个操作数 */
                /* 目标操作数: reg 字段 + VEX.R 扩展 */
                /* 注意: 使用 state->reg 而不是 inst->reg，因为 apply_rex_extension 会覆盖 inst->reg */
                disasm_u8 regCode = (state->reg & 0x07) | (state->vexR << 3);
                op1->type = DISASM_OP_REG;
                if (state->vexL) {
                    /* L=1: YMM 寄存器 (256位) */
                    op1->reg = (disasm_reg_t)(DISASM_REG_YMM0 + regCode);
                    op1->size = DISASM_SIZE_YMM;
                } else {
                    /* L=0: XMM 寄存器 (128位) */
                    op1->reg = (disasm_reg_t)(DISASM_REG_XMM0 + regCode);
                    op1->size = DISASM_SIZE_XMM;
                }
                
                /* 源操作数: rm 字段 + VEX.B 扩展 */
                disasm_u8 rmCode = (state->rm & 0x07) | (state->vexB << 3);
                if (state->mod == 3) {
                    op2->type = DISASM_OP_REG;
                    if (state->vexL) {
                        op2->reg = (disasm_reg_t)(DISASM_REG_YMM0 + rmCode);
                        op2->size = DISASM_SIZE_YMM;
                    } else {
                        op2->reg = (disasm_reg_t)(DISASM_REG_XMM0 + rmCode);
                        op2->size = DISASM_SIZE_XMM;
                    }
                } else {
                    /* 内存目标 - 需要手动设置基址寄存器，因为set_memory_operand使用inst->rm */
                    op2->type = DISASM_OP_MEM;
                    op2->mem.segment = segmentReg;
                    op2->mem.base = (disasm_reg_t)(DISASM_REG_RAX + rmCode);
                    op2->mem.index = DISASM_REG_NONE;
                    op2->mem.scale = 1;
                    op2->mem.disp = (disasm_s32)state->displacement;
                    if (state->vexL) {
                        op2->size = DISASM_SIZE_YMM;
                    } else {
                        op2->size = DISASM_SIZE_XMM;
                    }
                }
                inst->operandCount = 2;
            } else if (state->hasVex && 
                       ((state->isTwoByte && 
                         (state->opcode2 == 0x62 || state->opcode2 == 0x6A || 
                          state->opcode2 == 0x6C || state->opcode2 == 0x6D ||
                          state->opcode2 == 0xEF || state->opcode2 == 0xFE ||
                          state->opcode2 == 0xEB)) ||
                        (state->isThreeByte && state->opcode2 == 0x38 && state->opcode3 == 0x00))) {
                /* VEX vpunpckldq/vpunpckhdq/vpunpcklqdq/vpunpckhqdq/vpshufb/vpxor/vpaddd/vpor 指令 - 3个操作数 */
                /* op1: 目标寄存器 (reg 字段 + VEX.R 扩展) */
                /* 注意: 使用 state->reg 而不是 inst->reg，因为 apply_rex_extension 会覆盖 inst->reg */
                disasm_u8 regCode = (state->reg & 0x07) | (state->vexR << 3);
                op1->type = DISASM_OP_REG;
                if (state->vexL) {
                    op1->reg = (disasm_reg_t)(DISASM_REG_YMM0 + regCode);
                    op1->size = DISASM_SIZE_YMM;
                } else {
                    op1->reg = (disasm_reg_t)(DISASM_REG_XMM0 + regCode);
                    op1->size = DISASM_SIZE_XMM;
                }
                
                /* op2: VEX.vvvv (额外的源操作数) */
                disasm_u8 vvvv = (~state->vexBytes[state->vexLen - 1] >> 3) & 0x0F;
                op2->type = DISASM_OP_REG;
                if (state->vexL) {
                    op2->reg = (disasm_reg_t)(DISASM_REG_YMM0 + vvvv);
                    op2->size = DISASM_SIZE_YMM;
                } else {
                    op2->reg = (disasm_reg_t)(DISASM_REG_XMM0 + vvvv);
                    op2->size = DISASM_SIZE_XMM;
                }
                
                /* op3: rm 字段 + VEX.B 扩展 */
                disasm_u8 rmCode3 = (state->rm & 0x07) | (state->vexB << 3);
                if (state->mod == 3) {
                    op3->type = DISASM_OP_REG;
                    if (state->vexL) {
                        op3->reg = (disasm_reg_t)(DISASM_REG_YMM0 + rmCode3);
                        op3->size = DISASM_SIZE_YMM;
                    } else {
                        op3->reg = (disasm_reg_t)(DISASM_REG_XMM0 + rmCode3);
                        op3->size = DISASM_SIZE_XMM;
                    }
                } else {
                    /* 内存目标 - 需要手动设置基址寄存器 */
                    op3->type = DISASM_OP_MEM;
                    op3->mem.segment = segmentReg;
                    op3->mem.base = (disasm_reg_t)(DISASM_REG_RAX + rmCode3);
                    op3->mem.index = DISASM_REG_NONE;
                    op3->mem.scale = 1;
                    op3->mem.disp = (disasm_s32)state->displacement;
                    if (state->vexL) {
                        op3->size = DISASM_SIZE_YMM;
                    } else {
                        op3->size = DISASM_SIZE_XMM;
                    }
                }
                inst->operandCount = 3;
            } else if (state->isThreeByte && state->opcode2 == 0x38 && state->opcode3 == 0xCB) {
                /* SHA256RNDS2 - 3个操作数，第三个操作数是隐含的xmm0 */
                /* op1: 目标寄存器 (reg字段) */
                op1->type = DISASM_OP_REG;
                op1->reg = (disasm_reg_t)(DISASM_REG_XMM0 + inst->reg);
                op1->size = DISASM_SIZE_XMM;
                
                /* op2: 源寄存器 (rm字段) */
                if (state->mod == 3) {
                    op2->type = DISASM_OP_REG;
                    op2->reg = (disasm_reg_t)(DISASM_REG_XMM0 + inst->rm);
                    op2->size = DISASM_SIZE_XMM;
                } else {
                    set_memory_operand(state, inst, op2, segmentReg);
                    op2->size = DISASM_SIZE_XMM;
                }
                
                /* op3: 隐含的xmm0 */
                op3->type = DISASM_OP_REG;
                op3->reg = DISASM_REG_XMM0;
                op3->size = DISASM_SIZE_XMM;
                
                inst->operandCount = 3;
            } else {
                /* 普通RM编码指令 */
                disasm_mem_size_t effOpSize = get_effective_op_size(state);
                op1->type = DISASM_OP_REG;
                /* 对于8位寄存器，需要考虑REX前缀来选择正确的寄存器 */
                if (effOpSize == DISASM_SIZE_BYTE && state->hasRex) {
                    op1->reg = (disasm_reg_t)(DISASM_REG_AL + inst->reg);
                } else {
                    op1->reg = get_reg_by_size(inst->reg, effOpSize, state->hasRex && (state->rex & 0x08));
                }
                op1->size = (disasm_u8)effOpSize;
                
                /* 特殊处理: movsxd (0x63) 源操作数总是32位 */
                /* Special handling: movsxd (0x63) source operand is always 32-bit */
                disasm_mem_size_t srcOpSize = effOpSize;
                if (state->opcode == 0x63) {
                    srcOpSize = DISASM_SIZE_DWORD;  /* movsxd源操作数总是32位 */
                }
                
                if (state->mod == 3) {
                    op2->type = DISASM_OP_REG;
                    /* 对于movzx/movsx，源操作数大小可能不同 / For movzx/movsx, source size may differ */
                    /* 对于movzx/movsx指令，源操作数大小固定，不受REX.W影响 */
                    /* For movzx/movsx instructions, source operand size is fixed, not affected by REX.W */
                    disasm_bool is_movzx_movsx = (state->isTwoByte && 
                        (state->opcode2 == 0xB6 || state->opcode2 == 0xB7 || 
                         state->opcode2 == 0xBE || state->opcode2 == 0xBF));
                    if (state->desc->immSize != DISASM_SIZE_UNSPECIFIED) {
                        /* 对于8位源操作数，需要考虑REX前缀 */
                        if (state->desc->immSize == DISASM_SIZE_BYTE && state->hasRex) {
                            op2->reg = (disasm_reg_t)(DISASM_REG_AL + inst->rm);
                        } else if (is_movzx_movsx) {
                            /* movzx/movsx源操作数不受REX.W影响 */
                            /* movzx/movsx source operand not affected by REX.W */
                            op2->reg = get_reg_by_size(inst->rm, state->desc->immSize, DISASM_FALSE);
                        } else {
                            op2->reg = get_reg_by_size(inst->rm, state->desc->immSize, state->hasRex && (state->rex & 0x08));
                        }
                        op2->size = (disasm_u8)state->desc->immSize;
                    } else {
                        /* 使用确定的源操作数大小 */
                        if (srcOpSize == DISASM_SIZE_BYTE && state->hasRex) {
                            op2->reg = (disasm_reg_t)(DISASM_REG_AL + inst->rm);
                        } else {
                            /* 对于movsxd，源操作数大小固定为32位，不受REX.W影响 */
                            /* For movsxd, source operand size is fixed at 32-bit, not affected by REX.W */
                            disasm_bool hasRexW = (state->opcode == 0x63) ? DISASM_FALSE : (state->hasRex && (state->rex & 0x08));
                            op2->reg = get_reg_by_size(inst->rm, srcOpSize, hasRexW);
                        }
                        op2->size = (disasm_u8)srcOpSize;
                    }
                } else {
                    set_memory_operand(state, inst, op2, segmentReg);
                    /* 对于movzx/movsx，内存操作数大小可能不同 / For movzx/movsx, memory operand size may differ */
                    if (state->desc->immSize != DISASM_SIZE_UNSPECIFIED) {
                        op2->size = (disasm_u8)state->desc->immSize;
                    } else {
                        op2->size = (disasm_u8)srcOpSize;
                    }
                }
                inst->operandCount = 2;
            }
            break;
            
        case DISASM_ENC_MI:
            /* ModR/M + 立即数 / ModR/M + immediate */
            {
                disasm_mem_size_t effOpSize = get_effective_op_size(state);
                if (state->mod == 3) {
                    op1->type = DISASM_OP_REG;
                    /* 对于8位寄存器，需要考虑REX前缀来选择正确的寄存器 */
                    if (effOpSize == DISASM_SIZE_BYTE && state->hasRex) {
                        op1->reg = (disasm_reg_t)(DISASM_REG_AL + inst->rm);
                    } else {
                        op1->reg = get_reg_by_size(inst->rm, effOpSize, state->hasRex && (state->rex & 0x08));
                    }
                    op1->size = (disasm_u8)effOpSize;
                } else {
                    set_memory_operand(state, inst, op1, segmentReg);
                    op1->size = (disasm_u8)effOpSize;
                }
                op2->type = DISASM_OP_IMM;
                
                /* 对于0x83指令，8位立即数需要符号扩展到操作数大小 / For 0x83 instructions, 8-bit immediate needs sign extension */
                if (state->opcode == 0x83 && state->immLen == 1) {
                    disasm_s8 signed_imm = (disasm_s8)state->immediate;
                    /* 根据有效操作数大小进行符号扩展 */
                    /* Sign extend based on effective operand size */
                    switch (effOpSize) {
                        case DISASM_SIZE_WORD:
                            op2->imm = (disasm_s64)((disasm_s16)signed_imm);  /* 符号扩展到16位 */
                            break;
                        case DISASM_SIZE_DWORD:
                            op2->imm = (disasm_s64)((disasm_s32)signed_imm);  /* 符号扩展到32位 */
                            break;
                        case DISASM_SIZE_QWORD:
                            op2->imm = (disasm_s64)signed_imm;  /* 符号扩展到64位 */
                            break;
                        default:
                            op2->imm = (disasm_s64)signed_imm;
                            break;
                    }
                    op2->size = (disasm_u8)effOpSize;  /* 使用有效操作数大小 / Use effective operand size */
                } else {
                    op2->imm = state->immediate;
                    op2->size = state->immLen;
                }
                inst->operandCount = 2;
            }
            break;
            
        case DISASM_ENC_MR:
            /* MR编码: ModR/M是目标, reg是源 / MR encoding: ModR/M is destination, reg is source
             * 例如: mov [rax+8], rbx (48 89 58 08) -> mov rm, reg
             * op1 (目标): ModR/M (rm字段或内存)
             * op2 (源): reg字段
             * 
             * 特殊处理: mov cr/dr, r 指令
             * 对于0F 20/21/22/23 (mov cr/dr), reg字段指定控制/调试寄存器
             */
            if (!state->isTwoByte && state->opcode == 0x8C) {
                /* 8C: MOV r/m, Sreg - 存储段寄存器 */
                /* reg字段指定段寄存器: 0=ES, 1=CS, 2=SS, 3=DS, 4=FS, 5=GS */
                /* rm字段指定通用寄存器或内存 */
                static const disasm_reg_t seg_regs[] = {
                    DISASM_REG_ES, DISASM_REG_CS, DISASM_REG_SS, DISASM_REG_DS,
                    DISASM_REG_FS, DISASM_REG_GS
                };
                disasm_u8 segCode = state->reg & 0x07;
                if (segCode < 6) {
                    /* op1: 通用寄存器或内存 (目标) */
                    /* 操作数大小由操作数大小前缀决定 (66前缀 = 16位, 无 = 32位) */
                    disasm_mem_size_t opSize = state->hasOpSize ? DISASM_SIZE_WORD : DISASM_SIZE_DWORD;
                    if (state->mod == 3) {
                        /* 寄存器模式 */
                        op1->type = DISASM_OP_REG;
                        op1->reg = get_reg_by_size(inst->rm, opSize, DISASM_FALSE);
                        op1->size = opSize;
                    } else {
                        /* 内存模式 */
                        set_memory_operand(state, inst, op1, segmentReg);
                        op1->size = opSize;
                    }
                    
                    /* op2: 段寄存器 (源) */
                    op2->type = DISASM_OP_REG;
                    op2->reg = seg_regs[segCode];
                    op2->size = DISASM_SIZE_WORD;
                    inst->operandCount = 2;
                } else {
                    /* 无效的段寄存器编码 - 跳过此指令 */
                    DBG_LAYER(4, "Invalid segment register code: %d", segCode);
                    return;
                }
            } else if (state->isTwoByte && (state->opcode2 == 0x20 || state->opcode2 == 0x21 ||
                                     state->opcode2 == 0x22 || state->opcode2 == 0x23)) {
                /* 控制/调试寄存器指令
                 * 对于0F 20/21/22/23指令:
                 * - reg字段 = 控制/调试寄存器
                 * - rm字段 = 通用寄存器
                 * REX.R扩展控制寄存器(reg字段), REX.B扩展通用寄存器(rm字段)
                 */
                disasm_u8 rex_r = (state->rex >> 2) & 0x01;  /* 扩展控制寄存器 */
                disasm_u8 rex_b = state->rex & 0x01;         /* 扩展通用寄存器 */
                
                disasm_u8 crCode = (state->reg & 0x07) | (rex_r << 3);      /* 控制寄存器 = reg字段 + REX.R */
                disasm_u8 genRegCode = (state->rm & 0x07) | (rex_b << 3);   /* 通用寄存器 = rm字段 + REX.B */
                disasm_reg_t genReg = get_reg_by_size(genRegCode, DISASM_SIZE_QWORD, DISASM_FALSE);
                
                if (state->opcode2 == 0x20) {
                    /* mov r, cr (0F 20): op1 = 通用寄存器(目标), op2 = CR(源) */
                    op1->type = DISASM_OP_REG;
                    op1->reg = genReg;
                    op1->size = DISASM_SIZE_QWORD;
                    op2->type = DISASM_OP_REG;
                    op2->reg = (disasm_reg_t)(DISASM_REG_CR0 + crCode);
                    op2->size = DISASM_SIZE_QWORD;
                } else if (state->opcode2 == 0x21) {
                    /* mov r, dr (0F 21): op1 = 通用寄存器(目标), op2 = DR(源) */
                    op1->type = DISASM_OP_REG;
                    op1->reg = genReg;
                    op1->size = DISASM_SIZE_QWORD;
                    op2->type = DISASM_OP_REG;
                    op2->reg = (disasm_reg_t)(DISASM_REG_DR0 + crCode);
                    op2->size = DISASM_SIZE_QWORD;
                } else if (state->opcode2 == 0x22) {
                    /* mov cr, r (0F 22): op1 = CR(目标), op2 = 通用寄存器(源) */
                    op1->type = DISASM_OP_REG;
                    op1->reg = (disasm_reg_t)(DISASM_REG_CR0 + crCode);
                    op1->size = DISASM_SIZE_QWORD;
                    op2->type = DISASM_OP_REG;
                    op2->reg = genReg;
                    op2->size = DISASM_SIZE_QWORD;
                } else { /* 0x23 */
                    /* mov dr, r (0F 23): op1 = DR(目标), op2 = 通用寄存器(源) */
                    op1->type = DISASM_OP_REG;
                    op1->reg = (disasm_reg_t)(DISASM_REG_DR0 + crCode);
                    op1->size = DISASM_SIZE_QWORD;
                    op2->type = DISASM_OP_REG;
                    op2->reg = genReg;
                    op2->size = DISASM_SIZE_QWORD;
                }
                inst->operandCount = 2;
            } else if (state->hasVex && state->isTwoByte && state->opcode2 == 0x7F) {
                /* VEX vmovdqu/vmovdqa MR encoding (store to memory) */
                /* op1: 内存目标 (rm字段) - 使用state->rm和state->vexB，因为apply_rex_extension不会处理VEX */
                disasm_u8 rmCode = (state->rm & 0x07) | (state->vexB << 3);
                if (state->mod == 3) {
                    /* 寄存器目标 - 不应该发生，但处理一下 */
                    op1->type = DISASM_OP_REG;
                    if (state->vexL) {
                        op1->reg = (disasm_reg_t)(DISASM_REG_YMM0 + rmCode);
                        op1->size = DISASM_SIZE_YMM;
                    } else {
                        op1->reg = (disasm_reg_t)(DISASM_REG_XMM0 + rmCode);
                        op1->size = DISASM_SIZE_XMM;
                    }
                } else {
                    /* 内存目标 - 需要手动设置基址寄存器，因为set_memory_operand使用inst->rm */
                    op1->type = DISASM_OP_MEM;
                    op1->mem.segment = segmentReg;
                    op1->mem.base = (disasm_reg_t)(DISASM_REG_RAX + rmCode);
                    op1->mem.index = DISASM_REG_NONE;
                    op1->mem.scale = 1;
                    op1->mem.disp = (disasm_s32)state->displacement;
                    if (state->vexL) {
                        op1->size = DISASM_SIZE_YMM;
                    } else {
                        op1->size = DISASM_SIZE_XMM;
                    }
                }
                
                /* op2: 源寄存器 (reg字段) */
                disasm_u8 regCode = (state->reg & 0x07) | (state->vexR << 3);
                op2->type = DISASM_OP_REG;
                if (state->vexL) {
                    op2->reg = (disasm_reg_t)(DISASM_REG_YMM0 + regCode);
                    op2->size = DISASM_SIZE_YMM;
                } else {
                    op2->reg = (disasm_reg_t)(DISASM_REG_XMM0 + regCode);
                    op2->size = DISASM_SIZE_XMM;
                }
                inst->operandCount = 2;
            } else if (!state->isTwoByte && state->opcode == 0x87) {
                /* 特殊处理: 87 xchg 指令 - 交换操作数顺序以匹配IDA格式 */
                /* Special handling: 87 xchg instruction - swap operand order to match IDA format */
                /* IDA显示为 xchg reg, r/m 而不是 xchg r/m, reg */
                /* IDA shows xchg reg, r/m instead of xchg r/m, reg */
                disasm_mem_size_t effOpSize = get_effective_op_size(state);
                
                /* op1: reg字段 (源，但显示为第一操作数) */
                op1->type = DISASM_OP_REG;
                if (effOpSize == DISASM_SIZE_BYTE && state->hasRex) {
                    op1->reg = (disasm_reg_t)(DISASM_REG_AL + inst->reg);
                } else {
                    op1->reg = get_reg_by_size(inst->reg, effOpSize, state->hasRex && (state->rex & 0x08));
                }
                op1->size = (disasm_u8)effOpSize;
                
                /* op2: rm字段 (目标，但显示为第二操作数) */
                if (state->mod == 3) {
                    op2->type = DISASM_OP_REG;
                    if (effOpSize == DISASM_SIZE_BYTE && state->hasRex) {
                        op2->reg = (disasm_reg_t)(DISASM_REG_AL + inst->rm);
                    } else {
                        op2->reg = get_reg_by_size(inst->rm, effOpSize, state->hasRex && (state->rex & 0x08));
                    }
                    op2->size = (disasm_u8)effOpSize;
                } else {
                    set_memory_operand(state, inst, op2, segmentReg);
                    op2->size = (disasm_u8)effOpSize;
                }
                inst->operandCount = 2;
            } else {
                /* 普通MR编码指令 */
                disasm_mem_size_t effOpSize = get_effective_op_size(state);
                if (state->mod == 3) {
                    /* 寄存器目标 / Register destination */
                    op1->type = DISASM_OP_REG;
                    /* 对于8位寄存器，需要考虑REX前缀来选择正确的寄存器 */
                    if (effOpSize == DISASM_SIZE_BYTE && state->hasRex) {
                        /* 有REX前缀：使用低8位寄存器（SPL, BPL, SIL, DIL, R8B-R15B） */
                        op1->reg = (disasm_reg_t)(DISASM_REG_AL + inst->rm);
                    } else {
                        op1->reg = get_reg_by_size(inst->rm, effOpSize, state->hasRex && (state->rex & 0x08));
                    }
                    op1->size = (disasm_u8)effOpSize;
                } else {
                    /* 内存目标 / Memory destination */
                    set_memory_operand(state, inst, op1, segmentReg);
                    op1->size = (disasm_u8)effOpSize;
                }
                
                op2->type = DISASM_OP_REG;
                /* 对于8位寄存器，需要考虑REX前缀来选择正确的寄存器 */
                if (effOpSize == DISASM_SIZE_BYTE && state->hasRex) {
                    /* 有REX前缀：使用低8位寄存器（SPL, BPL, SIL, DIL, R8B-R15B） */
                    op2->reg = (disasm_reg_t)(DISASM_REG_AL + inst->reg);
                } else {
                    op2->reg = get_reg_by_size(inst->reg, effOpSize, state->hasRex && (state->rex & 0x08));
                }
                op2->size = (disasm_u8)effOpSize;
                inst->operandCount = 2;
            }
            break;
            
        case DISASM_ENC_RMI:
            /* reg + ModR/M + 立即数 / reg + ModR/M + immediate */
            
            /* 特殊处理: VEX 0x72 指令 (vpsrld/vpsrad/vpslld) - 3个操作数 */
            /* Special handling: VEX 0x72 instructions (vpsrld/vpsrad/vpslld) - 3 operands */
            if (state->hasVex && state->isTwoByte && state->opcode2 == 0x72) {
                /* vpsrld/vpsrad/vpslld xmm, xmm, imm8 */
                /* 根据 ModR/M 的 reg 字段确定具体指令 */
                /* reg=2: vpsrld, reg=4: vpsrad, reg=6: vpslld */
                disasm_u8 regField = (state->reg & 0x07);
                const char* mnemonic = NULL;
                disasm_u8 mnemLen = 0;
                switch (regField) {
                    case 2: mnemonic = "vpsrld"; mnemLen = 6; break;
                    case 4: mnemonic = "vpsrad"; mnemLen = 6; break;
                    case 6: mnemonic = "vpslld"; mnemLen = 6; break;
                    default: mnemonic = "vpshift"; mnemLen = 7; break;
                }
                /* 更新助记符 */
                inst->mnemonic = mnemonic;
                inst->mnemonicLen = mnemLen;
                
                /* 对于 0x72 指令，操作数顺序是: vpsrld dest, src, imm */
                /* dest = vvvv (第一个操作数), src = rm (第二个操作数) */
                disasm_u8 vvvv = (~state->vexBytes[state->vexLen - 1] >> 3) & 0x0F;
                disasm_u8 rmCode = (state->rm & 0x07) | (state->vexB << 3);
                
                /* op1: 目标 (vvvv字段) */
                op1->type = DISASM_OP_REG;
                if (state->vexL) {
                    op1->reg = (disasm_reg_t)(DISASM_REG_YMM0 + vvvv);
                    op1->size = DISASM_SIZE_YMM;
                } else {
                    op1->reg = (disasm_reg_t)(DISASM_REG_XMM0 + vvvv);
                    op1->size = DISASM_SIZE_XMM;
                }
                
                /* op2: 源操作数 (rm字段) */
                op2->type = DISASM_OP_REG;
                if (state->vexL) {
                    op2->reg = (disasm_reg_t)(DISASM_REG_YMM0 + rmCode);
                    op2->size = DISASM_SIZE_YMM;
                } else {
                    op2->reg = (disasm_reg_t)(DISASM_REG_XMM0 + rmCode);
                    op2->size = DISASM_SIZE_XMM;
                }
                
                /* op3: 立即数 */
                op3->type = DISASM_OP_IMM;
                op3->imm = state->immediate;
                op3->size = state->immLen;
                inst->operandCount = 3;
            } else if (state->hasVex && state->isThreeByte && state->opcode2 == 0x3A && 
                       (state->opcode3 == 0x18 || state->opcode3 == 0x46)) {
                /* 特殊处理: vinsertf128/vperm2i128 VEX指令 - 4个操作数 */
                /* Special handling: vinsertf128/vperm2i128 VEX instruction - 4 operands */
                /* vinsertf128 ymm1, ymm2, xmm3/m128, imm8 */
                /* vperm2i128 ymm1, ymm2, ymm3/m256, imm8 */
                /* op1: 目标寄存器 (reg字段) */
                disasm_u8 regCode = (state->reg & 0x07) | (state->vexR << 3);
                op1->type = DISASM_OP_REG;
                if (state->vexL) {
                    op1->reg = (disasm_reg_t)(DISASM_REG_YMM0 + regCode);
                    op1->size = DISASM_SIZE_YMM;
                } else {
                    op1->reg = (disasm_reg_t)(DISASM_REG_XMM0 + regCode);
                    op1->size = DISASM_SIZE_XMM;
                }
                
                /* op2: vvvv 字段 (第二个源操作数) */
                disasm_u8 vvvv = (~state->vexBytes[state->vexLen - 1] >> 3) & 0x0F;
                op2->type = DISASM_OP_REG;
                if (state->vexL) {
                    op2->reg = (disasm_reg_t)(DISASM_REG_YMM0 + vvvv);
                    op2->size = DISASM_SIZE_YMM;
                } else {
                    op2->reg = (disasm_reg_t)(DISASM_REG_XMM0 + vvvv);
                    op2->size = DISASM_SIZE_XMM;
                }
                
                /* op3: rm 字段 (第三个源操作数) */
                /* vinsertf128 的第三个操作数是 XMM (128位)，vperm2i128 的是 YMM (256位) */
                disasm_u8 rmCode = (state->rm & 0x07) | (state->vexB << 3);
                disasm_bool isVinsertf128 = (state->opcode3 == 0x18);
                if (state->mod == 3) {
                    op3->type = DISASM_OP_REG;
                    if (isVinsertf128) {
                        /* vinsertf128: 第三个操作数是 XMM */
                        op3->reg = (disasm_reg_t)(DISASM_REG_XMM0 + rmCode);
                        op3->size = DISASM_SIZE_XMM;
                    } else if (state->vexL) {
                        /* vperm2i128 L=1: 第三个操作数是 YMM */
                        op3->reg = (disasm_reg_t)(DISASM_REG_YMM0 + rmCode);
                        op3->size = DISASM_SIZE_YMM;
                    } else {
                        /* vperm2i128 L=0: 第三个操作数是 XMM */
                        op3->reg = (disasm_reg_t)(DISASM_REG_XMM0 + rmCode);
                        op3->size = DISASM_SIZE_XMM;
                    }
                } else {
                    set_memory_operand(state, inst, op3, segmentReg);
                    if (isVinsertf128) {
                        /* vinsertf128: 内存操作数是 128位 */
                        op3->size = DISASM_SIZE_XMM;
                    } else if (state->vexL) {
                        op3->size = DISASM_SIZE_YMM;
                    } else {
                        op3->size = DISASM_SIZE_XMM;
                    }
                }
                
                /* op4: 立即数 */
                op4->type = DISASM_OP_IMM;
                op4->imm = state->immediate;
                op4->size = state->immLen;
                inst->operandCount = 4;
            } else if (state->isTwoByte && state->opcode2 == 0xC5) {
                /* 特殊处理: pextrw 指令 - 目标操作数是通用寄存器，源操作数是XMM寄存器 */
                /* Special handling: pextrw instruction - dest is general register, source is XMM register */
                /* pextrw r32, xmm, imm8 */
                /* op1: 通用寄存器 (目标) - 使用reg字段 */
                op1->type = DISASM_OP_REG;
                if (state->hasRex && (state->rex & 0x08)) {
                    op1->reg = get_reg_by_size(inst->reg, DISASM_SIZE_QWORD, DISASM_FALSE);
                    op1->size = DISASM_SIZE_QWORD;
                } else {
                    op1->reg = get_reg_by_size(inst->reg, DISASM_SIZE_DWORD, DISASM_FALSE);
                    op1->size = DISASM_SIZE_DWORD;
                }
                
                /* op2: XMM寄存器 (源) - 使用rm字段 */
                op2->type = DISASM_OP_REG;
                op2->reg = (disasm_reg_t)(DISASM_REG_XMM0 + inst->rm);
                op2->size = DISASM_SIZE_XMM;
                
                /* op3: 立即数 */
                op3->type = DISASM_OP_IMM;
                op3->imm = state->immediate;
                op3->size = state->immLen;
                inst->operandCount = 3;
            } else if (state->isTwoByte && state->opcode2 == 0xAC) {
                /* 特殊处理: shrd r/m, r, imm (0F AC) */
                /* Special handling: shrd r/m, r, imm (0F AC) */
                /* shrd 的操作数顺序是: r/m (目标), r (源), imm */
                /* shrd operand order is: r/m (dest), r (source), imm */
                /* op1: r/m (目标) - 使用rm字段 */
                if (state->mod == 3) {
                    /* 寄存器模式 */
                    op1->type = DISASM_OP_REG;
                    op1->reg = get_reg_by_size(inst->rm, state->desc->opSize, state->hasRex && (state->rex & 0x08));
                    op1->size = (disasm_u8)state->desc->opSize;
                } else {
                    /* 内存模式 */
                    set_memory_operand(state, inst, op1, segmentReg);
                    op1->size = (disasm_u8)state->desc->opSize;
                }
                
                /* op2: r (源) - 使用reg字段 */
                op2->type = DISASM_OP_REG;
                op2->reg = get_reg_by_size(inst->reg, state->desc->opSize, state->hasRex && (state->rex & 0x08));
                op2->size = (disasm_u8)state->desc->opSize;
                
                /* op3: 立即数 */
                op3->type = DISASM_OP_IMM;
                op3->imm = state->immediate;
                op3->size = state->immLen;
                inst->operandCount = 3;
            } else {
                /* 普通RMI编码指令（如pshufd）*/
                /* Regular RMI encoding instructions (like pshufd) */
                /* op1: 目标寄存器 - 使用reg字段 */
                /* op1: destination register - use reg field */
                op1->type = DISASM_OP_REG;
                if (state->desc->opSize == DISASM_SIZE_XMM) {
                    /* XMM指令: 使用XMM寄存器 */
                    /* XMM instruction: use XMM register */
                    op1->reg = (disasm_reg_t)(DISASM_REG_XMM0 + inst->reg);
                } else {
                    op1->reg = get_reg_by_size(inst->reg, state->desc->opSize, state->hasRex && (state->rex & 0x08));
                }
                op1->size = (disasm_u8)state->desc->opSize;
                
                if (state->mod == 3) {
                    /* 寄存器模式 / Register mode */
                    disasm_reg_t rm_reg;
                    if (state->desc->opSize == DISASM_SIZE_XMM) {
                        rm_reg = (disasm_reg_t)(DISASM_REG_XMM0 + inst->rm);
                    } else {
                        rm_reg = get_reg_by_size(inst->rm, state->desc->opSize, state->hasRex && (state->rex & 0x08));
                    }
                    /* 如果reg和rm相同，且不是XMM操作数，只显示两个操作数 */
                    /* If reg and rm are the same, and not XMM operand, show only two operands */
                    /* XMM指令（如pshufd）始终需要显示源操作数 */
                    /* XMM instructions (like pshufd) always need to show source operand */
                    if (inst->reg == inst->rm && state->desc->opSize != DISASM_SIZE_XMM) {
                        /* reg和rm相同，跳过第二个操作数 / reg and rm are the same, skip second operand */
                        op2->type = DISASM_OP_IMM;
                        op2->imm = state->immediate;
                        op2->size = state->immLen;
                        inst->operandCount = 2;
                    } else {
                        op2->type = DISASM_OP_REG;
                        op2->reg = rm_reg;
                        op2->size = (disasm_u8)state->desc->opSize;
                        op3->type = DISASM_OP_IMM;
                        op3->imm = state->immediate;
                        op3->size = state->immLen;
                        inst->operandCount = 3;
                    }
                } else {
                    set_memory_operand(state, inst, op2, segmentReg);
                    op2->size = (disasm_u8)state->desc->opSize;
                    op3->type = DISASM_OP_IMM;
                    op3->imm = state->immediate;
                    op3->size = state->immLen;
                    inst->operandCount = 3;
                }
            }
            break;
            
        case DISASM_ENC_MOFFS:
            /* moffs编码: 用于0xA0-0xA3 MOV指令，直接内存偏移量
             * 0xA0: mov al, moffs8
             * 0xA1: mov eax, moffs32 (或rax, moffs64在64位模式下)
             * 0xA2: mov moffs8, al
             * 0xA3: mov moffs32/64, eax/rax
             */
            {
                disasm_mem_size_t effOpSize = get_effective_op_size(state);
                
                /* 获取段寄存器（如果有段前缀）/ Get segment register (if segment prefix present) */
                if (state->segment != 0) {
                    segmentReg = segment_prefix_to_reg(state->segment);
                }
                
                if (state->opcode == 0xA0 || state->opcode == 0xA1) {
                    /* mov reg, moffs: op1 = reg (目标), op2 = moffs (源) */
                    /* 目标寄存器: AL/AX/EAX/RAX */
                    op1->type = DISASM_OP_REG;
                    op1->reg = get_reg_by_size(0, effOpSize, state->hasRex && (state->rex & 0x08));
                    op1->size = (disasm_u8)effOpSize;
                    
                    /* 源操作数: 内存偏移量 */
                    op2->type = DISASM_OP_MEM;
                    op2->mem.base = DISASM_REG_NONE;
                    op2->mem.index = DISASM_REG_NONE;
                    op2->mem.scale = 0;
                    op2->mem.disp = (disasm_s32)state->displacement;  /* moffs存储在displacement字段 */
                    op2->mem.segment = segmentReg;
                    op2->size = (disasm_u8)effOpSize;
                    inst->operandCount = 2;
                } else { /* 0xA2 or 0xA3 */
                    /* mov moffs, reg: op1 = moffs (目标), op2 = reg (源) */
                    /* 目标操作数: 内存偏移量 */
                    op1->type = DISASM_OP_MEM;
                    op1->mem.base = DISASM_REG_NONE;
                    op1->mem.index = DISASM_REG_NONE;
                    op1->mem.scale = 0;
                    op1->mem.disp = (disasm_s32)state->displacement;  /* moffs存储在displacement字段 */
                    op1->mem.segment = segmentReg;
                    op1->size = (disasm_u8)effOpSize;
                    
                    /* 源寄存器: AL/AX/EAX/RAX */
                    op2->type = DISASM_OP_REG;
                    op2->reg = get_reg_by_size(0, effOpSize, state->hasRex && (state->rex & 0x08));
                    op2->size = (disasm_u8)effOpSize;
                    inst->operandCount = 2;
                }
            }
            break;
            
        default:
            DBG_LAYER(4, "未处理的编码类型: %d / Unhandled encoding type: %d", state->desc->encoding);
            break;
    }
}

/* 计算指令属性 / Calculate instruction attributes */
static FORCE_INLINE void calc_inst_attributes(decode_state_t* state, disasm_inst_t* inst) {
    inst->attributes = DISASM_ATTR_NONE;
    
    if (state->desc == NULL) return;
    
    inst->category = state->desc->category;
    
    /* 从指令定义复制预设属性 / Copy pre-set attributes from instruction definition */
    inst->attributes |= state->desc->attributes;
    
    switch (state->desc->category) {
        case DISASM_CAT_CONTROL_TRANSFER:
            inst->attributes |= DISASM_ATTR_BRANCH;
            break;
        default:
            break;
    }
    
    if (state->hasModRM && state->mod == 0 && state->rm == 5 && !state->hasSIB) {
        inst->attributes |= DISASM_ATTR_RIP_REL;
    }
}

static FORCE_INLINE disasm_decode_status_t layer4_parse_semantic(
    disasm_decoder_ctx_t* ctx,
    decode_state_t* state,
    disasm_inst_t* inst
) {
    DBG_LAYER(4, "开始语义解析 / Start semantic parsing");
    
    /* 快速初始化 - 只清零操作数和关键字段 / Fast init - only clear operands and key fields */
    memset(inst->operands, 0, sizeof(inst->operands));
    inst->operandCount = 0;
    inst->length = 0;
    inst->hasModRM = 0;
    inst->hasSIB = 0;
    inst->displacement = 0;
    inst->dispSize = 0;
    inst->immediate = 0;
    inst->immSize = 0;
    inst->opSize = 0;
    
    /* 复制原始字节 / Copy raw bytes */
    disasm_u64 totalLen = state->length;
    DBG_LAYER(4, "state->length = %d, totalLen = %llu", state->length, totalLen);
    if (totalLen > 15) totalLen = 15;
    inst->length = (disasm_u8)totalLen;
    DBG_LAYER(4, "inst->length set to %d", inst->length);
    
    disasm_u64 startOffset = ctx->offset - totalLen;
    DBG_LAYER(4, "ctx->offset = %llu, totalLen = %llu, startOffset = %llu", 
              ctx->offset, totalLen, startOffset);
    DBG_LAYER(4, "ctx->baseAddress = 0x%016llX, inst->address = 0x%016llX",
              ctx->baseAddress, ctx->baseAddress + startOffset);
    for (disasm_u64 i = 0; i < totalLen && (startOffset + i) < ctx->bufferSize; i++) {
        inst->bytes[i] = ctx->buffer[startOffset + i];
    }
    
    /* 设置基本字段 / Set basic fields */
    inst->opcode = state->opcode;
    inst->opcode2 = state->opcode2;
    inst->address = ctx->baseAddress + startOffset;
    
    /* 设置 ModR/M 相关字段 / Set ModR/M related fields */
    inst->hasModRM = state->hasModRM;
    inst->modRM = state->modRM;
    inst->mod = state->mod;
    inst->reg = state->reg;
    inst->rm = state->rm;
    
    /* 设置 SIB 相关字段 / Set SIB related fields */
    inst->hasSIB = state->hasSIB;
    inst->sib = state->sib;
    inst->scale = state->scale;
    inst->index = state->index;
    inst->base = state->base;
    
    /* 设置位移和立即数 / Set displacement and immediate */
    inst->displacement = state->displacement;
    inst->immediate = state->immediate;
    
    /* 应用 REX 扩展 / Apply REX extension */
    apply_rex_extension(state, inst);
    
    /* 设置前缀标志 / Set prefix flags */
    inst->hasLock = state->hasLock;
    inst->hasRep = state->hasRep;
    inst->hasRepne = state->hasRepne;
    
    /* 设置描述符信息 / Set descriptor info */
    if (state->desc != NULL) {
        inst->mnemonic = state->desc->mnemonic;
        inst->mnemonicLen = state->desc->mnemonicLen;
        inst->immSize = (disasm_u8)state->desc->immSize;
        
        /* 设置操作数大小 / Set operand size */
        /* 使用有效操作数大小（考虑66前缀和REX.W前缀） */
        /* Use effective operand size (considering 66 prefix and REX.W prefix) */
        disasm_mem_size_t effOpSize = get_effective_op_size(state);
        inst->opSize = (disasm_u8)effOpSize;
        
        /* 特殊处理: 9B前缀将fn*指令变为f*指令（等待版本） */
        /* Special handling: 9B prefix converts fn* instructions to f* (wait versions) */
        if (state->hasWait && inst->mnemonic != NULL) {
            /* fnstcw -> fstcw, fnstsw -> fstsw 等 (去掉'n') */
            if (strncmp(inst->mnemonic, "fnst", 4) == 0) {
                static char wait_mnemonic[16];
                size_t len = strlen(inst->mnemonic);
                /* 构造新的助记符: f + st... */
                wait_mnemonic[0] = 'f';
                if (len > 2) {
                    memcpy(wait_mnemonic + 1, inst->mnemonic + 2, len - 2);
                }
                wait_mnemonic[len - 1] = '\0';
                inst->mnemonic = wait_mnemonic;
                inst->mnemonicLen = (disasm_u8)(len - 1);
                DBG_LAYER(3, "9B前缀: fnst* -> fst*");
            } else if (strncmp(inst->mnemonic, "fnclex", 6) == 0) {
                inst->mnemonic = "fclex"; inst->mnemonicLen = 5;
                DBG_LAYER(3, "9B前缀: fnclex -> fclex");
            } else if (strncmp(inst->mnemonic, "fninit", 6) == 0) {
                inst->mnemonic = "finit"; inst->mnemonicLen = 5;
                DBG_LAYER(3, "9B前缀: fninit -> finit");
            } else if (strncmp(inst->mnemonic, "fnsave", 6) == 0) {
                inst->mnemonic = "fsave"; inst->mnemonicLen = 5;
                DBG_LAYER(3, "9B前缀: fnsave -> fsave");
            } else if (strncmp(inst->mnemonic, "fnrstor", 7) == 0) {
                inst->mnemonic = "frstor"; inst->mnemonicLen = 6;
                DBG_LAYER(3, "9B前缀: fnrstor -> frstor");
            } else if (strncmp(inst->mnemonic, "fnstenv", 7) == 0) {
                inst->mnemonic = "fstenv"; inst->mnemonicLen = 6;
                DBG_LAYER(3, "9B前缀: fnstenv -> fstenv");
            }
        }
        
        /* 特殊处理: 0F 7E MOVD/MOVQ 指令根据REX.W前缀选择助记符 */
        /* Special handling: 0F 7E MOVD/MOVQ instruction mnemonic based on REX.W prefix */
        /* 注意: F3 0F 7E 已经是 movq，不需要根据 REX.W 修改 */
        /* Note: F3 0F 7E is already movq, no need to modify based on REX.W */
        if (state->isTwoByte && state->opcode2 == 0x7E) {
            /* 检查是否已经是 movq (F3 0F 7E 的情况) */
            /* Check if already movq (F3 0F 7E case) */
            if (state->desc != NULL && state->desc->mnemonic != NULL &&
                strcmp(state->desc->mnemonic, "movq") == 0) {
                /* F3 0F 7E: 已经是 movq，不需要修改 */
                /* F3 0F 7E: already movq, no need to modify */
            } else if (state->hasRex && (state->rex & 0x08)) {
                /* REX.W = 1: 使用 movq */
                inst->mnemonic = "movq"; inst->mnemonicLen = 4;
            } else {
                /* REX.W = 0: 使用 movd */
                inst->mnemonic = "movd"; inst->mnemonicLen = 4;
            }
        }
        
        /* 特殊处理: 0x98 cwde/cdqe 指令根据REX.W前缀选择助记符 */
        /* Special handling: 0x98 cwde/cdqe instruction mnemonic based on REX.W prefix */
        if (!state->isTwoByte && state->opcode == 0x98) {
            if (state->hasRex && (state->rex & 0x08)) {
                /* REX.W = 1: 使用 cdqe (64位符号扩展) */
                inst->mnemonic = "cdqe"; inst->mnemonicLen = 4;
            } else {
                /* REX.W = 0: 使用 cwde (32位符号扩展) */
                inst->mnemonic = "cwde"; inst->mnemonicLen = 4;
            }
        }
        
        /* 特殊处理: 0x9C pushf/pushfq 指令在64位模式下使用pushfq */
        /* Special handling: 0x9C pushf/pushfq instruction uses pushfq in 64-bit mode */
        if (!state->isTwoByte && state->opcode == 0x9C) {
            /* 在64位模式下使用pushfq / Use pushfq in 64-bit mode */
            inst->mnemonic = "pushfq"; inst->mnemonicLen = 6;
        }
        
        /* 特殊处理: 0x9D popf/popfq 指令在64位模式下使用popfq */
        /* Special handling: 0x9D popf/popfq instruction uses popfq in 64-bit mode */
        if (!state->isTwoByte && state->opcode == 0x9D) {
            /* 在64位模式下使用popfq / Use popfq in 64-bit mode */
            inst->mnemonic = "popfq"; inst->mnemonicLen = 5;
        }
        
        /* 设置操作数 / Set operands */
        set_operands(state, inst);
        
        /* 计算属性 / Calculate attributes */
        calc_inst_attributes(state, inst);
        
        /* 注意：符号查找已移至格式化阶段 */
        /* Note: Symbol lookup moved to formatting stage */
    }
    
    DBG_LAYER(4, "语义解析完成 / Semantic parsing complete");
    
    return DISASM_DECODE_OK;
}

/* ============================================================================
 * 极简快速解码 - 绕过所有开销 / Ultra minimal fast decode - bypass all overhead
 * ============================================================================ */
/* 表驱动解码 - 256项查找表 / Table-driven decode - 256 entry lookup table */
/* 表项格式: 位0-3=基础长度, 位4=是否有ModRM, 位5=是否有立即数, 位6-7=立即数大小(0=无,1=imm8,2=imm16,3=imm32) */
static const disasm_u8 inst_len_table[256] = {
    /* 0x00-0x0F */
    0x11, 0x11, 0x11, 0x11, 0x21, 0x41, 0x01, 0x01,  /* ADD Eb,Gb 到 ADD EAX,Iv */
    0x11, 0x11, 0x11, 0x11, 0x21, 0x41, 0x01, 0x00,  /* OR, 0x0F=转义 */
    /* 0x10-0x1F */
    0x11, 0x11, 0x11, 0x11, 0x21, 0x41, 0x01, 0x01,  /* ADC */
    0x11, 0x11, 0x11, 0x11, 0x21, 0x41, 0x01, 0x01,  /* SBB */
    /* 0x20-0x2F */
    0x11, 0x11, 0x11, 0x11, 0x21, 0x41, 0x01, 0x01,  /* AND */
    0x11, 0x11, 0x11, 0x11, 0x21, 0x41, 0x01, 0x01,  /* SUB */
    /* 0x30-0x3F */
    0x11, 0x11, 0x11, 0x11, 0x21, 0x41, 0x01, 0x01,  /* XOR */
    0x11, 0x11, 0x11, 0x11, 0x21, 0x41, 0x01, 0x01,  /* CMP */
    /* 0x40-0x4F */
    0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,  /* INC */
    0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,  /* DEC */
    /* 0x50-0x5F */
    0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,  /* PUSH */
    0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,  /* POP */
    /* 0x60-0x6F */
    0x01, 0x01, 0x01, 0x11, 0x11, 0x41, 0x21, 0x21,  /* PUSHA, POPA, BOUND, ARPL, FS, GS, OpSize, AddrSize */
    0x21, 0x41, 0x21, 0x21, 0x01, 0x01, 0x01, 0x01,  /* PUSH Ib, PUSH Iv, INS, OUTS */
    /* 0x70-0x7F */
    0x21, 0x21, 0x21, 0x21, 0x21, 0x21, 0x21, 0x21,  /* Jcc */
    0x21, 0x21, 0x21, 0x21, 0x21, 0x21, 0x21, 0x21,  /* Jcc */
    /* 0x80-0x8F */
    0x21, 0x41, 0x21, 0x41, 0x11, 0x11, 0x11, 0x11,  /* Grp1, Grp1, MOV Eb,Ib, MOV Ev,Iv */
    0x11, 0x11, 0x11, 0x11, 0x01, 0x01, 0x11, 0x01,  /* MOV, LEA, MOV, POP */
    /* 0x90-0x9F */
    0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,  /* NOP, XCHG */
    0x01, 0x41, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,  /* CBW, CWD, CALLF, WAIT, PUSHF, POPF, SAHF, LAHF */
    /* 0xA0-0xAF */
    0x41, 0x41, 0x41, 0x41, 0x01, 0x01, 0x01, 0x01,  /* MOV AL,Ob 等 */
    0x21, 0x41, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,  /* TEST, STOS, LODS, SCAS */
    /* 0xB0-0xBF */
    0x21, 0x21, 0x21, 0x21, 0x21, 0x21, 0x21, 0x21,  /* MOV r8,Ib */
    0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,  /* MOV r,Iv */
    /* 0xC0-0xCF */
    0x21, 0x21, 0x51, 0x01, 0x11, 0x41, 0x21, 0x01,  /* Grp2, RETN, LES, LDS, MOV Eb,Ib, MOV Ev,Iv */
    0x01, 0x01, 0x51, 0x01, 0x01, 0x01, 0x01, 0x01,  /* ENTER, LEAVE, RETF, INT3, INT, INTO, IRET */
    /* 0xD0-0xDF */
    0x11, 0x11, 0x21, 0x21, 0x01, 0x01, 0x01, 0x01,  /* Grp2 */
    0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,  /* DAA, DAS, AAA, AAS */
    /* 0xE0-0xEF */
    0x21, 0x21, 0x21, 0x21, 0x21, 0x21, 0x61, 0x61,  /* LOOPcc, JMP, IN, OUT */
    0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,  /* CALL, JMP, LJMP */
    /* 0xF0-0xFF */
    0x00, 0x00, 0x00, 0x00, 0x01, 0x01, 0x11, 0x11,  /* LOCK, REP, HLT, CMC, Grp3 */
    0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x11, 0x11,  /* CLC, STC, CLI, STI, CLD, STD, Grp4, Grp5 */
};

/* 0F 扩展指令长度表 / 0F extended instruction length table */
static const disasm_u8 inst_len_table_0f[256] = {
    /* 0x00-0x0F */
    0x11, 0x11, 0x11, 0x11, 0x00, 0x00, 0x00, 0x00,  /* Grp6, Grp7 */
    0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,  /* INVD, WBINVD */
    /* 0x10-0x1F - SSE */
    0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
    0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
    /* 0x20-0x2F */
    0x01, 0x01, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00,
    0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
    /* 0x30-0x3F */
    0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x00, 0x00,
    0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
    /* 0x40-0x4F - CMOV */
    0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
    0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
    /* 0x50-0x5F - SSE */
    0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
    0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
    /* 0x60-0x6F - SSE */
    0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
    0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
    /* 0x70-0x7F - SSE */
    0x21, 0x21, 0x21, 0x21, 0x21, 0x21, 0x21, 0x21,
    0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
    /* 0x80-0x8F - Jcc */
    0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
    0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
    /* 0x90-0x9F - SETcc */
    0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
    0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
    /* 0xA0-0xAF */
    0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
    0x01, 0x01, 0x01, 0x01, 0x11, 0x11, 0x11, 0x11,
    /* 0xB0-0xBF */
    0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
    0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
    /* 0xC0-0xCF */
    0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
    0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
    /* 0xD0-0xDF - SSE */
    0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
    0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
    /* 0xE0-0xEF - SSE */
    0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
    0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
    /* 0xF0-0xFF - SSE */
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
};

/* 前向声明 / Forward declaration */
static disasm_decode_status_t disasm_decode_impl(disasm_decoder_ctx_t* ctx, disasm_inst_t* inst);

/* 极简快速解码 - 直接调用标准解码器 / Ultra minimal fast decode - direct call to standard decoder */
/* 保留此函数用于性能测试对比 / Keep this function for performance test comparison */
disasm_decode_status_t disasm_decode_minimal(
    disasm_decoder_ctx_t* ctx,
    disasm_inst_t* inst
) {
    /* 直接调用完整解码器，功能完全一致 / Direct call to full decoder, identical functionality */
    return disasm_decode_impl(ctx, inst);
}

/* ============================================================================
 * 主解码函数 / Main Decode Function
 * ============================================================================ */

static disasm_decode_status_t disasm_decode_impl(
    disasm_decoder_ctx_t* ctx,
    disasm_inst_t* inst
) {
    /* 使用memset确保所有字节（包括填充字节）都被清零 / Use memset to ensure all bytes (including padding) are cleared */
    decode_state_t state;
    memset(&state, 0, sizeof(decode_state_t));
    disasm_decode_status_t status;
    
    DBG_PRINT("=== 开始解码 / Start decode at offset %llu ===", ctx->offset);
    //disasm_u64 startOffsetDebug = ctx->offset;
    
    /* ========== 缓存查找 / Cache Lookup ========== */
    if (ctx->useCache && ctx->cache != NULL) {
        const char* cached_text = NULL;
        disasm_u8 out_text_len = 0;
        if (inst_cache_lookup(ctx->cache, ctx->buffer + ctx->offset, 
                              (disasm_u8)(ctx->bufferSize - ctx->offset),
                              &cached_text, &out_text_len)) {
            if (cached_text != NULL && out_text_len > 0) {
                DBG_PRINT("缓存命中 / Cache hit");
            }
        }
    }
    
    inst->rex = 0;                  /* REX 字节 / REX byte */
    inst->segment = 0;              /* 段覆盖前缀 / Segment override */

    /* ========== Layer 1: 前缀解析 / Prefix Parsing ========== */
    status = layer1_parse_prefixes(ctx, inst, &state);
    if (UNLIKELY(status != DISASM_DECODE_OK)) {
        DBG_PRINT("Layer 1 失败: %s / Layer 1 failed: %s",
                  decode_status_to_string(status), decode_status_to_string(status));
        return status;
    }

    /* ========== Layer 2: 操作码解析 / Opcode Parsing ========== */
    status = layer2_parse_opcode(ctx, &state);
    if (UNLIKELY(status != DISASM_DECODE_OK)) {
        DBG_PRINT("Layer 2 失败: %s / Layer 2 failed: %s",
                  decode_status_to_string(status), decode_status_to_string(status));
        return status;
    }

    /* ========== Layer 3: 操作数结构解析 / Operand Structure Parsing ========== */
    status = layer3_parse_operands(ctx, &state);
    if (UNLIKELY(status != DISASM_DECODE_OK)) {
        DBG_PRINT("Layer 3 失败: %s / Layer 3 failed: %s",
                  decode_status_to_string(status), decode_status_to_string(status));
        return status;
    }
    
    DBG_PRINT("Layer 3 完成，state.length = %d / Layer 3 complete, state.length = %d", state.length, state.length);
    DBG_PRINT("Layer 3 完成，ctx->offset = %llu / Layer 3 complete, ctx->offset = %llu", ctx->offset, ctx->offset);

    /* ========== Layer 4: 语义解析 / Semantic Parsing ========== */
    status = layer4_parse_semantic(ctx, &state, inst);
    if (UNLIKELY(status != DISASM_DECODE_OK)) {
        DBG_PRINT("Layer 4 失败: %s / Layer 4 failed: %s",
                  decode_status_to_string(status), decode_status_to_string(status));
        return status;
    }
    
    DBG_PRINT("=== 解码成功 / Decode success: %s, 长度 / length: %d ===",
              inst->mnemonic ? inst->mnemonic : "(unknown)", inst->length);
    DBG_PRINT("=== 解码完成，ctx->offset 从 %llu 变为 %llu (推进了 %llu) ===",
              startOffsetDebug, ctx->offset, ctx->offset - startOffsetDebug);
    
    return DISASM_DECODE_OK;
}

/* 带调试的解码函数 / Decode function with debug */
#ifdef SYMBOL_PARSER_KERNEL_MODE
/* 内核模式下不使用调试解码 / Debug decode not used in kernel mode */
disasm_decode_status_t disasm_decode_debug(
    disasm_decoder_ctx_t* ctx,
    disasm_inst_t* inst,
    disasm_u8 expectedLength
) {
    UNREFERENCED_PARAMETER(expectedLength);
    return disasm_decode_impl(ctx, inst);
}
#else
disasm_decode_status_t disasm_decode_debug(
    disasm_decoder_ctx_t* ctx,
    disasm_inst_t* inst,
    disasm_u8 expectedLength
) {
    disasm_decode_status_t status;

    /* 如果expectedLength为0，总是启用调试 / If expectedLength is 0, always enable debug */
    if (expectedLength == 0) {
        printf("\n[DEBUG] Debug decode at offset %llu\n", ctx->offset);
        debug_enable();
        status = disasm_decode(ctx, inst);
        debug_disable();
        printf("[DEBUG] Decode result: status=%d, length=%d\n\n", status, inst->length);
        return status;
    }

    /* 先尝试正常解码 / Try normal decode first */
    status = disasm_decode(ctx, inst);

    /* 如果解码失败或长度不匹配，启用调试并重新解码 / If decode failed or length mismatch, enable debug and re-decode */
    if (status != DISASM_DECODE_OK || inst->length != expectedLength) {
        printf("\n[DEBUG] Length mismatch detected! Expected: %d, Got: %d\n", expectedLength, inst->length);
        printf("[DEBUG] Bytes: ");
        for (disasm_u64 i = 0; i < ctx->bufferSize && i < 15; i++) {
            printf("%02X ", ctx->buffer[i]);
        }
        printf("\n");
        
        /* 重置上下文并启用调试 / Reset context and enable debug */
        disasm_u64 baseAddr = ctx->baseAddress;
        disasm_arch_mode_t mode = ctx->mode;
        const disasm_u8* buffer = ctx->buffer;
        disasm_u64 bufferSize = ctx->bufferSize;
        
        debug_enable();
        disasm_decoder_init(ctx, buffer, bufferSize, baseAddr, mode);
        status = disasm_decode(ctx, inst);
        debug_disable();
        
        printf("[DEBUG] Decode result: status=%d, length=%d\n\n", status, inst->length);
    }
    
    return status;
}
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

disasm_bool disasm_decoder_read_u8(disasm_decoder_ctx_t* ctx, disasm_u8* value) {
    return read_u8(ctx, value);
}

disasm_bool disasm_decoder_read_u16(disasm_decoder_ctx_t* ctx, disasm_u16* value) {
    if (!has_bytes(ctx, 2)) return DISASM_FALSE;
    disasm_u8 bytes[2];
    read_bytes(ctx, bytes, 2);
    *value = bytes[0] | ((disasm_u16)bytes[1] << 8);
    return DISASM_TRUE;
}

disasm_bool disasm_decoder_read_u32(disasm_decoder_ctx_t* ctx, disasm_u32* value) {
    if (!has_bytes(ctx, 4)) return DISASM_FALSE;
    disasm_u8 bytes[4];
    read_bytes(ctx, bytes, 4);
    *value = bytes[0] | ((disasm_u32)bytes[1] << 8) | 
             ((disasm_u32)bytes[2] << 16) | ((disasm_u32)bytes[3] << 24);
    return DISASM_TRUE;
}

disasm_bool disasm_decoder_read_u64(disasm_decoder_ctx_t* ctx, disasm_u64* value) {
    if (!has_bytes(ctx, 8)) return DISASM_FALSE;
    disasm_u8 bytes[8];
    read_bytes(ctx, bytes, 8);
    *value = (disasm_u64)bytes[0] | ((disasm_u64)bytes[1] << 8) | 
             ((disasm_u64)bytes[2] << 16) | ((disasm_u64)bytes[3] << 24) |
             ((disasm_u64)bytes[4] << 32) | ((disasm_u64)bytes[5] << 40) |
             ((disasm_u64)bytes[6] << 48) | ((disasm_u64)bytes[7] << 56);
    return DISASM_TRUE;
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
