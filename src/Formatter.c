/*
 * ============================================================================
 * 格式化层主接口 / Formatter Layer Main Interface (Layer 3)
 * ============================================================================
 *
 * 主格式化接口，根据操作码长度分发到不同的子层
 * Main formatting interface, dispatches to different sub-layers based on opcode length
 *
 * 分层结构 / Layer Structure:
 * - Layer 3.1: FormatterUtils.c - 基础辅助函数
 * - Layer 3.2: FormatterOperand.c - 操作数格式化
 * - Layer 3.3: FormatterSingleByte.c - 单字节操作码 (0x00-0xFF)
 * - Layer 3.4: FormatterTwoByte.c - 双字节操作码 (0x0F xx)
 * - Layer 3.5: FormatterThreeByte.c - 三字节操作码 (0x0F 38/3A xx)
 *
 * 支持 Windows 内核/用户层，跨平台
 * Supports Windows Kernel/User mode, Cross-platform
 *
 * ============================================================================
 */

/* 检测内核模式 / Detect kernel mode */
#include "DisasmTypes.h"

#if DISASM_IS_KERNEL_MODE
    #define SYMBOL_PARSER_KERNEL_MODE 1
#endif

#include "Formatter.h"
#include "FormatterUtils.h"
#include "FormatterOperand.h"
#include "FormatterSingleByte.h"
#include "FormatterTwoByte.h"
#include "FormatterThreeByte.h"

#ifndef SYMBOL_PARSER_KERNEL_MODE
    #include <string.h>  /* for memset */
#else
    #define memset(dest, val, size) RtlFillMemory((dest), (size), (val))
#endif

/* 外部十六进制表 / External hex tables */
extern const char hex_lower[];
extern const char hex_upper[];

/* 外部查找表 / External lookup tables */
extern const char hex_byte_table_upper[];
extern const char hex_byte_table_lower[];

/* ============================================================================
 * 格式化器 API 实现 / Formatter API Implementation
 * ============================================================================ */

disasm_format_opts_t disasm_format_opts_default(void) {
    disasm_format_opts_t opts;
    opts.showAddress = DISASM_TRUE;
    opts.showBytes = DISASM_TRUE;
    opts.showMnemonic = DISASM_TRUE;
    opts.showOperands = DISASM_TRUE;
    opts.uppercase = DISASM_TRUE;  /* 默认使用大写 / Default to uppercase */
    opts.hexPrefix = DISASM_FALSE;
    opts.ripRelative = DISASM_TRUE;
    opts.bytesWidth = 12;
    return opts;
}

disasm_bool disasm_formatter_init(
    disasm_formatter_ctx_t* ctx,
    disasm_u8* buffer,
    disasm_u64 bufferSize,
    const disasm_format_opts_t* opts
) {
    if (ctx == NULL || buffer == NULL || bufferSize == 0) {
        return DISASM_FALSE;
    }

    ctx->Outbuffer = buffer;
    ctx->OutbufferSize = bufferSize;
    ctx->length = 0;
    ctx->Outbuffer[0] = '\0';

    if (opts != NULL) {
        ctx->opts = *opts;
    } else {
        ctx->opts = disasm_format_opts_default();
    }
    
    ctx->symCache = NULL;  /* 默认无符号缓存 / Default no symbol cache */

    return DISASM_TRUE;
}

/* 设置符号缓存 / Set symbol cache */
void disasm_formatter_set_symbol_cache(
    disasm_formatter_ctx_t* ctx,
    void* symCache
) {
    if (ctx != NULL) {
        ctx->symCache = symCache;
    }
}

/* ============================================================================
 * 指令分发器 / Instruction Dispatcher
 * ============================================================================ */

/* 根据操作码长度选择格式化器 / Select formatter based on opcode length */
static FORCE_INLINE disasm_bool dispatch_format(
    disasm_formatter_ctx_t* ctx,
    const disasm_inst_t* inst
) {
    /* 检查是否为三字节操作码 (0F 38 xx 或 0F 3A xx) */
    /* Check for three-byte opcodes (0F 38 xx or 0F 3A xx) */
    if (inst->opcode == 0x0F) {
        if (inst->opcode2 == 0x38) {
            /* 三字节操作码: 0F 38 xx */
            /* Three-byte opcode: 0F 38 xx */
            return format_three_byte_38_inst(ctx, inst);
        } else if (inst->opcode2 == 0x3A) {
            /* 三字节操作码: 0F 3A xx */
            /* Three-byte opcode: 0F 3A xx */
            return format_three_byte_3a_inst(ctx, inst);
        } else {
            /* 双字节操作码: 0F xx */
            /* Two-byte opcode: 0F xx */
            return format_two_byte_inst(ctx, inst);
        }
    }

    /* 单字节操作码 */
    /* Single-byte opcode */
    return format_single_byte_inst(ctx, inst);
}

/* ============================================================================
 * 主格式化函数 - 极速优化版本 / Main Formatting Function - Ultra-fast Optimized
 * ============================================================================ */

/* 计算最大格式化长度 / Calculate maximum format length */
#define MAX_FORMAT_LEN 256

disasm_bool disasm_format(
    disasm_formatter_ctx_t* ctx,
    const disasm_inst_t* inst
) {
    if (ctx == NULL || inst == NULL) {
        return DISASM_FALSE;
    }

    /* 缓存指针减少重复访问 / Cache pointers to reduce repeated access */
    disasm_u8* dst = ctx->Outbuffer;
    disasm_u64* plen = &ctx->length;
    *plen = 0;
    
    ctx->inst = inst;

    /* 预计算需要的最大长度 / Pre-calculate maximum needed length */
    disasm_u64 max_needed = 0;
    if (ctx->opts.showAddress) {
        max_needed += (ctx->opts.hexPrefix ? 2 : 0) + 16 + 2;
    }
    if (ctx->opts.showBytes) {
        max_needed += ctx->opts.bytesWidth;
    }
    max_needed += 32;
    
    if (max_needed >= ctx->OutbufferSize) {
        return DISASM_FALSE;
    }

    /* 格式化地址 - 极速内联版本 / Format address - ultra-fast inline */
    if (ctx->opts.showAddress) {
        if (ctx->opts.hexPrefix) {
            dst[(*plen)++] = '0';
            dst[(*plen)++] = 'x';
        }
        
        {
            const disasm_u8* table =  ctx->opts.uppercase ? hex_byte_table_upper : hex_byte_table_lower;
            disasm_u8* d = dst + *plen;
            disasm_u64 address = inst->address;
            
            for (int i = 7; i >= 0; i--) {
                disasm_u8 byte = (address >> (i * 8)) & 0xFF;
                d[(7 - i) * 2] = table[byte * 2];
                d[(7 - i) * 2 + 1] = table[byte * 2 + 1];
            }
            *plen += 16;
        }
        
        dst[(*plen)++] = ' ';
        dst[(*plen)++] = ' ';
    }

    /* 格式化字节码 - 极速内联版本 / Format bytes - ultra-fast inline */
    if (ctx->opts.showBytes) {
        disasm_u8 byte_count = inst->length;
        if (byte_count > ctx->opts.bytesWidth / 3) {
            byte_count = ctx->opts.bytesWidth / 3;
        }
        
        {
            const disasm_u8 * table =  ctx->opts.uppercase ? hex_byte_table_upper : hex_byte_table_lower;
            disasm_u8* d = dst + *plen;
            
            for (disasm_u8 i = 0; i < byte_count; i++) {
                disasm_u8 byte = inst->bytes[i];
                d[i * 3] = table[byte * 2];
                d[i * 3 + 1] = table[byte * 2 + 1];
                d[i * 3 + 2] = ' ';
            }
            *plen += byte_count * 3;
            
            disasm_u8 written = byte_count * 3;
            if (written < ctx->opts.bytesWidth) {
                memset(dst + *plen, ' ', ctx->opts.bytesWidth - written);
                *plen += ctx->opts.bytesWidth - written;
            }
        }
    }

    /* 分派到对应的格式化器 / Dispatch to appropriate formatter */
    disasm_bool result = dispatch_format(ctx, inst);
    
    /* 确保字符串正确终止 / Ensure string is properly terminated */
    dst[*plen] = '\0';
    
    return result;
}

/* ============================================================================
 * 独立格式化函数 / Standalone Formatting Functions
 * ============================================================================ */

disasm_u64 disasm_format_address(
    char* buffer,
    disasm_u64 bufferSize,
    disasm_u64 address,
    disasm_bool uppercase
) {
    const char* hex = uppercase ? hex_upper : hex_lower;
    disasm_u8 i;

    if (buffer == NULL || bufferSize < 17) {
        return 0;
    }

    for (i = 0; i < 16; i++) {
        buffer[15 - i] = hex[address & 0x0F];
        address >>= 4;
    }
    buffer[16] = '\0';

    return 16;
}

disasm_u64 disasm_format_bytes(
    char* buffer,
    disasm_u64 bufferSize,
    const disasm_u8* bytes,
    disasm_u8 count,
    disasm_bool uppercase
) {
    const char* hex = uppercase ? hex_upper : hex_lower;
    disasm_u8 i;
    disasm_u64 pos = 0;

    if (buffer == NULL || bytes == NULL || bufferSize < (disasm_u64)(count * 3)) {
        return 0;
    }

    for (i = 0; i < count; i++) {
        buffer[pos++] = hex[bytes[i] >> 4];
        buffer[pos++] = hex[bytes[i] & 0x0F];
        buffer[pos++] = ' ';
    }

    if (pos > 0) {
        buffer[pos - 1] = '\0'; /* 移除最后一个空格 / Remove last space */
    } else {
        buffer[0] = '\0';
    }

    return pos > 0 ? pos - 1 : 0;
}

disasm_bool disasm_format_inst(
    const disasm_inst_t* inst,
    disasm_u8* buffer,
    disasm_u64 bufferSize,
    const disasm_format_opts_t* opts
) {
    disasm_formatter_ctx_t ctx;

    if (inst == NULL || buffer == NULL || bufferSize == 0) {
        return DISASM_FALSE;
    }

    if (!disasm_formatter_init(&ctx, buffer, bufferSize, opts)) {
        return DISASM_FALSE;
    }

    return disasm_format(&ctx, inst);
}
