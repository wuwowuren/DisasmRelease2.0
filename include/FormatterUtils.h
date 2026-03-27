/*
 * ============================================================================
 * 格式化工具层头文件 / Formatter Utilities Layer Header (Layer 3.1)
 * ============================================================================
 */

#ifndef FORMATTER_UTILS_H
#define FORMATTER_UTILS_H

#include "DisasmTypes.h"
#include "Formatter.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * 外部变量 / External Variables
 * ============================================================================
 */
extern const char hex_lower[];
extern const char hex_upper[];
extern const char hex_byte_table_upper[];
extern const char hex_byte_table_lower[];

/* ============================================================================
 * 基础写入函数 / Basic Write Functions
 * ============================================================================ */

/* 字符写入缓冲区 / Write character to buffer */
disasm_bool write_char(disasm_formatter_ctx_t* ctx, char c);

/* 字符串写入缓冲区 / Write string to buffer */
disasm_bool write_string(disasm_formatter_ctx_t* ctx, const char* str);

/* 批量写入字符串（已知长度）/ Write string with known length */
disasm_bool write_string_n(disasm_formatter_ctx_t* ctx, const char* str, disasm_u64 len);

/* 批量写入多个字符 / Write multiple characters */
disasm_bool write_chars(disasm_formatter_ctx_t* ctx, char c, disasm_u64 count);

/* ============================================================================
 * 内联写入函数 - 减少指针引用 / Inline Write Functions - Reduce Pointer Dereference
 * ============================================================================ */

/* 内联字符写入 - 无边界检查 / Inline char write - no bounds check */
static FORCE_INLINE void write_char_inline(disasm_formatter_ctx_t* ctx, char c) {
    ctx->Outbuffer[ctx->length++] = c;
}

/* 内联字符串写入 - 无边界检查 / Inline string write - no bounds check */
static FORCE_INLINE void write_string_inline(disasm_formatter_ctx_t* ctx, const char* str, disasm_u64 len) {
    memcpy(ctx->Outbuffer + ctx->length, str, len);
    ctx->length += len;
}

/* 内联字面量写入 / Inline literal write */
#define WRITE_CHAR(ctx, c) write_char_inline((ctx), (c))
#define WRITE_STR(ctx, str, len) write_string_inline((ctx), (str), (len))
#define WRITE_LIT_FAST(ctx, str) write_string_inline((ctx), (str), sizeof(str) - 1)

/* ============================================================================
 * 性能优化宏 / Performance Optimization Macros
 * ============================================================================ */

/* 编译期计算字符串长度并写入 / Write literal string with compile-time length calculation */
#define WRITE_LIT(ctx, str) write_string_n((ctx), (str), sizeof(str) - 1)

/* ============================================================================
 * 十六进制格式化 / Hex Formatting
 * ============================================================================ */

/* 写入十六进制数字 / Write hex number */
disasm_bool write_hex(disasm_formatter_ctx_t* ctx, disasm_u64 value, disasm_u8 width);

/* 写入带符号十六进制 / Write signed hex */
disasm_bool write_hex_signed(disasm_formatter_ctx_t* ctx, disasm_s64 value);

/* 写入可变宽度十六进制 / Write hex with auto width */
disasm_bool write_hex_auto(disasm_formatter_ctx_t* ctx, disasm_u64 value);

/* 写入最短十六进制数字（不带前导零）/ Write hex number without leading zeros */
disasm_bool write_hex_minimal(disasm_formatter_ctx_t* ctx, disasm_u64 value);

/* ============================================================================
 * 寄存器和助记符格式化 / Register and Mnemonic Formatting
 * ============================================================================ */

/* 写入寄存器 / Write register */
disasm_bool write_register(disasm_formatter_ctx_t* ctx, disasm_reg_t reg);

/* 写入助记符 / Write mnemonic */
disasm_bool write_mnemonic(disasm_formatter_ctx_t* ctx, const char* mnemonic);

/* 内联寄存器写入 - 极速版本 / Inline register write - ultra-fast */
static FORCE_INLINE void write_register_inline(disasm_formatter_ctx_t* ctx, disasm_reg_t reg) {
    const char* name = ctx->opts.uppercase ? disasm_reg_name_upper(reg) : disasm_reg_name(reg);
    disasm_u8 len = ctx->opts.uppercase ? disasm_reg_name_upper_length(reg) : disasm_reg_name_length(reg);
    write_string_inline(ctx, name, len);
}

/* 内联助记符写入 - 极速版本 / Inline mnemonic write - ultra-fast */
static FORCE_INLINE void write_mnemonic_inline(disasm_formatter_ctx_t* ctx, const char* mnemonic) {
    if (mnemonic == NULL) return;
    
    disasm_u8 len = 0;
    while (mnemonic[len] != '\0' && len < 16) len++;
    
    if (!ctx->opts.uppercase) {
        write_string_inline(ctx, mnemonic, len);
        return;
    }
    
    disasm_u8* dst = ctx->Outbuffer + ctx->length;
    for (disasm_u8 i = 0; i < len; i++) {
        char c = mnemonic[i];
        dst[i] = (disasm_u8)((c >= 'a' && c <= 'z') ? (c - 32) : c);
    }
    ctx->length += len;
}

/* 内联助记符写入 - 带长度版本 / Inline mnemonic write - with length */
static FORCE_INLINE void write_mnemonic_len_inline(disasm_formatter_ctx_t* ctx, const char* mnemonic, disasm_u8 len) {
    if (mnemonic == NULL || len == 0) return;
    
    if (!ctx->opts.uppercase) {
        write_string_inline(ctx, mnemonic, len);
        return;
    }
    
    disasm_u8* dst = ctx->Outbuffer + ctx->length;
    for (disasm_u8 i = 0; i < len; i++) {
        char c = mnemonic[i];
        dst[i] = (c >= 'a' && c <= 'z') ? (c - 32) : c;
    }
    ctx->length += len;
}

#define WRITE_REG(ctx, reg) write_register_inline((ctx), (reg))
#define WRITE_MNEM(ctx, mnem) write_mnemonic_inline((ctx), (mnem))
#define WRITE_MNEM_LEN(ctx, mnem, len) write_mnemonic_len_inline((ctx), (mnem), (len))

/* ============================================================================
 * 地址和字节码格式化 / Address and Bytes Formatting
 * ============================================================================ */

/* 格式化地址 / Format address */
disasm_bool format_address(disasm_formatter_ctx_t* ctx, disasm_u64 address);

/* 格式化字节码 / Format bytes */
disasm_bool format_bytes(disasm_formatter_ctx_t* ctx, const disasm_u8* bytes, disasm_u8 count);

/* ============================================================================
 * 极速格式化函数 / Ultra-fast Formatting Functions
 * ============================================================================ */

/* 批量格式化字节码 - 使用查找表优化 / Batch format bytes using lookup table */
disasm_bool write_bytes_hex_fast(
    disasm_formatter_ctx_t* ctx,
    const disasm_u8* bytes,
    disasm_u8 count
);

/* 快速格式化64位地址 - 使用查找表 / Fast 64-bit address formatting */
disasm_bool write_address_fast(
    disasm_formatter_ctx_t* ctx,
    disasm_u64 address
);

#ifdef __cplusplus
}
#endif

#endif /* FORMATTER_UTILS_H */
