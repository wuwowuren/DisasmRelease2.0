/*
 * ============================================================================
 * 格式化工具层 / Formatter Utilities Layer (Layer 3.1)
 * ============================================================================
 *
 * 基础辅助函数：字符写入、字符串写入、十六进制转换等
 * Basic helper functions: character writing, string writing, hex conversion, etc.
 *
 * ============================================================================
 */

#include "Formatter.h"
#include "FormatterUtils.h"

/* ============================================================================
 * 十六进制字符表 / Hex character tables
 * ============================================================================
 */
const char hex_lower[] = "0123456789abcdef";
const char hex_upper[] = "0123456789ABCDEF";

/* ============================================================================
 * 优化的双字节十六进制查找表 / Optimized 2-byte hex lookup table
 * 256项，每项2字符，用于快速字节到十六进制转换
 * ============================================================================
 */
const char hex_byte_table_upper[] =
    "000102030405060708090A0B0C0D0E0F"
    "101112131415161718191A1B1C1D1E1F"
    "202122232425262728292A2B2C2D2E2F"
    "303132333435363738393A3B3C3D3E3F"
    "404142434445464748494A4B4C4D4E4F"
    "505152535455565758595A5B5C5D5E5F"
    "606162636465666768696A6B6C6D6E6F"
    "707172737475767778797A7B7C7D7E7F"
    "808182838485868788898A8B8C8D8E8F"
    "909192939495969798999A9B9C9D9E9F"
    "A0A1A2A3A4A5A6A7A8A9AAABACADAEAF"
    "B0B1B2B3B4B5B6B7B8B9BABBBCBDBEBF"
    "C0C1C2C3C4C5C6C7C8C9CACBCCCDCECF"
    "D0D1D2D3D4D5D6D7D8D9DADBDCDDDEDF"
    "E0E1E2E3E4E5E6E7E8E9EAEBECEDEEEF"
    "F0F1F2F3F4F5F6F7F8F9FAFBFCFDFEFF";

const char hex_byte_table_lower[] =
    "000102030405060708090a0b0c0d0e0f"
    "101112131415161718191a1b1c1d1e1f"
    "202122232425262728292a2b2c2d2e2f"
    "303132333435363738393a3b3c3d3e3f"
    "404142434445464748494a4b4c4d4e4f"
    "505152535455565758595a5b5c5d5e5f"
    "606162636465666768696a6b6c6d6e6f"
    "707172737475767778797a7b7c7d7e7f"
    "808182838485868788898a8b8c8d8e8f"
    "909192939495969798999a9b9c9d9e9f"
    "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf"
    "b0b1b2b3b4b5b6b7b8b9babbbcbdbebf"
    "c0c1c2c3c4c5c6c7c8c9cacbcccdcecf"
    "d0d1d2d3d4d5d6d7d8d9dadbdcdddedf"
    "e0e1e2e3e4e5e6e7e8e9eaebecedeeef"
    "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff";

/* ============================================================================
 * 基础写入函数 / Basic Write Functions
 * ============================================================================ */

/* 字符写入缓冲区 - 不写\0 / Write character to buffer - no null terminator */
disasm_bool write_char(disasm_formatter_ctx_t* ctx, char c) {
    if (ctx->length + 1 >= ctx->OutbufferSize) {
        return DISASM_FALSE;
    }
    ctx->Outbuffer[ctx->length++] = c;
    return DISASM_TRUE;
}

/* 字符串写入缓冲区 - 不写\0 / Write string to buffer - no null terminator */
disasm_bool write_string(disasm_formatter_ctx_t* ctx, const char* str) {
    const char* s = str;
    disasm_u8* dst = ctx->Outbuffer + ctx->length;
    disasm_u64 remaining = ctx->OutbufferSize - ctx->length - 1;
    disasm_u64 i = 0;
    
    while (s[i] != '\0' && i < remaining) {
        dst[i] = s[i];
        i++;
    }
    
    ctx->length += i;
    return s[i] == '\0';
}

/* 批量写入字符串（已知长度）- 不写\0 / Write string with known length - no null terminator */
disasm_bool write_string_n(disasm_formatter_ctx_t* ctx, const char* str, disasm_u64 len) {
    if (ctx->length + len >= ctx->OutbufferSize) {
        return DISASM_FALSE;
    }
    
    memcpy(ctx->Outbuffer + ctx->length, str, (size_t)len);
    ctx->length += len;
    return DISASM_TRUE;
}

/* 极速批量写入 - 无边界检查（调用者保证安全）/ Ultra-fast batch write - no bounds check */
static inline void write_fast_nocheck(disasm_formatter_ctx_t* ctx, const char* str, disasm_u64 len) {
    memcpy(ctx->Outbuffer + ctx->length, str, (size_t)len);
    ctx->length += len;
}

/* 极速字符写入 - 无边界检查 / Ultra-fast char write - no bounds check */
static inline void write_char_fast(disasm_formatter_ctx_t* ctx, char c) {
    ctx->Outbuffer[ctx->length++] = c;
}

/* 批量预检查写入 / Batch write with pre-check */
disasm_bool write_batch_start(disasm_formatter_ctx_t* ctx, disasm_u64 max_len) {
    if (ctx->length + max_len >= ctx->OutbufferSize) {
        return DISASM_FALSE;
    }
    return DISASM_TRUE;
}

/* 批量写入结束 / Batch write end */
static inline void write_batch_end(disasm_formatter_ctx_t* ctx) {
    ctx->Outbuffer[ctx->length] = '\0';
}

/* 批量写入多个字符 - 不写\0 / Write multiple characters - no null terminator */
disasm_bool write_chars(disasm_formatter_ctx_t* ctx, char c, disasm_u64 count) {
    if (ctx->length + count >= ctx->OutbufferSize) {
        return DISASM_FALSE;
    }
    
    memset(ctx->Outbuffer + ctx->length, c, (size_t)count);
    ctx->length += count;
    return DISASM_TRUE;
}

/* ============================================================================
 * 十六进制格式化 / Hex Formatting
 * ============================================================================ */

/* 使用查找表快速写入字节十六进制 - 极速版本 / Fast byte hex using lookup table */
static inline void write_byte_hex_fast(char* dst, disasm_u8 byte, disasm_bool uppercase) {
    const char* table = uppercase ? hex_byte_table_upper : hex_byte_table_lower;
    dst[0] = table[byte * 2];
    dst[1] = table[byte * 2 + 1];
}

/* 批量格式化字节码 - 不写\0 / Batch format bytes - no null terminator */
disasm_bool write_bytes_hex_fast(
    disasm_formatter_ctx_t* ctx,
    const disasm_u8* bytes,
    disasm_u8 count
) {
    if (ctx->length + count * 3 > ctx->OutbufferSize) {
        return DISASM_FALSE;
    }
    
    disasm_u8* dst = ctx->Outbuffer + ctx->length;
    const char* table = ctx->opts.uppercase ? hex_byte_table_upper : hex_byte_table_lower;
    
    for (disasm_u8 i = 0; i < count; i++) {
        disasm_u8 byte = bytes[i];
        dst[i * 3] = table[byte * 2];
        dst[i * 3 + 1] = table[byte * 2 + 1];
        dst[i * 3 + 2] = ' ';
    }
    
    ctx->length += count * 3;
    return DISASM_TRUE;
}

/* 快速格式化64位地址 - 不写\0 / Fast 64-bit address formatting - no null terminator */
disasm_bool write_address_fast(
    disasm_formatter_ctx_t* ctx,
    disasm_u64 address
) {
    if (ctx->length + 16 >= ctx->OutbufferSize) {
        return DISASM_FALSE;
    }
    
    disasm_u8* dst = ctx->Outbuffer + ctx->length;
    const char* table = ctx->opts.uppercase ? hex_byte_table_upper : hex_byte_table_lower;
    
    for (int i = 7; i >= 0; i--) {
        disasm_u8 byte = (address >> (i * 8)) & 0xFF;
        dst[(7 - i) * 2] = table[byte * 2];
        dst[(7 - i) * 2 + 1] = table[byte * 2 + 1];
    }
    
    ctx->length += 16;
    return DISASM_TRUE;
}

/* 写入十六进制数字 - 不写\0 / Write hex number - no null terminator */
disasm_bool write_hex(disasm_formatter_ctx_t* ctx, disasm_u64 value, disasm_u8 width) {
    if (ctx->length + width >= ctx->OutbufferSize) {
        return DISASM_FALSE;
    }
    
    const char* hex = ctx->opts.uppercase ? hex_upper : hex_lower;
    disasm_u8* dst = ctx->Outbuffer + ctx->length;
    
    for (disasm_s8 i = width - 1; i >= 0; i--) {
        dst[i] = hex[value & 0x0F];
        value >>= 4;
    }
    
    ctx->length += width;
    return DISASM_TRUE;
}

/* 写入最短十六进制数字（不带前导零）- 极速版本 / Write hex number without leading zeros - ultra-fast */
disasm_bool write_hex_minimal(disasm_formatter_ctx_t* ctx, disasm_u64 value) {
    const char* hex = ctx->opts.uppercase ? hex_upper : hex_lower;
    
    if (value == 0) {
        return write_char(ctx, '0');
    }
    
    if (ctx->length + 16 >= ctx->OutbufferSize) {
        return DISASM_FALSE;
    }
    
    disasm_u8* dst = ctx->Outbuffer + ctx->length;
    disasm_u8 pos = 0;
    
#if defined(_MSC_VER) && defined(_M_X64)
    /* 使用 BSR 指令快速找到最高有效位 / Use BSR to find highest bit quickly */
    unsigned long msb;
    if (_BitScanReverse64(&msb, value)) {
        disasm_u8 hex_digits = (disasm_u8)((msb >> 2) + 1);
        
        /* 使用查找表批量写入 / Use lookup table for batch write */
        for (disasm_s8 i = hex_digits - 1; i >= 0; i--) {
            dst[pos++] = hex[(value >> (i * 4)) & 0x0F];
        }
    }
#else
    /* 通用方法：使用字节查找表 / Generic: use byte lookup table */
    const char* table = ctx->opts.uppercase ? hex_byte_table_upper : hex_byte_table_lower;
    
    /* 跳过前导零字节 / Skip leading zero bytes */
    disasm_bool started = DISASM_FALSE;
    for (int i = 7; i >= 0; i--) {
        disasm_u8 byte = (value >> (i * 8)) & 0xFF;
        if (byte != 0 || started) {
            if (!started) {
                /* 第一个非零字节，跳过前导零半字节 / First non-zero byte, skip leading zero nibbles */
                if (byte >> 4) {
                    dst[pos++] = hex[byte >> 4];
                    dst[pos++] = hex[byte & 0x0F];
                } else {
                    dst[pos++] = hex[byte & 0x0F];
                }
                started = DISASM_TRUE;
            } else {
                dst[pos++] = table[byte * 2];
                dst[pos++] = table[byte * 2 + 1];
            }
        }
    }
#endif
    
    ctx->length += pos;
    return DISASM_TRUE;
}

/* 写入带符号十六进制 / Write signed hex */
disasm_bool write_hex_signed(disasm_formatter_ctx_t* ctx, disasm_s64 value) {
    if (value < 0) {
        write_char(ctx, '-');
        value = -value;
    } else {
        write_char(ctx, '+');
    }

    if (ctx->opts.hexPrefix) {
        WRITE_LIT(ctx, "0x");
    }

    /* 计算需要的宽度 / Calculate required width */
    if (value <= 0xFF) {
        write_hex(ctx, (disasm_u64)value, 2);
    } else if (value <= 0xFFFF) {
        write_hex(ctx, (disasm_u64)value, 4);
    } else if (value <= 0xFFFFFFFF) {
        write_hex(ctx, (disasm_u64)value, 8);
    } else {
        write_hex(ctx, (disasm_u64)value, 16);
    }

    return DISASM_TRUE;
}

/* 写入可变宽度十六进制 - 极速版本 / Write hex with auto width - ultra-fast */
disasm_bool write_hex_auto(disasm_formatter_ctx_t* ctx, disasm_u64 value) {
    if (ctx->length + 16 >= ctx->OutbufferSize) {
        return DISASM_FALSE;
    }
    
    disasm_u8* dst = ctx->Outbuffer + ctx->length;
    const char* table = ctx->opts.uppercase ? hex_byte_table_upper : hex_byte_table_lower;
    
#if defined(_MSC_VER) && defined(_M_X64)
    unsigned long msb;
    if (_BitScanReverse64(&msb, value)) {
        disasm_u8 bytes_needed = (disasm_u8)((msb >> 3) + 1);
        disasm_u8 pos = 0;
        
        for (int i = bytes_needed - 1; i >= 0; i--) {
            disasm_u8 byte = (value >> (i * 8)) & 0xFF;
            dst[pos++] = table[byte * 2];
            dst[pos++] = table[byte * 2 + 1];
        }
        ctx->length += pos;
        return DISASM_TRUE;
    }
    return write_char(ctx, '0');
#else
    if (value == 0) {
        dst[0] = '0';
        dst[1] = '0';
        ctx->length += 2;
        return DISASM_TRUE;
    }
    
    disasm_u8 pos = 0;
    disasm_bool started = DISASM_FALSE;
    
    for (int i = 7; i >= 0; i--) {
        disasm_u8 byte = (value >> (i * 8)) & 0xFF;
        if (started || byte != 0) {
            dst[pos++] = table[byte * 2];
            dst[pos++] = table[byte * 2 + 1];
            started = DISASM_TRUE;
        }
    }
    
    ctx->length += pos;
    return DISASM_TRUE;
#endif
}

/* ============================================================================
 * 寄存器和助记符格式化 / Register and Mnemonic Formatting
 * ============================================================================ */

/* 写入寄存器 - 优化版本 / Write register - optimized version */
disasm_bool write_register(disasm_formatter_ctx_t* ctx, disasm_reg_t reg) {
    if (ctx->opts.uppercase) {
        /* 使用预计算的大写名称和长度 / Use precomputed uppercase name and length */
        const char* name = disasm_reg_name_upper(reg);
        disasm_u8 len = disasm_reg_name_upper_length(reg);
        return write_string_n(ctx, name, len);
    }
    /* 使用预计算的名称和长度 / Use precomputed name and length */
    const char* name = disasm_reg_name(reg);
    disasm_u8 len = disasm_reg_name_length(reg);
    return write_string_n(ctx, name, len);
}

/* 快速计算字符串长度（针对短字符串优化）/ Fast string length calculation (optimized for short strings) */
static inline disasm_u8 fast_strlen(const char* str) {
    if (str == NULL) {
        return 0;
    }
    disasm_u8 len = 0;
    while (str[len] != '\0' && len < 255) {
        len++;
    }
    return len;
}

/* 写入助记符 - 不写\0 / Write mnemonic - no null terminator */
disasm_bool write_mnemonic(disasm_formatter_ctx_t* ctx, const char* mnemonic) {
    if (mnemonic == NULL || ctx == NULL) {
        return DISASM_FALSE;
    }
    
    disasm_u8 len = fast_strlen(mnemonic);
    
    if (!ctx->opts.uppercase) {
        return write_string_n(ctx, mnemonic, len);
    }
    
    if (ctx->length + len >= ctx->OutbufferSize) {
        return DISASM_FALSE;
    }
    
    disasm_u8* dst = ctx->Outbuffer + ctx->length;
    for (disasm_u8 i = 0; i < len; i++) {
        char c = mnemonic[i];
        dst[i] = (c >= 'a' && c <= 'z') ? (c - 'a' + 'A') : c;
    }
    
    ctx->length += len;
    return DISASM_TRUE;
}

/* ============================================================================
 * 地址和字节码格式化 / Address and Bytes Formatting
 * ============================================================================ */

/* 格式化地址 - 不写\0 / Format address - no null terminator */
disasm_bool format_address(disasm_formatter_ctx_t* ctx, disasm_u64 address) {
    disasm_u64 total_len = 16;
    if (ctx->opts.hexPrefix) {
        total_len += 2;
    }
    
    if (ctx->length + total_len >= ctx->OutbufferSize) {
        return DISASM_FALSE;
    }
    
    disasm_u8* dst = ctx->Outbuffer + ctx->length;
    const char* hex = ctx->opts.uppercase ? hex_upper : hex_lower;
    
    if (ctx->opts.hexPrefix) {
        *dst++ = '0';
        *dst++ = 'x';
    }
    
    for (disasm_s8 i = 15; i >= 0; i--) {
        dst[i] = hex[address & 0x0F];
        address >>= 4;
    }
    
    ctx->length += total_len;
    return DISASM_TRUE;
}

/* 格式化字节码 - 不写\0 / Format bytes - no null terminator */
disasm_bool format_bytes(disasm_formatter_ctx_t* ctx, const disasm_u8* bytes, disasm_u8 count) {
    disasm_u8 byte_count = count;
    if (byte_count > ctx->opts.bytesWidth / 3) {
        byte_count = ctx->opts.bytesWidth / 3;
    }
    
    disasm_u8 total_len = (disasm_u8)(byte_count * 3);
    if (ctx->length + ctx->opts.bytesWidth >= ctx->OutbufferSize) {
        return DISASM_FALSE;
    }
    
    disasm_u8* dst = ctx->Outbuffer + ctx->length;
    const char* hex = ctx->opts.uppercase ? hex_upper : hex_lower;
    
    for (disasm_u8 j = 0; j < byte_count; j++) {
        dst[j * 3] = hex[bytes[j] >> 4];
        dst[j * 3 + 1] = hex[bytes[j] & 0x0F];
        dst[j * 3 + 2] = ' ';
    }
    
    for (disasm_u8 j = total_len; j < ctx->opts.bytesWidth; j++) {
        dst[j] = ' ';
    }
    
    ctx->length += ctx->opts.bytesWidth;
    return DISASM_TRUE;
}
