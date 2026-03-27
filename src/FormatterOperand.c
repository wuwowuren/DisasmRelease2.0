/*
 * ============================================================================
 * 操作数格式化层 / Operand Formatter Layer (Layer 3.2)
 * ============================================================================
 *
 * 操作数格式化：寄存器、内存、立即数、相对地址
 * Operand formatting: register, memory, immediate, relative address
 *
 * ============================================================================
 */

#include "FormatterOperand.h"
#include "FormatterUtils.h"
#include "SymbolCache.h"

/* 内存操作数大小前缀查找表 / Memory operand size prefix lookup table */
static const struct {
    const char* str;
    disasm_u8 len;
} mem_size_prefix[] = {
    [DISASM_SIZE_BYTE]  = {"byte ptr ", 9},
    [DISASM_SIZE_WORD]  = {"word ptr ", 9},
    [DISASM_SIZE_DWORD] = {"dword ptr ", 10},
    [DISASM_SIZE_QWORD] = {"qword ptr ", 10},
    [DISASM_SIZE_XMM]   = {"xmmword ptr ", 12},
    [DISASM_SIZE_YMM]   = {"ymmword ptr ", 12},
};

/* ============================================================================
 * 寄存器操作数格式化 / Register Operand Formatting
 * ============================================================================ */

/* 格式化寄存器操作数 / Format register operand */
static disasm_bool format_reg_operand(
    disasm_formatter_ctx_t* ctx,
    const disasm_operand_t* op
) {
    return write_register(ctx, op->reg);
}

/* ============================================================================
 * 内存操作数格式化 / Memory Operand Formatting
 * ============================================================================ */

/* 格式化内存位移 / Format memory displacement */
static disasm_bool format_mem_displacement(
    disasm_formatter_ctx_t* ctx,
    const disasm_operand_t* op
) {
    disasm_s64 disp = op->mem.disp;
    disasm_reg_t base = op->mem.base;
    disasm_reg_t index = op->mem.index;
    disasm_u64 abs_disp;
    disasm_bool isNegative = DISASM_FALSE;
    
    /* 根据dispSize确定实际的符号 / Determine actual sign based on dispSize */
    disasm_u8 dispSize = (ctx->inst != NULL) ? ctx->inst->dispSize : 4;
    if (dispSize == 4) {
        /* 32位位移：截断后判断符号 / 32-bit displacement: truncate then check sign */
        isNegative = ((disasm_s32)disp < 0);
    } else if (dispSize == 2) {
        /* 16位位移 / 16-bit displacement */
        isNegative = ((disasm_s16)disp < 0);
    } else if (dispSize == 1) {
        /* 8位位移 / 8-bit displacement */
        isNegative = ((disasm_s8)disp < 0);
    } else {
        /* 默认64位 / Default 64-bit */
        isNegative = (disp < 0);
    }
    
    if (disp != 0 || (base == DISASM_REG_NONE && index == DISASM_REG_NONE)) {
        if (base != DISASM_REG_NONE || index != DISASM_REG_NONE) {
            WRITE_CHAR(ctx, isNegative ? '-' : '+');
        }

        if (ctx->opts.hexPrefix) {
            WRITE_LIT_FAST(ctx, "0x");
        }

        if (base == DISASM_REG_NONE && index == DISASM_REG_NONE) {
            write_hex_minimal(ctx, (disasm_u64)disp);
        } else {
            if (dispSize == 4) {
                disasm_s32 disp32 = (disasm_s32)disp;
                abs_disp = isNegative ? (disasm_u64)(-disp32) : (disasm_u64)disp32;
            } else if (dispSize == 2) {
                disasm_s16 disp16 = (disasm_s16)disp;
                abs_disp = isNegative ? (disasm_u64)(-disp16) : (disasm_u64)disp16;
            } else if (dispSize == 1) {
                disasm_s8 disp8 = (disasm_s8)disp;
                abs_disp = isNegative ? (disasm_u64)(-disp8) : (disasm_u64)disp8;
            } else {
                abs_disp = isNegative ? (disasm_u64)(-disp) : (disasm_u64)disp;
            }
            write_hex_auto(ctx, abs_disp);
        }

        if (!ctx->opts.hexPrefix) {
            WRITE_CHAR(ctx, 'h');
        }
    }
    return DISASM_TRUE;
}

/* 格式化内存操作数 / Format memory operand */
/* 检查是否为 RIP-relative 寻址 / Check if RIP-relative addressing */
static disasm_bool is_rip_relative(disasm_formatter_ctx_t* ctx, const disasm_operand_t* op) {
    (VOID)op;
    if (ctx->inst == NULL) return DISASM_FALSE;
    return (ctx->inst->attributes & DISASM_ATTR_RIP_REL) != 0;
}

static disasm_bool format_mem_operand(
    disasm_formatter_ctx_t* ctx,
    const disasm_operand_t* op
) {
    disasm_reg_t segment = op->mem.segment;
    disasm_reg_t base = op->mem.base;
    disasm_reg_t index = op->mem.index;
    disasm_u8 scale = op->mem.scale;
    disasm_bool hasSegment = (segment != DISASM_REG_NONE && segment != DISASM_REG_DS);
    disasm_bool hasBase = (base != DISASM_REG_NONE);
    disasm_bool hasIndex = (index != DISASM_REG_NONE);
    //disasm_bool hasDisp = (op->mem.disp != 0);
    disasm_bool isGS = (segment == DISASM_REG_GS);
    disasm_bool isRipRelative = is_rip_relative(ctx, op);

    /* 输出内存操作数大小前缀 / Output memory operand size prefix */
    if (ctx->inst != NULL && ctx->inst->mnemonic != NULL &&
        strcmp(ctx->inst->mnemonic, "fbstp") == 0) {
        WRITE_LIT(ctx, "tbyte ptr ");
    } else if (op->size < sizeof(mem_size_prefix) / sizeof(mem_size_prefix[0]) && 
               mem_size_prefix[op->size].str != NULL) {
        write_string_n(ctx, mem_size_prefix[op->size].str, mem_size_prefix[op->size].len);
    }

    /* 绝对地址格式：只有段和位移，无基址/索引 / Absolute address: only segment and displacement */
    if (hasSegment && !hasBase && !hasIndex) {
        if (isGS) {
            /* GS段使用gs:[偏移]格式 / GS segment uses gs:[offset] format */
            write_register(ctx, segment);
            WRITE_LIT(ctx, ":[");
            format_mem_displacement(ctx, op);
            write_char(ctx, ']');
        } else {
            /* 其他段使用段:偏移格式 / Other segments use segment:offset format */
            write_register(ctx, segment);
            write_char(ctx, ':');
            format_mem_displacement(ctx, op);
        }
        return DISASM_TRUE;
    }

    /* RIP-relative 寻址 / RIP-relative addressing */
    if (isRipRelative) {
        disasm_s64 disp = op->mem.disp;
        if (disp == 0) {
            WRITE_LIT_FAST(ctx, "[rip]");
        } else if (disp > 0) {
            WRITE_CHAR(ctx, '[');
            WRITE_LIT_FAST(ctx, "rip+");
            write_hex_auto(ctx, (disasm_u64)disp);
            WRITE_LIT_FAST(ctx, "h]");
        } else {
            WRITE_CHAR(ctx, '[');
            WRITE_LIT_FAST(ctx, "rip-");
            write_hex_auto(ctx, (disasm_u64)(-disp));
            WRITE_LIT_FAST(ctx, "h]");
        }
        return DISASM_TRUE;
    }

    /* GS段使用gs:[...]格式 / GS segment uses gs:[...] format */
    if (isGS) {
        WRITE_REG(ctx, segment);
        WRITE_LIT_FAST(ctx, ":[");
    } else {
        WRITE_CHAR(ctx, '[');
        if (hasSegment) {
            WRITE_REG(ctx, segment);
            WRITE_CHAR(ctx, ':');
        }
    }

    /* 基址寄存器 / Base register */
    if (hasBase) {
        WRITE_REG(ctx, base);
    }

    /* 索引寄存器 / Index register */
    if (hasIndex) {
        if (hasBase) {
            WRITE_CHAR(ctx, '+');
        }
        WRITE_REG(ctx, index);

        /* 比例因子 / Scale factor */
        if (scale > 1) {
            char scale_buf[2] = {'*', '0' + scale};
            WRITE_STR(ctx, scale_buf, 2);
        }
    }

    /* 位移 / Displacement */
    format_mem_displacement(ctx, op);

    WRITE_CHAR(ctx, ']');
    return DISASM_TRUE;
}

/* ============================================================================
 * 立即数操作数格式化 / Immediate Operand Formatting
 * ============================================================================ */

/* 格式化立即数操作数 / Format immediate operand */
static disasm_bool format_imm_operand(
    disasm_formatter_ctx_t* ctx,
    const disasm_operand_t* op
) {
    disasm_u8 width;
    
    switch (op->size) {
        case DISASM_SIZE_BYTE:   width = 2; break;
        case DISASM_SIZE_WORD:   width = 4; break;
        case DISASM_SIZE_DWORD:  width = 8; break;
        case DISASM_SIZE_QWORD:  width = 16; break;
        default:
            if (op->imm <= 0xFF) width = 2;
            else if (op->imm <= 0xFFFF) width = 4;
            else if (op->imm <= 0xFFFFFFFF) width = 8;
            else width = 16;
            break;
    }

    if (op->imm == 0) {
        WRITE_CHAR(ctx, '0');
        return DISASM_TRUE;
    }
    
    if (op->imm <= 9) {
        if (ctx->opts.hexPrefix) {
            char buf[3] = {'0', 'x', '0' + (char)op->imm};
            WRITE_STR(ctx, buf, 3);
        } else {
            char buf[2] = {'0' + (char)op->imm, 'h'};
            WRITE_STR(ctx, buf, 2);
        }
        return DISASM_TRUE;
    }
    
    if (op->imm <= 15) {
        if (ctx->opts.hexPrefix) {
            char buf[3] = {'0', 'x', 'a' + (char)(op->imm - 10)};
            WRITE_STR(ctx, buf, 3);
        } else {
            char buf[2] = {'a' + (char)(op->imm - 10), 'h'};
            WRITE_STR(ctx, buf, 2);
        }
        return DISASM_TRUE;
    }
    
    if (ctx->opts.hexPrefix) {
        WRITE_LIT_FAST(ctx, "0x");
    }
    
    disasm_u64 masked_imm = op->imm;
    switch (op->size) {
        case DISASM_SIZE_BYTE:
            masked_imm = op->imm & 0xFF;
            break;
        case DISASM_SIZE_WORD:
            masked_imm = op->imm & 0xFFFF;
            break;
        case DISASM_SIZE_DWORD:
            masked_imm = op->imm & 0xFFFFFFFF;
            break;
        default:
            break;
    }
    
    write_hex_minimal(ctx, masked_imm);

    if (!ctx->opts.hexPrefix) {
        WRITE_CHAR(ctx, 'h');
    }
    return DISASM_TRUE;
}

/* ============================================================================
 * 相对地址操作数格式化 / Relative Address Operand Formatting
 * ============================================================================ */

/* 格式化相对地址操作数 / Format relative address operand */
static disasm_bool format_rel_operand(
    disasm_formatter_ctx_t* ctx,
    const disasm_operand_t* op
) {
    if (op->size == DISASM_SIZE_BYTE) {
        WRITE_LIT_FAST(ctx, "short ");
    }
    
    disasm_u64 target_addr = op->rel.target;
    if (ctx->inst != NULL) {
        target_addr = ctx->inst->address + ctx->inst->length + op->rel.offset;
    }
    
    if (ctx->inst != NULL && ctx->opts.resolveSymbols) {
        disasm_u8 name_len = 0;
        const char* sym_name = symbol_cache_lookup_ptr(ctx->symCache, target_addr, &name_len);
        if (sym_name != NULL) {
            write_string_inline(ctx, sym_name, name_len);
            WRITE_LIT_FAST(ctx, " ; ");
        }
    }
    
    if (ctx->opts.hexPrefix) {
        WRITE_LIT_FAST(ctx, "0x");
    }
    write_hex(ctx, target_addr, 16);
    
    return DISASM_TRUE;
}

/* ============================================================================
 * 主操作数格式化接口 / Main Operand Formatting Interface
 * ============================================================================ */

disasm_bool disasm_format_operand(
    disasm_formatter_ctx_t* ctx,
    const disasm_operand_t* op,
    disasm_u64 address
) {
    (void)address; /* 未使用 / Unused */

    if (op == NULL) {
        return DISASM_FALSE;
    }

    switch (op->type) {
        case DISASM_OP_NONE:
            /* 无操作数 / No operand */
            return DISASM_TRUE;

        case DISASM_OP_REG:
            /* 寄存器操作数 / Register operand */
            return format_reg_operand(ctx, op);

        case DISASM_OP_MEM:
            /* 内存操作数 / Memory operand */
            return format_mem_operand(ctx, op);

        case DISASM_OP_IMM:
            /* 立即数操作数 / Immediate operand */
            return format_imm_operand(ctx, op);

        case DISASM_OP_REL:
            /* 相对地址操作数 / Relative address operand */
            return format_rel_operand(ctx, op);

        default:
            return DISASM_FALSE;
    }
}
