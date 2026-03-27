/*
 * ============================================================================
 * 解码层实现 / Decoder Layer Implementation (Layer 2)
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

#include "Decoder.h"

/* ============================================================================
 * 编译器优化宏 / Compiler Optimization Macros
 * ============================================================================ */

#ifdef _MSC_VER
    #define FORCE_INLINE __forceinline
    #define NOINLINE __declspec(noinline)
#else
    #define FORCE_INLINE __attribute__((always_inline)) inline
    #define NOINLINE __attribute__((noinline))
#endif

#if defined(__GNUC__) || defined(__clang__)
    #define LIKELY(x) __builtin_expect(!!(x), 1)
    #define UNLIKELY(x) __builtin_expect(!!(x), 0)
#else
    #define LIKELY(x) (x)
    #define UNLIKELY(x) (x)
#endif

/* ============================================================================
 * 优化1: 前缀类型查找表 / Prefix Type Lookup Table
 * ============================================================================
 * 替代switch-case，使用256字节查找表快速判断前缀类型
 * 表值: 0=非前缀, 1=LOCK, 2=REPNE, 3=REP, 4=段前缀, 5=OpSize, 6=AddrSize, 7=REX, 8=VEX_C4, 9=VEX_C5
 */
static const disasm_u8 prefix_type_table[256] = {
    /* 0x00-0x1F */ 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    /* 0x20-0x3F */ 0,0,0,0,0,0,4,0,0,0,0,0,0,0,4,0, 0,0,0,0,0,0,4,0,0,0,0,0,0,0,4,0,
    /* 0x40-0x4F REX */ 7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,
    /* 0x50-0x5F */ 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    /* 0x60-0x6F */ 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    /* 0x70-0x7F */ 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    /* 0x80-0x8F */ 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    /* 0x90-0x9F */ 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    /* 0xA0-0xAF */ 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    /* 0xB0-0xBF */ 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    /* 0xC0-0xCF */ 0,0,0,0,8,9,0,0,0,0,0,0,0,0,0,0,
    /* 0xD0-0xDF */ 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    /* 0xE0-0xEF */ 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    /* 0xF0-0xFF */ 1,0,2,3,0,0,5,6,0,0,0,0,0,0,0,0
};

/* 段前缀值映射 / Segment prefix value mapping */
static const disasm_u8 segment_prefix_value[256] = {
    /* 只有0x2E, 0x36, 0x3E, 0x26, 0x64, 0x65有值 */
    ['\x2E'] = 0x2E, ['\x36'] = 0x36, ['\x3E'] = 0x3E,
    ['\x26'] = 0x26, ['\x64'] = 0x64, ['\x65'] = 0x65
};

/* ============================================================================
 * 内部辅助函数 / Internal Helper Functions
 * ============================================================================ */

/* 检查是否有足够的字节 / Check if enough bytes available */
static disasm_bool has_bytes(disasm_decoder_ctx_t* ctx, disasm_u64 count) {
    return (ctx->offset + count <= ctx->bufferSize) ? DISASM_TRUE : DISASM_FALSE;
}

/* 读取字节但不推进偏移 / Read byte without advancing offset */
static disasm_bool peek_u8(disasm_decoder_ctx_t* ctx, disasm_u8* value) {
    if (!has_bytes(ctx, 1)) {
        return DISASM_FALSE;
    }
    *value = ctx->buffer[ctx->offset];
    return DISASM_TRUE;
}

/* 解析 REX 前缀 / Parse REX prefix */
static void parse_rex(disasm_decoder_ctx_t* ctx, disasm_u8 rex) {
    ctx->hasRex = DISASM_TRUE;
    ctx->rex = rex;
}

/* 解析 VEX 前缀 / Parse VEX prefix */
static disasm_bool parse_vex(disasm_decoder_ctx_t* ctx, disasm_u8 first_byte) {
    disasm_u8 byte2, byte3;

    /* VEX 前缀需要至少2-3字节 / VEX prefix needs 2-3 bytes */
    if (!has_bytes(ctx, 2)) {
        return DISASM_FALSE;
    }

    if (first_byte == 0xC5) {
        /* 2字节 VEX / 2-byte VEX */
        ctx->vex[0] = first_byte;
        if (!disasm_decoder_read_u8(ctx, &byte2)) {
            return DISASM_FALSE;
        }
        ctx->vex[1] = byte2;
        ctx->vex[2] = 0;
        ctx->hasVex = DISASM_TRUE;
    } else if (first_byte == 0xC4) {
        /* 3字节 VEX / 3-byte VEX */
        if (!has_bytes(ctx, 3)) {
            return DISASM_FALSE;
        }
        ctx->vex[0] = first_byte;
        if (!disasm_decoder_read_u8(ctx, &byte2)) {
            return DISASM_FALSE;
        }
        ctx->vex[1] = byte2;
        if (!disasm_decoder_read_u8(ctx, &byte3)) {
            return DISASM_FALSE;
        }
        ctx->vex[2] = byte3;
        ctx->hasVex = DISASM_TRUE;
    }

    return DISASM_TRUE;
}

/* 解析前缀字节 / Parse prefix bytes */
static disasm_decode_status_t parse_prefixes(disasm_decoder_ctx_t* ctx) {
    disasm_u8 byte;
    disasm_bool is_prefix;

    /* 重置前缀状态 / Reset prefix state */
    ctx->hasLock = DISASM_FALSE;
    ctx->hasRepne = DISASM_FALSE;
    ctx->hasRep = DISASM_FALSE;
    ctx->hasOpSize = DISASM_FALSE;
    ctx->hasAddrSize = DISASM_FALSE;
    ctx->hasRex = DISASM_FALSE;
    ctx->rex = 0;
    ctx->segment = 0;
    ctx->hasVex = DISASM_FALSE;

    do {
        if (!peek_u8(ctx, &byte)) {
            return DISASM_DECODE_INCOMPLETE;
        }

        is_prefix = DISASM_TRUE;

        switch (byte) {
            /* LOCK 前缀 / LOCK prefix */
            case 0xF0:
                ctx->hasLock = DISASM_TRUE;
                disasm_decoder_read_u8(ctx, &byte);
                break;

            /* REPNE/REPNZ 前缀 / REPNE prefix */
            case 0xF2:
                ctx->hasRepne = DISASM_TRUE;
                disasm_decoder_read_u8(ctx, &byte);
                break;

            /* REP/REPE/REPZ 前缀 / REP prefix */
            case 0xF3:
                ctx->hasRep = DISASM_TRUE;
                disasm_decoder_read_u8(ctx, &byte);
                break;

            /* 段覆盖前缀 / Segment override prefixes */
            case 0x2E: /* CS */
            case 0x36: /* SS */
            case 0x3E: /* DS */
            case 0x26: /* ES */
            case 0x64: /* FS */
            case 0x65: /* GS */
                ctx->segment = byte;
                disasm_decoder_read_u8(ctx, &byte);
                break;

            /* 操作数大小前缀 / Operand size prefix */
            case 0x66:
                ctx->hasOpSize = DISASM_TRUE;
                disasm_decoder_read_u8(ctx, &byte);
                break;

            /* 地址大小前缀 / Address size prefix */
            case 0x67:
                ctx->hasAddrSize = DISASM_TRUE;
                disasm_decoder_read_u8(ctx, &byte);
                break;

            /* REX 前缀 (仅在 x64 模式) / REX prefix (x64 mode only) */
            case 0x40: case 0x41: case 0x42: case 0x43:
            case 0x44: case 0x45: case 0x46: case 0x47:
            case 0x48: case 0x49: case 0x4A: case 0x4B:
            case 0x4C: case 0x4D: case 0x4E: case 0x4F:
                if (ctx->mode == DISASM_MODE_X64) {
                    parse_rex(ctx, byte);
                    disasm_decoder_read_u8(ctx, &byte);
                } else {
                    is_prefix = DISASM_FALSE;
                }
                break;

            /* VEX 前缀 / VEX prefix */
            case 0xC4:
            case 0xC5:
                if (!parse_vex(ctx, byte)) {
                    return DISASM_DECODE_INCOMPLETE;
                }
                break;

            default:
                is_prefix = DISASM_FALSE;
                break;
        }
    } while (is_prefix);

    return DISASM_DECODE_OK;
}

/* 获取操作数大小 / Get operand size */
static disasm_mem_size_t get_operand_size(
    disasm_decoder_ctx_t* ctx,
    const disasm_inst_desc_t* desc
) {
    disasm_mem_size_t size = desc->opSize;

    /* 应用操作数大小前缀 / Apply operand size prefix */
    if (ctx->hasOpSize) {
        if (size == DISASM_SIZE_DWORD) {
            size = DISASM_SIZE_WORD;
        } else if (size == DISASM_SIZE_QWORD) {
            size = DISASM_SIZE_DWORD;
        }
    }

    /* 应用 REX.W / Apply REX.W */
    if (ctx->hasRex && (ctx->rex & 0x08)) {
        if (size == DISASM_SIZE_DWORD) {
            size = DISASM_SIZE_QWORD;
        }
    }

    /* 在 x64 模式下，某些指令默认是 64 位的 / In x64 mode, some instructions default to 64-bit */
    if (ctx->mode == DISASM_MODE_X64 && size == DISASM_SIZE_DWORD) {
        /* Push/Pop 指令在 x64 模式下默认是 64 位 / Push/Pop default to 64-bit in x64 */
        if (desc->opcode >= 0x50 && desc->opcode <= 0x6F) {
            /* 0x50-0x57: push r32/r64 */
            /* 0x58-0x5F: pop r32/r64 */
            /* 0x60-0x6F: pusha/popa/push imm/etc */
            if ((desc->opcode >= 0x50 && desc->opcode <= 0x5F) ||
                desc->opcode == 0x68 || desc->opcode == 0x6A) {
                size = DISASM_SIZE_QWORD;
            }
        }
        /* 某些控制传输指令也是 64 位的 / Some control transfer instructions are also 64-bit */
        if (desc->category == DISASM_CAT_CONTROL_TRANSFER) {
            /* call, jmp, ret 等 / call, jmp, ret, etc. */
            if (desc->opcode == 0xE8 || desc->opcode == 0xE9 ||
                desc->opcode == 0xFF) {
                size = DISASM_SIZE_QWORD;
            }
        }
    }

    return size;
}

/* 解析 ModR/M 字节 / Parse ModR/M byte */
static disasm_decode_status_t parse_modrm(
    disasm_decoder_ctx_t* ctx,
    disasm_inst_t* inst,
    disasm_u8* modrm_out
) {
    disasm_u8 modrm;
    disasm_u8 mod, reg, rm;

    if (!disasm_decoder_read_u8(ctx, &modrm)) {
        return DISASM_DECODE_INCOMPLETE;
    }

    *modrm_out = modrm;
    mod = (modrm >> 6) & 0x03;
    reg = (modrm >> 3) & 0x07;
    rm = modrm & 0x07;

    /* 应用 REX 扩展 / Apply REX extension */
    if (ctx->hasRex) {
        reg |= (ctx->rex & 0x04) << 1; /* REX.R */
        rm |= (ctx->rex & 0x01) << 3;  /* REX.B */
    }

    /* 设置操作数 / Set operands */
    inst->modRM = modrm;
    inst->mod = mod;
    inst->reg = reg;
    inst->rm = rm;

    return DISASM_DECODE_OK;
}

/* 解析 SIB 字节 / Parse SIB byte */
static disasm_decode_status_t parse_sib(
    disasm_decoder_ctx_t* ctx,
    disasm_inst_t* inst
) {
    disasm_u8 sib;
    disasm_u8 scale, index, base;

    if (!disasm_decoder_read_u8(ctx, &sib)) {
        return DISASM_DECODE_INCOMPLETE;
    }

    scale = (sib >> 6) & 0x03;
    index = (sib >> 3) & 0x07;
    base = sib & 0x07;

    /* 应用 REX 扩展 / Apply REX extension */
    if (ctx->hasRex) {
        index |= (ctx->rex & 0x02) << 2; /* REX.X */
        base |= (ctx->rex & 0x01) << 3;  /* REX.B */
    }

    inst->sib = sib;
    inst->scale = (disasm_u8)(1 << scale);
    inst->index = index;
    inst->base = base;

    return DISASM_DECODE_OK;
}

/* 解析位移 / Parse displacement */
static disasm_decode_status_t parse_displacement(
    disasm_decoder_ctx_t* ctx,
    disasm_inst_t* inst,
    disasm_u8 mod,
    disasm_u8 rm
) {
    disasm_s32 disp32;
    disasm_s8 disp8;

    if (mod == 0 && rm == 5) {
        /* 32位位移 (disp32) / 32-bit displacement */
        if (!disasm_decoder_read_u32(ctx, (disasm_u32*)&disp32)) {
            return DISASM_DECODE_INCOMPLETE;
        }
        inst->displacement = disp32;
        inst->dispSize = 4;
    } else if (mod == 1) {
        /* 8位位移 (disp8) / 8-bit displacement */
        if (!disasm_decoder_read_u8(ctx, (disasm_u8*)&disp8)) {
            return DISASM_DECODE_INCOMPLETE;
        }
        inst->displacement = disp8;
        inst->dispSize = 1;
    } else if (mod == 2) {
        /* 32位位移 (disp32) / 32-bit displacement */
        if (!disasm_decoder_read_u32(ctx, (disasm_u32*)&disp32)) {
            return DISASM_DECODE_INCOMPLETE;
        }
        inst->displacement = disp32;
        inst->dispSize = 4;
    } else {
        inst->displacement = 0;
        inst->dispSize = 0;
    }

    return DISASM_DECODE_OK;
}

/* 解析立即数 / Parse immediate */
static disasm_decode_status_t parse_immediate(
    disasm_decoder_ctx_t* ctx,
    disasm_inst_t* inst,
    disasm_mem_size_t immSize
) {
    switch (immSize) {
        case DISASM_SIZE_BYTE: {
            disasm_u8 imm8;
            if (!disasm_decoder_read_u8(ctx, &imm8)) {
                return DISASM_DECODE_INCOMPLETE;
            }
            inst->immediate = imm8;
            break;
        }
        case DISASM_SIZE_WORD: {
            disasm_u16 imm16;
            if (!disasm_decoder_read_u16(ctx, &imm16)) {
                return DISASM_DECODE_INCOMPLETE;
            }
            inst->immediate = imm16;
            break;
        }
        case DISASM_SIZE_DWORD: {
            disasm_u32 imm32;
            if (!disasm_decoder_read_u32(ctx, &imm32)) {
                return DISASM_DECODE_INCOMPLETE;
            }
            inst->immediate = imm32;
            break;
        }
        case DISASM_SIZE_QWORD: {
            disasm_u64 imm64;
            if (!disasm_decoder_read_u64(ctx, &imm64)) {
                return DISASM_DECODE_INCOMPLETE;
            }
            inst->immediate = imm64;
            break;
        }
        default:
            inst->immediate = 0;
            break;
    }

    return DISASM_DECODE_OK;
}

/* 根据操作数大小获取寄存器基值 / Get register base by operand size */
static disasm_reg_t get_reg_base(disasm_mem_size_t size, disasm_arch_mode_t mode) {
    switch (size) {
        case DISASM_SIZE_BYTE:
            return DISASM_REG_AL;
        case DISASM_SIZE_WORD:
            return DISASM_REG_AX;
        case DISASM_SIZE_DWORD:
            return DISASM_REG_EAX;
        case DISASM_SIZE_QWORD:
            return DISASM_REG_RAX;
        default:
            /* 默认根据模式选择 / Default based on mode */
            return (mode == DISASM_MODE_X64) ? DISASM_REG_RAX : DISASM_REG_EAX;
    }
}

/* 获取内存操作数的 base 寄存器 / Get base register for memory operand */
static disasm_reg_t get_mem_base(disasm_decoder_ctx_t* ctx, disasm_inst_t* inst) {
    disasm_u8 base_reg;
    
    /* 检查是否有 base 寄存器 / Check if there's a base register */
    /* mod=0 且 rm=5 时，只有 disp32，没有 base / When mod=0 and rm=5, only disp32, no base */
    if (inst->mod == 0 && inst->rm == 5) {
        return DISASM_REG_NONE;
    }
    /* 有 SIB 且 base=5 且 mod=0 时，没有 base / With SIB, base=5 and mod=0, no base */
    if (inst->hasSIB && inst->base == 5 && inst->mod == 0) {
        return DISASM_REG_NONE;
    }
    
    /* 确定 base 寄存器索引 / Determine base register index */
    if (inst->hasSIB) {
        base_reg = inst->base;
    } else {
        base_reg = inst->rm;
    }
    
    /* 返回 base 寄存器 / Return base register */
    return (disasm_reg_t)((ctx->mode == DISASM_MODE_X64 ? DISASM_REG_RAX : DISASM_REG_EAX) + base_reg);
}

/* 获取内存操作数的 index 寄存器 / Get index register for memory operand */
static disasm_reg_t get_mem_index(disasm_decoder_ctx_t* ctx, disasm_inst_t* inst) {
    /* 如果没有 SIB，index 为 NONE / If no SIB, index is NONE */
    if (!inst->hasSIB) {
        return DISASM_REG_NONE;
    }
    /* index=4 (RSP/ESP) 表示没有 index / index=4 means no index */
    if (inst->index == 4) {
        return DISASM_REG_NONE;
    }
    /* 返回 index 寄存器 / Return index register */
    return (disasm_reg_t)((ctx->mode == DISASM_MODE_X64 ? DISASM_REG_RAX : DISASM_REG_EAX) + inst->index);
}

/* 设置操作数 / Set operands */
static void set_operands(
    disasm_decoder_ctx_t* ctx,
    disasm_inst_t* inst,
    const disasm_inst_desc_t* desc,
    disasm_mem_size_t opSize
) {
    disasm_u8 i;

    /* 初始化操作数 / Initialize operands */
    for (i = 0; i < DISASM_MAX_OPERANDS; i++) {
        inst->operands[i].type = DISASM_OP_NONE;
        inst->operands[i].size = DISASM_SIZE_UNSPECIFIED;
        inst->operands[i].reg = DISASM_REG_NONE;
        inst->operands[i].mem.base = DISASM_REG_NONE;
        inst->operands[i].mem.index = DISASM_REG_NONE;
        inst->operands[i].mem.segment = DISASM_REG_NONE;
        inst->operands[i].mem.scale = 0;
        inst->operands[i].mem.disp = 0;
        inst->operands[i].imm = 0;
    }
    inst->operandCount = 0;

    /* 根据编码类型设置操作数 / Set operands based on encoding type */
    switch (desc->encoding) {
        case DISASM_ENC_NONE:
            /* 无操作数 / No operands */
            break;

        case DISASM_ENC_I:
            /* 立即数 / Immediate */
            /* 控制传输指令使用相对地址 / Control transfer instructions use relative addresses */
            if (desc->category == DISASM_CAT_CONTROL_TRANSFER) {
                disasm_s64 signed_imm;
                
                inst->operands[0].type = DISASM_OP_REL;
                /* 设置操作数大小 / Set operand size */
                inst->operands[0].size = desc->immSize;
                
                /* 根据立即数大小进行符号扩展 / Sign-extend based on immediate size */
                switch (desc->immSize) {
                    case DISASM_SIZE_BYTE:
                        /* 8位有符号立即数 / 8-bit signed immediate */
                        signed_imm = (disasm_s8)(inst->immediate & 0xFF);
                        break;
                    case DISASM_SIZE_WORD:
                        /* 16位有符号立即数 / 16-bit signed immediate */
                        signed_imm = (disasm_s16)(inst->immediate & 0xFFFF);
                        break;
                    case DISASM_SIZE_DWORD:
                        /* 32位有符号立即数 / 32-bit signed immediate */
                        signed_imm = (disasm_s32)(inst->immediate & 0xFFFFFFFF);
                        break;
                    default:
                        signed_imm = (disasm_s64)inst->immediate;
                        break;
                }
                
                /* 计算目标地址 / Calculate target address */
                /* 目标 = 基地址 + 当前偏移（指令结束位置）+ 有符号相对偏移 */
                /* Target = base + current offset (end of instruction) + signed relative offset */
                inst->operands[0].rel.target = ctx->baseAddress + ctx->offset + signed_imm;
                inst->operands[0].rel.offset = signed_imm;
            } else {
                inst->operands[0].type = DISASM_OP_IMM;
                inst->operands[0].size = opSize;
                inst->operands[0].imm = inst->immediate;
            }
            inst->operandCount = 1;
            break;

        case DISASM_ENC_O:
            /* 操作码中的寄存器 / Register in opcode */
            {
                disasm_u8 reg_index = (desc->opcode & 0x07);
                if (ctx->hasRex) {
                    reg_index |= (ctx->rex & 0x01) << 3;
                }
                inst->operands[0].type = DISASM_OP_REG;
                inst->operands[0].reg = (disasm_reg_t)(get_reg_base(opSize, ctx->mode) + reg_index);
                inst->operandCount = 1;
            }
            /* 如果有立即数，添加为第二个操作数 / If there's immediate, add as second operand */
            if (desc->immSize != DISASM_SIZE_UNSPECIFIED) {
                inst->operands[1].type = DISASM_OP_IMM;
                inst->operands[1].imm = inst->immediate;
                inst->operandCount = 2;
            }
            break;

        case DISASM_ENC_M:
        case DISASM_ENC_MR:
        case DISASM_ENC_RM:
            /* ModR/M 操作数 / ModR/M operands */
            /* 
             * MR 编码: ModR/M reg 是目标，r/m 是源 / MR: reg is destination, r/m is source
             * RM 编码: ModR/M reg 是源，r/m 是目标 / RM: reg is source, r/m is destination
             */
            if (inst->mod == 3) {
                /* 寄存器-寄存器操作数 / Register-register operands */
                if (desc->encoding == DISASM_ENC_MR) {
                    /* 
                     * MR 编码: reg 是目标，r/m 是源 / MR: reg is destination, r/m is source
                     * 例如: MOV r/m64, r64 (0x89) - 将 reg 写入 rm
                     * 例如: movzx r32, r/m8 (0F B6) - 零扩展读取
                     * 注意: REX 扩展已在 parse_modrm 中应用 / Note: REX extension already applied in parse_modrm
                     */
                    disasm_mem_size_t srcSize = opSize;
                    /* 对于 movzx/movsx，源操作数大小不同 / For movzx/movsx, source operand size is different */
                    if (desc->immSize != DISASM_SIZE_UNSPECIFIED) {
                        srcSize = desc->immSize;
                    }
                    
                    inst->operands[0].type = DISASM_OP_REG;
                    inst->operands[0].reg = (disasm_reg_t)(get_reg_base(opSize, ctx->mode) + inst->reg);
                    inst->operands[1].type = DISASM_OP_REG;
                    inst->operands[1].reg = (disasm_reg_t)(get_reg_base(srcSize, ctx->mode) + inst->rm);
                    inst->operandCount = 2;
                } else if (desc->encoding == DISASM_ENC_RM) {
                    /* 
                     * RM 编码: r/m 是源，reg 是目标 / RM: r/m is source, reg is destination
                     * 例如: MOV r64, r/m64 (0x8B) - 将 rm 写入 reg
                     * 注意: REX 扩展已在 parse_modrm 中应用 / Note: REX extension already applied in parse_modrm
                     */
                    inst->operands[0].type = DISASM_OP_REG;
                    inst->operands[0].reg = (disasm_reg_t)(get_reg_base(opSize, ctx->mode) + inst->reg);
                    inst->operands[1].type = DISASM_OP_REG;
                    inst->operands[1].reg = (disasm_reg_t)(get_reg_base(opSize, ctx->mode) + inst->rm);
                    inst->operandCount = 2;
                } else {
                    /* M 编码: 只有 r/m 操作数 / M: only r/m operand */
                    /* 注意: REX 扩展已在 parse_modrm 中应用 / Note: REX extension already applied in parse_modrm */
                    inst->operands[0].type = DISASM_OP_REG;
                    inst->operands[0].reg = (disasm_reg_t)(get_reg_base(opSize, ctx->mode) + inst->rm);
                    inst->operandCount = 1;
                }
            } else {
                /* 内存操作数 / Memory operand */
                if (desc->encoding == DISASM_ENC_MR) {
                    /* 
                     * MR 编码: reg 是源，r/m 是目标 / MR: reg is source, r/m is destination
                     * 例如: MOV r/m64, r64 (0x89) - 将 reg 写入内存
                     * 注意: REX 扩展已在 parse_modrm 中应用 / Note: REX extension already applied in parse_modrm
                     */
                    inst->operands[0].type = DISASM_OP_MEM;
                    inst->operands[0].mem.base = get_mem_base(ctx, inst);
                    inst->operands[0].mem.index = get_mem_index(ctx, inst);
                    inst->operands[0].mem.scale = inst->scale;
                    inst->operands[0].mem.disp = inst->displacement;
                    inst->operands[0].mem.size = opSize;
                    inst->operands[1].type = DISASM_OP_REG;
                    inst->operands[1].reg = (disasm_reg_t)(get_reg_base(opSize, ctx->mode) + inst->reg);
                    inst->operandCount = 2;
                } else if (desc->encoding == DISASM_ENC_RM) {
                    /* 
                     * RM 编码: r/m 是源，reg 是目标 / RM: r/m is source, reg is destination
                     * 例如: MOV r64, r/m64 (0x8B) - 从内存读取到 reg
                     * 注意: REX 扩展已在 parse_modrm 中应用 / Note: REX extension already applied in parse_modrm
                     */
                    inst->operands[0].type = DISASM_OP_REG;
                    inst->operands[0].reg = (disasm_reg_t)(get_reg_base(opSize, ctx->mode) + inst->reg);
                    inst->operands[1].type = DISASM_OP_MEM;
                    inst->operands[1].mem.base = get_mem_base(ctx, inst);
                    inst->operands[1].mem.index = get_mem_index(ctx, inst);
                    inst->operands[1].mem.scale = inst->scale;
                    inst->operands[1].mem.disp = inst->displacement;
                    inst->operands[1].mem.size = opSize;
                    inst->operandCount = 2;
                } else {
                    /* M 编码: 只有内存操作数 / M: only memory operand */
                    inst->operands[0].type = DISASM_OP_MEM;
                    inst->operands[0].mem.base = get_mem_base(ctx, inst);
                    inst->operands[0].mem.index = get_mem_index(ctx, inst);
                    inst->operands[0].mem.scale = inst->scale;
                    inst->operands[0].mem.disp = inst->displacement;
                    inst->operands[0].mem.size = opSize;
                    inst->operandCount = 1;
                }
            }
            break;

        case DISASM_ENC_MI:
            /* ModR/M + 立即数 / ModR/M + Immediate */
            if (inst->mod == 3) {
                inst->operands[0].type = DISASM_OP_REG;
                inst->operands[0].reg = (disasm_reg_t)(get_reg_base(opSize, ctx->mode) + inst->rm);
            } else {
                inst->operands[0].type = DISASM_OP_MEM;
                inst->operands[0].mem.base = get_mem_base(ctx, inst);
                inst->operands[0].mem.index = get_mem_index(ctx, inst);
                inst->operands[0].mem.scale = inst->scale;
                inst->operands[0].mem.disp = inst->displacement;
                inst->operands[0].mem.size = opSize;
            }
            inst->operands[1].type = DISASM_OP_IMM;
            inst->operands[1].imm = inst->immediate;
            inst->operandCount = 2;
            break;

        case DISASM_ENC_RMI:
            /* ModR/M + 立即数 (3操作数) / ModR/M + Immediate (3 operands) */
            inst->operands[0].type = DISASM_OP_REG;
            inst->operands[0].reg = (disasm_reg_t)(get_reg_base(opSize, ctx->mode) + inst->reg);
            if (inst->mod == 3) {
                inst->operands[1].type = DISASM_OP_REG;
                inst->operands[1].reg = (disasm_reg_t)(get_reg_base(opSize, ctx->mode) + inst->rm);
            } else {
                inst->operands[1].type = DISASM_OP_MEM;
                inst->operands[1].mem.base = get_mem_base(ctx, inst);
                inst->operands[1].mem.index = get_mem_index(ctx, inst);
                inst->operands[1].mem.scale = inst->scale;
                inst->operands[1].mem.disp = inst->displacement;
                inst->operands[1].mem.size = opSize;
            }
            inst->operands[2].type = DISASM_OP_IMM;
            inst->operands[2].imm = inst->immediate;
            inst->operandCount = 3;
            break;

        default:
            break;
    }

    /* 设置操作数大小 / Set operand sizes */
    for (i = 0; i < inst->operandCount; i++) {
        if (inst->operands[i].type == DISASM_OP_REG) {
            inst->operands[i].size = opSize;
        }
    }
}

/* ============================================================================
 * 指令属性计算 / Instruction Attributes Calculation
 * ============================================================================ */

/* 计算指令属性 / Calculate instruction attributes */
static void calc_inst_attributes(
    disasm_decoder_ctx_t* ctx,
    disasm_inst_t* inst,
    const disasm_inst_desc_t* desc
) {
    disasm_inst_attr_t attr = DISASM_ATTR_NONE;
    disasm_u8 i;
    
    (void)ctx; /* 可能未使用 / May be unused */
    
    /* 从描述符获取基础属性 / Get base attributes from descriptor */
    if (desc != NULL) {
        attr = desc->attributes;
        
        /* 根据类别推断属性 / Infer attributes from category */
        switch (desc->category) {
            case DISASM_CAT_CONTROL_TRANSFER:
                /* 控制传输指令 / Control transfer instructions */
                if (desc->mnemonic != NULL) {
                    if (desc->mnemonic[0] == 'j') {
                        /* jcc, jmp 等 / jcc, jmp, etc. */
                        attr |= DISASM_ATTR_BRANCH;
                    } else if (desc->mnemonic[0] == 'c' && desc->mnemonic[1] == 'a') {
                        /* call / callf */
                        attr |= DISASM_ATTR_CALL;
                    } else if (desc->mnemonic[0] == 'r' && desc->mnemonic[1] == 'e') {
                        /* ret / retf / iret */
                        attr |= DISASM_ATTR_RET;
                    } else if (desc->mnemonic[0] == 'l' && desc->mnemonic[1] == 'o') {
                        /* loop, loope, loopne */
                        attr |= DISASM_ATTR_BRANCH;
                    } else if (desc->mnemonic[0] == 'j' && desc->mnemonic[1] == 'c') {
                        /* jcxz, jecxz */
                        attr |= DISASM_ATTR_BRANCH;
                    } else if (desc->mnemonic[0] == 'i' && desc->mnemonic[1] == 'n') {
                        /* int, int1, int3, into */
                        attr |= DISASM_ATTR_SYSTEM;
                    }
                }
                break;
                
            default:
                break;
        }
    }
    
    /* 检查是否有 RIP 相对寻址 / Check for RIP-relative addressing */
    for (i = 0; i < inst->operandCount; i++) {
        if (inst->operands[i].type == DISASM_OP_MEM) {
            if (inst->operands[i].mem.base == DISASM_REG_RIP) {
                attr |= DISASM_ATTR_RIP_REL;
            }
        }
    }
    
    /* 设置属性 / Set attributes */
    inst->attributes = attr;
    
    /* 计算是否可缓存 / Calculate cacheability */
    inst->cacheable = DISASM_TRUE;
    
    /* 以下情况不可缓存 / Not cacheable if: */
    if (attr & DISASM_ATTR_NOT_CACHEABLE) inst->cacheable = DISASM_FALSE;
    if (attr & DISASM_ATTR_BRANCH) inst->cacheable = DISASM_FALSE;
    if (attr & DISASM_ATTR_CALL) inst->cacheable = DISASM_FALSE;
    if (attr & DISASM_ATTR_RET) inst->cacheable = DISASM_FALSE;
    if (attr & DISASM_ATTR_RIP_REL) inst->cacheable = DISASM_FALSE;
    if (attr & DISASM_ATTR_INDIRECT) inst->cacheable = DISASM_FALSE;
    if (attr & DISASM_ATTR_SYSTEM) inst->cacheable = DISASM_FALSE;
}

/* ============================================================================
 * 解码器 API 实现 / Decoder API Implementation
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

    ctx->buffer = buffer;
    ctx->bufferSize = bufferSize;
    ctx->offset = 0;
    ctx->mode = mode;
    ctx->baseAddress = baseAddress;

    /* 重置前缀状态 / Reset prefix state */
    ctx->hasLock = DISASM_FALSE;
    ctx->hasRepne = DISASM_FALSE;
    ctx->hasRep = DISASM_FALSE;
    ctx->hasOpSize = DISASM_FALSE;
    ctx->hasAddrSize = DISASM_FALSE;
    ctx->hasRex = DISASM_FALSE;
    ctx->rex = 0;
    ctx->segment = 0;
    ctx->hasVex = DISASM_FALSE;

    return DISASM_DECODE_OK;
}

disasm_decode_status_t disasm_decode(
    disasm_decoder_ctx_t* ctx,
    disasm_inst_t* inst
) {
    disasm_decode_status_t status;
    disasm_u8 opcode;
    disasm_u8 modrm = 0;
    const disasm_inst_desc_t* desc = NULL;
    disasm_mem_size_t opSize;
    disasm_u64 startOffset;

    if (ctx == NULL || inst == NULL) {
        return DISASM_DECODE_ERROR;
    }

    /* 检查是否有足够的数据 / Check if enough data */
    if (ctx->offset >= ctx->bufferSize) {
        return DISASM_DECODE_INCOMPLETE;
    }

    startOffset = ctx->offset;

    /* 解析前缀 / Parse prefixes */
    status = parse_prefixes(ctx);
    if (status != DISASM_DECODE_OK) {
        return status;
    }

    /* 读取操作码 / Read opcode */
    if (!disasm_decoder_read_u8(ctx, &opcode)) {
        return DISASM_DECODE_INCOMPLETE;
    }

    inst->opcode = opcode;
    inst->opcode2 = 0;
    inst->hasModRM = DISASM_FALSE;
    inst->hasSIB = DISASM_FALSE;
    inst->dispSize = 0;
    inst->immSize = 0;

    /* 处理两字节操作码 (0F xx) / Handle two-byte opcode */
    if (opcode == 0x0F) {
        disasm_u8 opcode2;
        if (!disasm_decoder_read_u8(ctx, &opcode2)) {
            return DISASM_DECODE_INCOMPLETE;
        }
        inst->opcode2 = opcode2;
        desc = disasm_lookup_opcode2(opcode2);
    } else {
        desc = disasm_lookup_opcode(opcode);
    }

    /* 
     * 处理分组指令 / Handle group instructions
     * 分组指令的占位符 mnemonic 为 NULL，需要在解析 ModR/M 后重新查找
     */
    disasm_bool isGroupInstruction = (desc == NULL || desc->mnemonic == NULL);
    if (isGroupInstruction) {
        /* 可能是分组指令 / May be a group instruction */
        /* 继续解析 ModR/M，然后查找具体的分组指令 / Continue to parse ModR/M, then lookup specific group instruction */
    }

    /* 解析 ModR/M / Parse ModR/M */
    if (isGroupInstruction ||
        (desc->encoding != DISASM_ENC_NONE &&
         desc->encoding != DISASM_ENC_I &&
         desc->encoding != DISASM_ENC_O)) {
        status = parse_modrm(ctx, inst, &modrm);
        if (status != DISASM_DECODE_OK) {
            return status;
        }
        inst->hasModRM = DISASM_TRUE;

        /* 查找分组指令 / Lookup group instruction */
        if (isGroupInstruction) {
            if (opcode == 0x0F) {
                /* 两字节操作码分组指令 / Two-byte opcode group instruction */
                desc = disasm_lookup_opcode2_modrm(inst->opcode2, modrm);
            } else {
                /* 单字节操作码分组指令 / Single-byte opcode group instruction */
                desc = disasm_lookup_modrm(opcode, modrm);
            }
            if (desc == NULL) {
                return DISASM_DECODE_INVALID_OPCODE;
            }
        }
    }

    /* 获取操作数大小 / Get operand size (after group instruction lookup) */
    opSize = get_operand_size(ctx, desc);

    /* 解析 SIB / Parse SIB */
    if (inst->hasModRM && inst->mod != 3 && inst->rm == 4) {
        status = parse_sib(ctx, inst);
        if (status != DISASM_DECODE_OK) {
            return status;
        }
        inst->hasSIB = DISASM_TRUE;
    }

    /* 解析位移 / Parse displacement */
    if (inst->hasModRM) {
        /* 
         * 如果有 SIB，使用 SIB 的 base 字段判断位移 / If SIB present, use SIB base to determine displacement
         * mod=0 且 base=5 时需要 disp32 / mod=0 and base=5 requires disp32
         */
        disasm_u8 rm_or_base = inst->rm;
        if (inst->hasSIB) {
            rm_or_base = inst->base;
        }
        status = parse_displacement(ctx, inst, inst->mod, rm_or_base);
        if (status != DISASM_DECODE_OK) {
            return status;
        }
    }

    /* 解析立即数 / Parse immediate */
    /* 只有在有立即数操作数的编码类型下才解析立即数 / Only parse immediate for encodings with immediate operand */
    if (desc->immSize != DISASM_SIZE_UNSPECIFIED &&
        (desc->encoding == DISASM_ENC_I ||
         desc->encoding == DISASM_ENC_MI ||
         desc->encoding == DISASM_ENC_RMI ||
         desc->encoding == DISASM_ENC_O)) {
        /* 对于 O 编码的 MOV r64, imm64，如果 REX.W 存在，立即数为 64 位 / For O-encoding MOV r64, imm64, immediate is 64-bit if REX.W present */
        disasm_mem_size_t immSize = desc->immSize;
        if (desc->encoding == DISASM_ENC_O && desc->opcode >= 0xB8 && desc->opcode <= 0xBF) {
            if (ctx->hasRex && (ctx->rex & 0x08)) {
                immSize = DISASM_SIZE_QWORD;
            }
        }
        status = parse_immediate(ctx, inst, immSize);
        if (status != DISASM_DECODE_OK) {
            return status;
        }
        inst->immSize = (disasm_u8)immSize;
    }

    /* 填充指令信息 / Fill instruction info */
    inst->address = ctx->baseAddress + startOffset;
    inst->length = (disasm_u8)(ctx->offset - startOffset);
    inst->category = desc->category;
    inst->mnemonic = desc->mnemonic;

    /* 设置操作数 / Set operands */
    set_operands(ctx, inst, desc, opSize);
    
    /* 计算指令属性 / Calculate instruction attributes */
    calc_inst_attributes(ctx, inst, desc);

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
    if (ctx != NULL) {
        ctx->offset += count;
        if (ctx->offset > ctx->bufferSize) {
            ctx->offset = ctx->bufferSize;
        }
    }
}

disasm_bool disasm_decoder_read_u8(disasm_decoder_ctx_t* ctx, disasm_u8* value) {
    if (ctx == NULL || value == NULL || !has_bytes(ctx, 1)) {
        return DISASM_FALSE;
    }
    *value = ctx->buffer[ctx->offset++];
    return DISASM_TRUE;
}

disasm_bool disasm_decoder_read_u16(disasm_decoder_ctx_t* ctx, disasm_u16* value) {
    if (ctx == NULL || value == NULL || !has_bytes(ctx, 2)) {
        return DISASM_FALSE;
    }
    *value = (disasm_u16)ctx->buffer[ctx->offset] |
             ((disasm_u16)ctx->buffer[ctx->offset + 1] << 8);
    ctx->offset += 2;
    return DISASM_TRUE;
}

disasm_bool disasm_decoder_read_u32(disasm_decoder_ctx_t* ctx, disasm_u32* value) {
    if (ctx == NULL || value == NULL || !has_bytes(ctx, 4)) {
        return DISASM_FALSE;
    }
    *value = (disasm_u32)ctx->buffer[ctx->offset] |
             ((disasm_u32)ctx->buffer[ctx->offset + 1] << 8) |
             ((disasm_u32)ctx->buffer[ctx->offset + 2] << 16) |
             ((disasm_u32)ctx->buffer[ctx->offset + 3] << 24);
    ctx->offset += 4;
    return DISASM_TRUE;
}

disasm_bool disasm_decoder_read_u64(disasm_decoder_ctx_t* ctx, disasm_u64* value) {
    if (ctx == NULL || value == NULL || !has_bytes(ctx, 8)) {
        return DISASM_FALSE;
    }
    *value = (disasm_u64)ctx->buffer[ctx->offset] |
             ((disasm_u64)ctx->buffer[ctx->offset + 1] << 8) |
             ((disasm_u64)ctx->buffer[ctx->offset + 2] << 16) |
             ((disasm_u64)ctx->buffer[ctx->offset + 3] << 24) |
             ((disasm_u64)ctx->buffer[ctx->offset + 4] << 32) |
             ((disasm_u64)ctx->buffer[ctx->offset + 5] << 40) |
             ((disasm_u64)ctx->buffer[ctx->offset + 6] << 48) |
             ((disasm_u64)ctx->buffer[ctx->offset + 7] << 56);
    ctx->offset += 8;
    return DISASM_TRUE;
}
