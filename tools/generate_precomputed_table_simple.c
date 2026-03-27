/*
 * ============================================================================
 * Precomputed Table Generator - Simple 64-bit Key Version
 * 预计算表生成器 - 简化64位键版本
 * ============================================================================
 *
 * 使用64位键直接索引: [前缀类型:8][前缀/REX:8][操作码:8][ModRM:8][SIB:8][保留:24]
 * Uses 64-bit key for direct indexing
 *
 * ============================================================================
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../include/DisasmTypes.h"
#include "../include/Decoder.h"

/* Output file pointer */
static FILE* g_output_file = NULL;

/* 数据条目 / Data entry */
typedef struct data_entry {
    disasm_inst_cache_entry_t data;
    int index;
} data_entry_t;

/* 全局数据 / Global Data */
#define MAX_ENTRIES 100000
static data_entry_t g_data_entries[MAX_ENTRIES];
static int g_data_count = 0;

/* 生成64位键 / Generate 64-bit key */
static disasm_u64 generate_key(
    disasm_u8 prefix_type,      /* 0=无, 1=66, 2=F2, 3=F3, 4=REX, 5=VEX C4, 6=VEX C5, 7=EVEX */
    disasm_u8 prefix_rex,       /* 前缀值或REX值 */
    disasm_u8 opcode,
    disasm_u8 modrm,
    disasm_u8 sib
) {
    disasm_u64 key = 0;
    key |= ((disasm_u64)prefix_type << 56);
    key |= ((disasm_u64)prefix_rex << 48);
    key |= ((disasm_u64)opcode << 40);
    key |= ((disasm_u64)modrm << 32);
    key |= ((disasm_u64)sib << 24);
    return key;
}

/* 初始化 / Initialize */
int precomputed_table_init(const char* filename) {
    g_output_file = fopen(filename, "w");
    if (!g_output_file) return -1;
    
    g_data_count = 0;
    
    fprintf(g_output_file, "/*\n");
    fprintf(g_output_file, " * ============================================================================\n");
    fprintf(g_output_file, " * Precomputed Instruction Table - Auto Generated\n");
    fprintf(g_output_file, " * 预计算指令表 - 自动生成\n");
    fprintf(g_output_file, " * ============================================================================\n");
    fprintf(g_output_file, " */\n\n");
    
    fprintf(g_output_file, "#include \"../include/DisasmTypes.h\"\n\n");
    
    return 0;
}

/* 关闭 / Close */
void precomputed_table_close(void) {
    if (g_output_file) {
        fclose(g_output_file);
        g_output_file = NULL;
    }
}

/* 刷新数据到文件 / Flush data to file */
void precomputed_table_flush(void) {
    if (!g_output_file || g_data_count == 0) return;
    
    /* 输出数据数组 / Output data array */
    fprintf(g_output_file, "/* 数据条目数 / Data entry count */\n");
    fprintf(g_output_file, "#define PRECOMP_DATA_COUNT %d\n\n", g_data_count);
    
    fprintf(g_output_file, "/* 预计算数据表 / Precomputed data table */\n");
    fprintf(g_output_file, "static const disasm_inst_cache_entry_t precomp_data[%d] = {\n", g_data_count);
    
    for (int i = 0; i < g_data_count; i++) {
        disasm_inst_cache_entry_t* e = &g_data_entries[i].data;
        
        fprintf(g_output_file, "    /* [%d] key=0x%016llX */\n", i, (unsigned long long)e->key);
        fprintf(g_output_file, "    {\n");
        fprintf(g_output_file, "        0x%016llXULL, /* key */\n", (unsigned long long)e->key);
        fprintf(g_output_file, "        %d, %d, %d, %d, %d, %d, /* opcode1-3, ext_prefix_type, modrm, sib */\n",
                e->opcode1, e->opcode2, e->opcode3, e->ext_prefix_type, e->modrm, e->sib);
        fprintf(g_output_file, "        %d, %d, %d, %d, %d, %d, /* length, prefix_count, opcode_len, ext_prefix_len, category, opSize */\n",
                e->length, e->prefix_count, e->opcode_len, e->ext_prefix_len, e->category, e->opSize);
        fprintf(g_output_file, "        %d, %d, %d, %d, %d, %d, /* disp_offset, disp_size, imm_offset, imm_size, ext_imm_offset, ext_imm_size */\n",
                e->disp_offset, e->disp_size, e->imm_offset, e->imm_size, e->ext_imm_offset, e->ext_imm_size);
        fprintf(g_output_file, "        %d, %d, 0x%04X, {%d, %d}, /* operandCount, reserved1, flags, op_type */\n",
                e->operandCount, e->reserved1, e->flags, e->op_type[0], e->op_type[1]);
        fprintf(g_output_file, "        { /* op */\n");
        for (int j = 0; j < 4; j++) {
            fprintf(g_output_file, "            {%d, %d, %d, %d},\n", 
                    e->op[j].reg, e->op[j].flags, e->op[j].size, e->op[j].reserved);
        }
        fprintf(g_output_file, "        },\n");
        fprintf(g_output_file, "        %d, %d, %d, %d, /* evex */\n", e->evex_byte4, e->evex_vvvv, e->evex_aaa, e->evex_flags);
        fprintf(g_output_file, "        \"%s\", /* mnemonic */\n", e->mnemonic ? e->mnemonic : "???");
        fprintf(g_output_file, "        0 /* reserved2 */\n");
        fprintf(g_output_file, "    }%s\n", (i < g_data_count - 1) ? "," : "");
    }
    
    fprintf(g_output_file, "};\n\n");
    
    /* 输出查找函数 / Output lookup function */
    fprintf(g_output_file, "/* 使用64位键查找 / Lookup using 64-bit key */\n");
    fprintf(g_output_file, "static const disasm_inst_cache_entry_t* precomputed_lookup_by_key(disasm_u64 key) {\n");
    fprintf(g_output_file, "    /* 二分查找 / Binary search */\n");
    fprintf(g_output_file, "    int left = 0, right = %d - 1;\n", g_data_count);
    fprintf(g_output_file, "    while (left <= right) {\n");
    fprintf(g_output_file, "        int mid = left + (right - left) / 2;\n");
    fprintf(g_output_file, "        if (precomp_data[mid].key == key) {\n");
    fprintf(g_output_file, "            return &precomp_data[mid];\n");
    fprintf(g_output_file, "        }\n");
    fprintf(g_output_file, "        if (precomp_data[mid].key < key) {\n");
    fprintf(g_output_file, "            left = mid + 1;\n");
    fprintf(g_output_file, "        } else {\n");
    fprintf(g_output_file, "            right = mid - 1;\n");
    fprintf(g_output_file, "        }\n");
    fprintf(g_output_file, "    }\n");
    fprintf(g_output_file, "    return NULL;\n");
    fprintf(g_output_file, "}\n");
    
    fflush(g_output_file);
}

/* 添加条目 / Add entry */
int precomputed_add_entry(const disasm_u8* raw_bytes, disasm_u8 length, const disasm_inst_t* inst) {
    if (g_data_count >= MAX_ENTRIES) return -1;
    
    /* 检查是否已存在 / Check if exists */
    /* TODO: 实现去重 / TODO: implement deduplication */
    
    data_entry_t* entry = &g_data_entries[g_data_count];
    memset(entry, 0, sizeof(data_entry_t));
    entry->index = g_data_count;
    
    disasm_inst_cache_entry_t* e = &entry->data;
    
    /* 生成64位键 / Generate 64-bit key */
    disasm_u8 prefix_type = 0;
    disasm_u8 prefix_rex = 0;
    
    /* 分析前缀 / Analyze prefixes */
    int pos = 0;
    disasm_u8 last_prefix = 0;
    while (pos < length && pos < 8) {
        disasm_u8 b = raw_bytes[pos];
        if (b == 0x66 || b == 0x67 || b == 0xF0 || b == 0xF2 || b == 0xF3 ||
            (b >= 0x2E && b <= 0x3E) || b == 0x64 || b == 0x65) {
            last_prefix = b;
            if (b == 0x66) prefix_type = 1;
            else if (b == 0xF2) prefix_type = 2;
            else if (b == 0xF3) prefix_type = 3;
            pos++;
            continue;
        }
        if (b >= 0x40 && b <= 0x4F) {
            prefix_type = 4;
            prefix_rex = b;
            pos++;
            continue;
        }
        if (b == 0xC4 || b == 0xC5 || b == 0x62) {
            /* VEX/EVEX - 暂时不支持 / VEX/EVEX - not supported yet */
            return 0;
        }
        break;
    }
    
    if (prefix_type == 0 && last_prefix != 0) {
        prefix_rex = last_prefix;
    }
    
    /* 获取操作码 / Get opcode */
    disasm_u8 opcode = (pos < length) ? raw_bytes[pos] : 0;
    pos++;
    
    /* 处理多字节操作码 / Handle multi-byte opcodes */
    if (opcode == 0x0F && pos < length) {
        pos++;
        if (pos < length) {
            opcode = raw_bytes[pos];
            pos++;
            if ((opcode == 0x38 || opcode == 0x3A) && pos < length) {
                opcode = raw_bytes[pos];
                pos++;
            }
        }
    }
    
    /* 获取ModRM和SIB / Get ModRM and SIB */
    disasm_u8 modrm = 0;
    disasm_u8 sib = 0;
    if (inst->hasModRM && pos < length) {
        modrm = raw_bytes[pos];
        pos++;
        if (inst->hasSIB && pos < length) {
            sib = raw_bytes[pos];
        }
    }
    
    e->key = generate_key(prefix_type, prefix_rex, opcode, modrm, sib);
    
    /* 计算前缀数量 / Calculate prefix count */
    int legacy_idx = 0;
    int temp_pos = 0;
    while (temp_pos < length && temp_pos < 8) {
        disasm_u8 b = raw_bytes[temp_pos];
        if (b == 0x66 || b == 0x67 || b == 0xF0 || b == 0xF2 || b == 0xF3 ||
            (b >= 0x2E && b <= 0x3E) || b == 0x64 || b == 0x65 ||
            (b >= 0x40 && b <= 0x4F)) {
            legacy_idx++;
            temp_pos++;
            continue;
        }
        break;
    }
    
    /* 填充操作码信息 / Fill opcode info */
    e->opcode1 = inst->opcode;
    e->opcode2 = inst->opcode2;
    e->opcode3 = 0;  /* TODO: 三字节操作码 */
    e->ext_prefix_type = (prefix_type >= 5) ? (prefix_type - 3) : 0;
    
    /* 填充ModRM/SIB / Fill ModRM/SIB */
    e->modrm = inst->hasModRM ? inst->modRM : 0;
    e->sib = inst->hasSIB ? inst->sib : 0;
    
    /* 填充核心信息 / Fill core info */
    e->length = length;
    e->prefix_count = legacy_idx;
    e->opcode_len = (inst->opcode2 != 0) ? 2 : 1;
    e->ext_prefix_len = (prefix_type >= 5) ? ((prefix_type == 7) ? 4 : 2) : 0;
    e->category = inst->category;
    e->opSize = inst->opSize;
    
    /* 填充位移和立即数信息 / Fill disp and imm info */
    e->disp_offset = 0;   /* TODO: 计算位移偏移 */
    e->disp_size = inst->dispSize;
    e->imm_offset = 0;    /* TODO: 计算立即数偏移 */
    e->imm_size = inst->immSize;
    e->ext_imm_offset = 0;
    e->ext_imm_size = 0;
    
    /* 填充操作数和标志 / Fill operand count and flags */
    e->operandCount = inst->operandCount;
    e->reserved1 = 0;
    e->flags = 0;
    if (inst->hasModRM) e->flags |= DISASM_ENTRY_HAS_MODRM;
    if (inst->hasSIB) e->flags |= DISASM_ENTRY_HAS_SIB;
    if (inst->dispSize > 0) e->flags |= DISASM_ENTRY_HAS_DISP;
    if (inst->immSize > 0) e->flags |= DISASM_ENTRY_HAS_IMM;
    
    /* 填充操作数类型 / Fill operand types */
    e->op_type[0] = (inst->operandCount > 0) ? inst->operands[0].type : 0;
    e->op_type[1] = (inst->operandCount > 1) ? inst->operands[1].type : 0;
    
    /* 填充EVEX信息 / Fill EVEX info */
    e->evex_byte4 = 0;
    e->evex_vvvv = 0;
    e->evex_aaa = 0;
    e->evex_flags = 0;
    
    /* 填充操作数详细信息 / Fill operand details */
    for (int i = 0; i < 4 && i < inst->operandCount; i++) {
        e->op[i].reg = inst->operands[i].reg;
        e->op[i].flags = 0;
        e->op[i].size = inst->operands[i].size;
        e->op[i].reserved = 0;
    }
    
    /* 填充助记符 / Fill mnemonic */
    e->mnemonic = inst->mnemonic;
    
    /* 填充保留字段 / Fill reserved */
    e->reserved2 = 0;
    
    g_data_count++;
    return 0;
}

/* 获取条目数 / Get entry count */
int precomputed_table_get_count(void) {
    return g_data_count;
}
