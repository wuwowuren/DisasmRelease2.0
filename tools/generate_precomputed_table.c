/*
 * ============================================================================
 * Precomputed Table Generator - 64-bit Key Version
 * 预计算表生成器 - 64位键值版本
 * ============================================================================
 *
 * 使用64位键直接索引: [63:56]=前缀类型, [55:48]=前缀/REX, [47:40]=操作码, [39:32]=ModRM, [31:24]=SIB, [23:0]=保留
 * Uses 64-bit key for direct indexing
 *
 * ============================================================================
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../include/DisasmTypes.h"
#include "../include/Decoder.h"
#include "../include/PrecomputedLookup.h"

/* Output file pointer */
static FILE* g_output_file = NULL;

/* 数据条目 / Data entry */
typedef struct data_entry {
    disasm_inst_cache_entry_t data;
    disasm_u8 raw_bytes[16];    /* 存储原始字节用于去重 / Store raw bytes for deduplication */
    disasm_u8 raw_len;          /* 原始字节长度 / Raw bytes length */
    int index;
} data_entry_t;

/* 二叉搜索树节点 / BST node for deduplication */
typedef struct bst_node {
    disasm_u64 key;             /* 键值 / Key */
    int data_index;             /* 对应数据条目索引 / Data entry index */
    struct bst_node* left;      /* 左子树 / Left child */
    struct bst_node* right;     /* 右子树 / Right child */
} bst_node_t;

/* 全局数据 / Global Data */
#define MAX_ENTRIES 500000
static data_entry_t g_data_entries[MAX_ENTRIES];
static int g_data_count = 0;

/* 简单的哈希表用于去重 / Simple hash table for deduplication */
#define HASH_TABLE_SIZE 1048576  /* 2^20 */
static int g_hash_table[HASH_TABLE_SIZE];
static disasm_u64 g_hash_keys[HASH_TABLE_SIZE];

/* 哈希函数 / Hash function */
static unsigned int hash_key(disasm_u64 key) {
    /* 使用 FNV-1a 哈希算法的一部分 / Use part of FNV-1a hash */
    return (unsigned int)((key ^ (key >> 32)) & (HASH_TABLE_SIZE - 1));
}

/* 检查 key 是否已存在 / Check if key exists */
static int hash_search(disasm_u64 key) {
    unsigned int idx = hash_key(key);
    unsigned int start_idx = idx;
    
    while (g_hash_table[idx] != 0) {
        if (g_hash_keys[idx] == key) {
            return g_hash_table[idx];  /* 返回数据索引 / Return data index */
        }
        idx = (idx + 1) & (HASH_TABLE_SIZE - 1);
        if (idx == start_idx) break;  /* 哈希表已满 / Hash table full */
    }
    return -1;  /* 未找到 / Not found */
}

/* 插入 key / Insert key */
static int hash_insert(disasm_u64 key, int data_index) {
    unsigned int idx = hash_key(key);
    unsigned int start_idx = idx;
    
    while (g_hash_table[idx] != 0) {
        if (g_hash_keys[idx] == key) {
            return 0;  /* 已存在 / Already exists */
        }
        idx = (idx + 1) & (HASH_TABLE_SIZE - 1);
        if (idx == start_idx) return 0;  /* 哈希表已满 / Hash table full */
    }
    
    g_hash_keys[idx] = key;
    g_hash_table[idx] = data_index;
    return 1;  /* 插入成功 / Inserted */
}

/* 生成64位键 / Generate 64-bit key
 * 注意：REX前缀(44)不影响指令描述符，只影响寄存器选择，不包含在Key中
 *       VEX前缀的m-mmmm/W/pp会影响指令描述符，需要包含
 * Note: REX prefix (44) doesn't affect instruction descriptor, only register selection
 *       VEX prefix m-mmmm/W/pp affects descriptor, must be included
 */
static disasm_u64 generate_key(
    disasm_u8 prefix_type,      /* 0=无, 1=66, 2=F2, 3=F3, 4=REX, 5=VEX C4, 6=VEX C5, 7=EVEX */
    disasm_u8 prefix_rex,       /* 前缀值或REX值 (对于VEX: C4=byte2, C5=byte2) */
    disasm_u8 opcode,
    disasm_u8 modrm,
    disasm_u8 sib
) {
    disasm_u64 key = 0;
    /* 前缀类型放入[63:56] / Prefix type in [63:56] */
    key |= ((disasm_u64)prefix_type << 56);
    /* prefix_rex放入[55:48] / prefix_rex in [55:48] */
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
    memset(g_hash_table, 0, sizeof(g_hash_table));
    memset(g_hash_keys, 0, sizeof(g_hash_keys));

    fprintf(g_output_file, "/*\n");
    fprintf(g_output_file, " * ============================================================================\n");
    fprintf(g_output_file, " * Precomputed Instruction Table - Auto Generated\n");
    fprintf(g_output_file, " * 预计算指令表 - 自动生成 (64位键值版本)\n");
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

    /* 输出条目数 / Output entry count */
    fprintf(g_output_file, "/* 数据条目数 / Data entry count */\n");
    fprintf(g_output_file, "#define PRECOMP_DATA_COUNT %d\n\n", g_data_count);

    /* 输出数据表 / Output data table */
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
        for (int k = 0; k < 4; k++) {
            fprintf(g_output_file, "            {%d, %d, %d, %d},\n",
                    e->op[k].reg, e->op[k].flags, e->op[k].size, e->op[k].reserved);
        }
        fprintf(g_output_file, "        },\n");
        fprintf(g_output_file, "        %d, %d, %d, %d, /* evex */\n",
                e->evex_byte4, e->evex_vvvv, e->evex_aaa, e->evex_flags);
        fprintf(g_output_file, "        \"%s\", /* mnemonic */\n", e->mnemonic ? e->mnemonic : "unknown");
        fprintf(g_output_file, "        %d /* reserved2 */\n", e->reserved2);
        fprintf(g_output_file, "    }%s\n", (i < g_data_count - 1) ? "," : "");
    }

    fprintf(g_output_file, "};\n");

    fflush(g_output_file);
}

/* 解析指令并生成Key / Parse instruction and generate key */
static disasm_u64 parse_and_generate_key(
    const disasm_u8* raw_bytes, 
    disasm_u8 length,
    const disasm_inst_t* inst,
    disasm_u8* out_prefix_type,
    disasm_u8* out_opcode,
    disasm_u8* out_opcode2,
    disasm_u8* out_opcode3
) {
    disasm_u8 prefix_type = 0;
    disasm_u8 prefix_rex = 0;
    
    /* 分析前缀 / Analyze prefixes */
    int pos = 0;
    disasm_u8 last_prefix = 0;
    while (pos < length && pos < 8) {
        disasm_u8 b = raw_bytes[pos];
        /* 操作码前缀 / Operand-size prefixes */
        if (b == 0x66 || b == 0x67) {
            last_prefix = b;
            if (b == 0x66) prefix_type = 1;
            pos++;
            continue;
        }
        /* 锁定和重复前缀 / Lock and repeat prefixes */
        if (b == 0xF0 || b == 0xF2 || b == 0xF3) {
            last_prefix = b;
            if (b == 0xF2) prefix_type = 2;
            else if (b == 0xF3) prefix_type = 3;
            pos++;
            continue;
        }
        /* 段前缀 / Segment prefixes: 2E, 36, 3E, 26, 64, 65 */
        if (b == 0x2E || b == 0x36 || b == 0x3E || b == 0x26 || b == 0x64 || b == 0x65) {
            last_prefix = b;
            pos++;
            continue;
        }
        if (b >= 0x40 && b <= 0x4F) {
            prefix_type = 4;
            prefix_rex = b;
            pos++;
            continue;
        }
        /* VEX C4: 三字节VEX前缀 / 3-byte VEX prefix */
        if (b == 0xC4 && pos + 2 < length) {
            prefix_type = 5;
            prefix_rex = raw_bytes[pos + 1];  /* VEX byte2 (R/X/B/m-mmmm) */
            pos += 3;  /* 跳过C4 + 2字节VEX */
            break;
        }
        /* VEX C5: 两字节VEX前缀 / 2-byte VEX prefix */
        if (b == 0xC5 && pos + 1 < length) {
            prefix_type = 6;
            prefix_rex = raw_bytes[pos + 1];  /* VEX byte2 (R/vvvv/L/pp) */
            pos += 2;  /* 跳过C5 + 1字节VEX */
            break;
        }
        /* EVEX 62: 四字节EVEX前缀 / 4-byte EVEX prefix */
        if (b == 0x62 && pos + 3 < length) {
            prefix_type = 7;
            prefix_rex = raw_bytes[pos + 1];  /* EVEX byte2 */
            pos += 4;  /* 跳过62 + 3字节EVEX */
            break;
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
    disasm_u8 opcode2_val = 0;
    disasm_u8 opcode3_val = 0;
    if (opcode == 0x0F && pos < length) {
        opcode2_val = raw_bytes[pos];
        opcode = opcode2_val;  /* 使用第二字节作为查找键 */
        pos++;
        if ((opcode2_val == 0x38 || opcode2_val == 0x3A) && pos < length) {
            opcode3_val = raw_bytes[pos];
            opcode = opcode3_val;  /* 使用第三字节作为查找键 */
            pos++;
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

    /* 输出参数 / Output parameters */
    *out_prefix_type = prefix_type;
    *out_opcode = inst->opcode;
    *out_opcode2 = inst->opcode2;
    *out_opcode3 = opcode3_val;

    /* 生成key：前缀类型 + 前缀值 + 操作码 + ModRM的reg字段 /
     * Generate key: prefix type + prefix value + opcode + ModRM reg field
     * Note: SIB 只影响寄存器选择，不影响指令类型，不包含在key中
     */
    disasm_u8 modrm_reg = modrm & 0x38;  /* 提取reg字段 [5:3] */
    (void)sib;  /* SIB 不使用在key中 */
    return generate_key(prefix_type, prefix_rex, inst->opcode, modrm_reg, 0);
}

/* 添加条目 / Add entry */
int precomputed_add_entry(const disasm_u8* raw_bytes, disasm_u8 length, const disasm_inst_t* inst) {
    if (g_data_count >= MAX_ENTRIES) return -1;

    /* 解析前缀信息 / Parse prefix info */
    disasm_u8 prefix_type = 0;
    disasm_u8 prefix_rex = 0;
    /* VEX字段 / VEX fields */
    disasm_u8 vex_mmmmm = 0;
    disasm_u8 vex_w = 0;
    disasm_u8 vex_pp = 0;
    int pos = 0;
    
    while (pos < length && pos < 8) {
        disasm_u8 b = raw_bytes[pos];
        if (b == 0x66) { prefix_type = 1; pos++; continue; }
        if (b == 0xF2) { prefix_type = 2; pos++; continue; }
        if (b == 0xF3) { prefix_type = 3; pos++; continue; }
        if (b >= 0x40 && b <= 0x4F) { prefix_type = 4; prefix_rex = b; pos++; continue; }
        if (b == 0x2E || b == 0x36 || b == 0x3E || b == 0x26 || b == 0x64 || b == 0x65) {
            pos++; continue;
        }
        if (b == 0xC4 && pos + 2 < length) { 
            /* 3字节VEX: Byte2 = R~X~B~m-mmmm, Byte3 = W~v~v~v~L~p~p */
            prefix_type = 5; 
            vex_mmmmm = raw_bytes[pos + 1] & 0x1F;  /* m-mmmm [4:0] */
            vex_w = (raw_bytes[pos + 2] >> 7) & 0x01;  /* W [7] */
            vex_pp = raw_bytes[pos + 2] & 0x03;  /* pp [1:0] */
            pos += 3; 
            break; 
        }
        if (b == 0xC5 && pos + 1 < length) { 
            /* 2字节VEX: Byte2 = R~v~v~v~L~p~p, m-mmmm=1, W=0 */
            prefix_type = 6; 
            vex_mmmmm = 1;  /* 2字节VEX固定为1 */
            vex_w = 0;  /* 2字节VEX W=0 */
            vex_pp = raw_bytes[pos + 1] & 0x03;  /* pp [1:0] */
            pos += 2; 
            break; 
        }
        if (b == 0x62 && pos + 3 < length) { prefix_type = 7; prefix_rex = raw_bytes[pos + 1]; pos += 4; break; }
        break;
    }
    
    /* 获取操作码 / Get opcode */
    disasm_u8 opcode = (pos < length) ? raw_bytes[pos] : 0;
    pos++;
    
    /* 处理多字节操作码 / Handle multi-byte opcodes */
    if (opcode == 0x0F && pos < length) {
        disasm_u8 opcode2 = raw_bytes[pos];
        opcode = opcode2;
        pos++;
        if ((opcode2 == 0x38 || opcode2 == 0x3A) && pos < length) {
            disasm_u8 opcode3 = raw_bytes[pos];
            opcode = opcode3;
            pos++;
        }
    }
    
    /* 使用 inst 中的 ModRM 信息 / Use ModRM info from inst */
    disasm_u8 modrm_reg = inst->hasModRM ? (inst->modRM & 0x38) : 0;
    
    /* 生成key / Generate key */
    disasm_u64 key = precomputed_generate_key_from_parsed(prefix_type, prefix_rex, opcode, modrm_reg, vex_mmmmm, vex_w, vex_pp);

    /* 使用哈希表检查是否已存在 / Check if exists using hash table */
    if (hash_search(key) >= 0) {
        /* Key已存在，跳过 / Key already exists, skip */
        return 0;
    }

    /* 打印前20个key的样式 / Print first 20 keys for debugging */
    if (g_data_count < 20) {
        printf("[Key %d] ", g_data_count);
        for (int k = 0; k < length && k < 8; k++) {
            printf("%02X ", raw_bytes[k]);
        }
        printf("=> key=0x%016llX\n", (unsigned long long)key);
    }

    data_entry_t* entry = &g_data_entries[g_data_count];
    memset(entry, 0, sizeof(data_entry_t));
    entry->index = g_data_count;

    /* 保存原始字节 / Save raw bytes */
    entry->raw_len = length;
    for (int i = 0; i < length && i < 16; i++) {
        entry->raw_bytes[i] = raw_bytes[i];
    }

    disasm_inst_cache_entry_t* e = &entry->data;

    /* 设置Key / Set key */
    e->key = key;

    /* 插入到哈希表 / Insert into hash table */
    if (!hash_insert(key, g_data_count)) {
        /* 哈希表已满 / Hash table full */
        return -1;
    }

    /* 计算legacy前缀数量 / Count legacy prefixes */
    int legacy_idx = 0;
    for (int i = 0; i < length && i < 8; i++) {
        disasm_u8 b = raw_bytes[i];
        if (b == 0x66 || b == 0x67 || b == 0xF0 || b == 0xF2 || b == 0xF3 ||
            b == 0x2E || b == 0x36 || b == 0x3E || b == 0x26 || b == 0x64 || b == 0x65 ||
            (b >= 0x40 && b <= 0x4F)) {
            legacy_idx++;
        } else {
            break;
        }
    }

    /* 填充操作码信息 / Fill opcode info */
    /* 使用前面解析的opcode值 / Use previously parsed opcode value */
    e->opcode1 = opcode;
    e->opcode2 = 0;  /* 简化处理，实际应从原始字节重新解析 / Simplified, should reparse from raw bytes */
    e->opcode3 = 0;
    e->ext_prefix_type = (prefix_type >= 5) ? (prefix_type - 3) : 0;

    /* 填充ModRM/SIB / Fill ModRM/SIB */
    e->modrm = inst->hasModRM ? inst->modRM : 0;
    e->sib = inst->hasSIB ? inst->sib : 0;

    /* 填充核心信息 / Fill core info */
    e->length = length;
    e->prefix_count = legacy_idx;
    e->opcode_len = 1;  /* 简化处理 / Simplified */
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
