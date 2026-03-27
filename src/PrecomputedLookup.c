/*
 * ============================================================================
 * Precomputed Table Lookup - Runtime Index Building Version
 * 预计算表查找 - 运行时构建索引版本
 * ============================================================================
 *
 * 在初始化时遍历预计算表数据，动态构建桶+二叉树索引
 * Builds bucket+BST index at initialization by traversing precomputed table data
 *
 * ============================================================================
 */

/* 检测内核模式 / Detect kernel mode */
#include "DisasmTypes.h"

#if DISASM_IS_KERNEL_MODE
    #define SYMBOL_PARSER_KERNEL_MODE 1
#endif

#include "PrecomputedLookup.h"

#ifdef SYMBOL_PARSER_KERNEL_MODE
    /* 内核模式 / Kernel mode */
    #include <ntddk.h>
    #include <wdm.h>
    #define precomp_malloc(size) ExAllocatePool2(POOL_FLAG_NON_PAGED, (size), 'ocpP')
    #define precomp_free(ptr) ExFreePool((ptr))
    static inline void* precomp_memset(void* dest, int val, size_t size) {
        unsigned char* p = (unsigned char*)dest;
        while (size--) *p++ = (unsigned char)val;
        return dest;
    }
#else
    /* 用户模式 / User mode */
    #include <string.h>
    #include <stdlib.h>
    #define precomp_malloc(size) malloc((size))
    #define precomp_free(ptr) free((ptr))
    #define precomp_memset(dest, val, size) memset((dest), (val), (size))
#endif

/* 预计算表已屏蔽 - 定义空数据 / Precomputed table disabled - define empty data */
static const disasm_inst_cache_entry_t precomp_data[1] = {{0}};
#define PRECOMP_DATA_COUNT 0

/* 调试输出宏 / Debug output macro */
#ifdef SYMBOL_PARSER_KERNEL_MODE
    #define PRECOMP_DBG_PRINT(fmt, ...) DbgPrint("[PrecompLookup] " fmt "\n", ##__VA_ARGS__)
#else
    #define PRECOMP_DBG_PRINT(fmt, ...) fprintf(stderr, "[PrecompLookup] " fmt "\n", ##__VA_ARGS__)
#endif

/* ============================================================================
 * 类型定义 / Type Definitions
 * ============================================================================ */

/* 桶内二叉树节点 / BST node within bucket */
typedef struct bst_node {
    disasm_u64 key;          /* 键值 / Key */
    disasm_u16 data_index;   /* 在precomp_data中的索引 / Index in precomp_data */
    disasm_u16 left;         /* 左子节点索引 (0xFFFF表示空) / Left child index */
    disasm_u16 right;        /* 右子节点索引 (0xFFFF表示空) / Right child index */
} bst_node_t;

/* 桶信息 / Bucket info */
typedef struct bucket_info {
    disasm_u16 root;         /* 二叉树根节点索引 (0xFFFF表示空桶) / BST root index */
    disasm_u16 count;        /* 桶内条目数量 / Entry count in bucket */
    disasm_u16* indices;     /* 桶内数据索引数组 / Data indices array */
} bucket_info_t;

/* ============================================================================
 * 全局变量 / Global Variables
 * ============================================================================ */

/* 统计 / Statistics */
static disasm_u64 g_lookups = 0;
static disasm_u64 g_hits = 0;
static disasm_u64 g_misses = 0;  /* 未命中计数 / Miss count */

/* 调试：记录前20个未命中的key / Debug: record first 20 missed keys */
#define MAX_DEBUG_MISSES 20
static disasm_u64 g_debug_miss_keys[MAX_DEBUG_MISSES];
static disasm_u8 g_debug_miss_bytes[MAX_DEBUG_MISSES][16];
static disasm_u8 g_debug_miss_len[MAX_DEBUG_MISSES];
static int g_debug_miss_count = 0;

/* 缓存的预计算表指针 / Cached precomputed table pointers */
static const disasm_inst_cache_entry_t* g_precomp_data_ptr = NULL;
static disasm_u32 g_precomp_data_count = 0;

/* 桶数组 / Bucket array */
static bucket_info_t g_buckets[256];

/* BST节点池 / BST node pool */
static bst_node_t* g_bst_nodes = NULL;
static disasm_u32 g_bst_node_count = 0;
static disasm_u32 g_bst_node_capacity = 0;

/* 初始化标志 / Initialization flag */
static int g_initialized = 0;

/* ============================================================================
 * 辅助函数 / Helper Functions
 * ============================================================================ */

/* 从缓存条目填充指令结构 / Fill instruction structure from cache entry */
static void fill_inst_from_cache(
    disasm_inst_t* inst,
    const disasm_inst_cache_entry_t* entry,
    const disasm_u8* raw_bytes
) {
    precomp_memset(inst, 0, sizeof(disasm_inst_t));

    inst->length = entry->length;
    inst->opcode = entry->opcode1;
    inst->opcode2 = entry->opcode2;
    inst->category = entry->category;
    inst->opSize = entry->opSize;
    inst->operandCount = entry->operandCount;
    inst->mnemonic = entry->mnemonic;

    /* 复制原始字节 / Copy raw bytes */
    for (int j = 0; j < entry->length && j < DISASM_MAX_INSTRUCTION_LEN; j++) {
        inst->bytes[j] = raw_bytes[j];
    }

    /* 设置标志位 / Set flags */
    inst->hasModRM = (entry->flags & DISASM_ENTRY_HAS_MODRM) ? DISASM_TRUE : DISASM_FALSE;
    inst->hasSIB = (entry->flags & DISASM_ENTRY_HAS_SIB) ? DISASM_TRUE : DISASM_FALSE;

    /* 填充ModRM和SIB / Fill ModRM and SIB */
    inst->modRM = entry->modrm;
    inst->sib = entry->sib;

    /* 填充位移和立即数 / Fill displacement and immediate */
    inst->dispSize = entry->disp_size;
    inst->immSize = entry->imm_size;

    /* 填充操作数 / Fill operands */
    for (int j = 0; j < 4 && j < entry->operandCount; j++) {
        inst->operands[j].reg = entry->op[j].reg;
        inst->operands[j].size = entry->op[j].size;
    }
    /* 填充前两个操作数类型 / Fill first two operand types */
    if (entry->operandCount > 0) inst->operands[0].type = entry->op_type[0];
    if (entry->operandCount > 1) inst->operands[1].type = entry->op_type[1];
}

/* 生成64位键 / Generate 64-bit key
 * 注意：REX前缀(44)不影响指令描述符，只影响寄存器选择，不包含在Key中
 *       VEX前缀的m-mmmm/W/pp会影响指令描述符，需要包含
 * Note: REX prefix (4) doesn't affect instruction descriptor, only register selection
 *       VEX prefix m-mmmm/W/pp affects descriptor, must be included
 */
static disasm_u64 generate_lookup_key(
    disasm_u8 prefix_type,
    disasm_u8 prefix_rex,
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

/* 比较函数用于排序 / Comparison function for sorting */
static int compare_entries(const void* a, const void* b) {
    disasm_u64 key_a = g_precomp_data_ptr[*(const disasm_u16*)a].key;
    disasm_u64 key_b = g_precomp_data_ptr[*(const disasm_u16*)b].key;
    if (key_a < key_b) return -1;
    if (key_a > key_b) return 1;
    return 0;
}

/* 构建平衡二叉树 / Build balanced BST */
static disasm_u16 build_bst_recursive(disasm_u16* indices, int start, int end) {
    if (start > end) {
        return 0xFFFF;
    }
    
    int mid = (start + end) / 2;
    disasm_u16 node_idx = g_bst_node_count++;
    
    g_bst_nodes[node_idx].key = g_precomp_data_ptr[indices[mid]].key;
    g_bst_nodes[node_idx].data_index = indices[mid];
    g_bst_nodes[node_idx].left = build_bst_recursive(indices, start, mid - 1);
    g_bst_nodes[node_idx].right = build_bst_recursive(indices, mid + 1, end);
    
    return node_idx;
}

/* ============================================================================
 * 初始化与清理 / Initialization and Cleanup
 * ============================================================================ */

int precomputed_lookup_init(void) {
    int i;
    
    if (g_initialized) {
        return 0;  /* 已经初始化 / Already initialized */
    }
    
    g_lookups = 0;
    g_hits = 0;
    
    /* 预计算表已屏蔽，直接返回失败 / Precomputed table disabled, return failure */
    (void)precomp_data;  /* 避免未使用警告 / Avoid unused warning */
    return -1;
    
    /* 初始化桶 / Initialize buckets */
    for (i = 0; i < 256; i++) {
        g_buckets[i].root = 0xFFFF;
        g_buckets[i].count = 0;
        g_buckets[i].indices = NULL;
    }
    
    /* 第一遍：统计每个桶的条目数 / First pass: count entries per bucket */
    for (i = 0; i < (int)g_precomp_data_count; i++) {
        disasm_u8 opcode = g_precomp_data_ptr[i].opcode1;
        g_buckets[opcode].count++;
    }
    
    /* 调试输出 / Debug output */
    PRECOMP_DBG_PRINT("DEBUG: PRECOMP_DATA_COUNT=%d, bucket[204].count=%d",
            (int)g_precomp_data_count, g_buckets[204].count);
    
    /* 为每个桶分配索引数组 / Allocate index arrays for each bucket */
    for (i = 0; i < 256; i++) {
        if (g_buckets[i].count > 0) {
            g_buckets[i].indices = (disasm_u16*)precomp_malloc(g_buckets[i].count * sizeof(disasm_u16));
            if (!g_buckets[i].indices) {
                /* 内存分配失败，清理已分配的资源 / Memory allocation failed, cleanup */
                precomputed_lookup_shutdown();
                return -1;
            }
            g_buckets[i].count = 0;  /* 重置计数，用于第二遍填充 / Reset count for second pass */
        }
    }
    
    /* 第二遍：填充桶的索引数组 / Second pass: fill bucket index arrays */
    for (i = 0; i < (int)g_precomp_data_count; i++) {
        disasm_u8 opcode = g_precomp_data_ptr[i].opcode1;
        g_buckets[opcode].indices[g_buckets[opcode].count++] = (disasm_u16)i;
    }
    
    PRECOMP_DBG_PRINT("DEBUG: After 2nd pass, bucket[204].count=%d", g_buckets[204].count);
    
    /* 分配BST节点池 / Allocate BST node pool */
    g_bst_node_capacity = g_precomp_data_count;
    g_bst_nodes = (bst_node_t*)precomp_malloc(g_bst_node_capacity * sizeof(bst_node_t));
    if (!g_bst_nodes) {
        precomputed_lookup_shutdown();
        return -1;
    }
    g_bst_node_count = 0;
    
    /* 第三遍：为每个桶构建二叉树 / Third pass: build BST for each bucket */
#ifndef SYMBOL_PARSER_KERNEL_MODE
    for (i = 0; i < 256; i++) {
        if (g_buckets[i].count > 0) {
            /* 按键值排序 / Sort by key */
            qsort(g_buckets[i].indices, g_buckets[i].count, sizeof(disasm_u16), compare_entries);
            
            /* 构建平衡二叉树 / Build balanced BST */
            g_buckets[i].root = build_bst_recursive(g_buckets[i].indices, 0, g_buckets[i].count - 1);
        }
    }
#else
    /* 内核模式：预计算表已禁用，不需要构建 / Kernel mode: precomputed table disabled, skip build */
    UNREFERENCED_PARAMETER(compare_entries);
    UNREFERENCED_PARAMETER(build_bst_recursive);
#endif
    
    g_initialized = 1;
    return 0;
}

void precomputed_lookup_shutdown(void) {
    int i;
    
    /* 释放桶的索引数组 / Free bucket index arrays */
    for (i = 0; i < 256; i++) {
        if (g_buckets[i].indices) {
            precomp_free(g_buckets[i].indices);
            g_buckets[i].indices = NULL;
        }
        g_buckets[i].root = 0xFFFF;
        g_buckets[i].count = 0;
    }
    
    /* 释放BST节点池 / Free BST node pool */
    if (g_bst_nodes) {
        precomp_free(g_bst_nodes);
        g_bst_nodes = NULL;
    }
    g_bst_node_count = 0;
    g_bst_node_capacity = 0;
    
    /* 清理缓存的指针 / Clear cached pointers */
    g_precomp_data_ptr = NULL;
    g_precomp_data_count = 0;
    
    g_initialized = 0;
}

/* ============================================================================
 * 查找函数 / Lookup Functions
 * ============================================================================ */

/* 使用桶+二叉树查找 / Lookup using bucket + BST */
static const disasm_inst_cache_entry_t* bucket_bst_lookup(disasm_u64 key) {
    /* 如果未初始化或预计算表为空，直接返回NULL / If not initialized or empty, return NULL */
    if (!g_initialized || g_precomp_data_count == 0) {
        return NULL;
    }

    /* 从key中提取opcode / Extract opcode from key */
    disasm_u8 opcode = (disasm_u8)((key >> 40) & 0xFF);
    
    /* 获取桶信息 / Get bucket info */
    const bucket_info_t* bucket = &g_buckets[opcode];
    if (bucket->count == 0 || bucket->root == 0xFFFF) {
        /* 调试输出 / Debug output */
        if (key == 0x0000CC0000000000ULL && g_misses < 5) {
            PRECOMP_DBG_PRINT("DEBUG bucket_bst_lookup: opcode=%d, count=%d, root=%d, initialized=%d",
                    opcode, bucket->count, bucket->root, g_initialized);
        }
        return NULL;
    }
    
    /* 在桶内进行二叉树查找 / BST search within bucket */
    disasm_u16 node_idx = bucket->root;
    int loop_count = 0;
    while (node_idx != 0xFFFF) {
        const bst_node_t* node = &g_bst_nodes[node_idx];
        if (node->key == key) {
            return &g_precomp_data_ptr[node->data_index];
        }
        if (key < node->key) {
            node_idx = node->left;
        } else {
            node_idx = node->right;
        }
        loop_count++;
        if (loop_count > 1000) {
            PRECOMP_DBG_PRINT("DEBUG BST infinite loop: key=0x%016llX", (unsigned long long)key);
            break;
        }
    }
    /* 调试输出 / Debug output */
    if (key == 0x0000CC0000000000ULL && g_misses < 3) {
        PRECOMP_DBG_PRINT("DEBUG BST not found: key=0x%016llX, bucket.count=%d, bucket.root=%d, loops=%d",
                (unsigned long long)key, bucket->count, bucket->root, loop_count);
    }
    return NULL;
}

int precomputed_lookup_find_decoded(
    disasm_u8 opcode,
    disasm_bool hasModRM,
    disasm_u8 modRM,
    disasm_bool hasSIB,
    disasm_u8 sib,
    disasm_bool hasRex,
    disasm_u8 rex,
    disasm_u8 prefixCount,
    const disasm_u8* legacy,
    disasm_u8 length,
    disasm_inst_t* inst,
    const disasm_u8* raw_bytes,
    disasm_bool hasVex,
    const disasm_u8* vexBytes
) {
    (void)sib;
    (void)hasSIB;
    (void)length;

    if (inst == NULL) {
        return 0;
    }

    g_lookups++;

    /* 计算前缀类型 / Calculate prefix type */
    disasm_u8 prefix_type = 0;
    disasm_u8 prefix_rex = 0;
    
    /* VEX字段 / VEX fields */
    disasm_u8 vex_mmmmm = 0;
    disasm_u8 vex_w = 0;
    disasm_u8 vex_pp = 0;

    /* 优先检查VEX前缀 / Check VEX prefix first */
    if (hasVex && vexBytes != NULL) {
        disasm_u8 vexType = vexBytes[0];
        if (vexType == 0xC4) {
            prefix_type = 5;  /* VEX C4 */
            /* 3字节VEX: Byte2 = R~X~B~m-mmmm, Byte3 = W~v~v~v~L~p~p */
            vex_mmmmm = vexBytes[1] & 0x1F;  /* m-mmmm [4:0] */
            vex_w = (vexBytes[2] >> 7) & 0x01;  /* W [7] */
            vex_pp = vexBytes[2] & 0x03;  /* pp [1:0] */
        } else if (vexType == 0xC5) {
            prefix_type = 6;  /* VEX C5 */
            /* 2字节VEX: Byte2 = R~v~v~v~L~p~p, m-mmmm=1, W=0 */
            vex_mmmmm = 1;  /* 2字节VEX固定为1 */
            vex_w = 0;  /* 2字节VEX W=0 */
            vex_pp = vexBytes[1] & 0x03;  /* pp [1:0] */
        }
    } else {
        /* 从legacy数组解析前缀类型 / Parse prefix type from legacy array */
        for (int i = 0; i < prefixCount && i < 4; i++) {
            disasm_u8 b = legacy[i];
            if (b == 0x66) { prefix_type = 1; }
            else if (b == 0xF2) { prefix_type = 2; }
            else if (b == 0xF3) { prefix_type = 3; }
            else if (b >= 0x40 && b <= 0x4F) { prefix_type = 4; prefix_rex = b; }
        }
        
        /* 如果legacy数组中没有REX前缀，检查hasRex/rex参数 */
        if (prefix_type != 4 && hasRex) {
            prefix_type = 4;
            prefix_rex = rex;
        }
    }

    /* 生成查找键：前缀类型 + 前缀值 + 操作码 + ModRM的reg字段 + VEX字段 */
    disasm_u8 modrm_reg = hasModRM ? (modRM & 0x38) : 0;  /* 提取reg字段 [5:3] */
    disasm_u64 key = precomputed_generate_key_from_parsed(prefix_type, prefix_rex, opcode, modrm_reg, vex_mmmmm, vex_w, vex_pp);
    
    /* 调试输出 / Debug output */
    if (opcode == 0xCC && g_lookups < 5) {
        PRECOMP_DBG_PRINT("DEBUG Lookup: opcode=0x%02X, prefix_type=%d, prefix_rex=0x%02X, modrm_reg=0x%02X, key=0x%016llX",
                opcode, prefix_type, prefix_rex, modrm_reg, (unsigned long long)key);
    }

    /* 使用桶+二叉树查找 / Bucket + BST lookup */
    const disasm_inst_cache_entry_t* entry = bucket_bst_lookup(key);
    if (entry) {
        fill_inst_from_cache(inst, entry, raw_bytes);
        g_hits++;
        return 1;
    }

    /* 未命中 - 记录调试信息 / Miss - record debug info */
    g_misses++;
    if (g_debug_miss_count < MAX_DEBUG_MISSES) {
        g_debug_miss_keys[g_debug_miss_count] = key;
        g_debug_miss_len[g_debug_miss_count] = length;
        for (int i = 0; i < 16 && i < length; i++) {
            g_debug_miss_bytes[g_debug_miss_count][i] = raw_bytes[i];
        }
        g_debug_miss_count++;
        
        /* 额外调试：打印桶信息 / Extra debug: print bucket info */
        disasm_u8 bucket_opcode = (disasm_u8)((key >> 40) & 0xFF);
        const char* init_status = g_initialized ? "initialized" : "NOT initialized";
        PRECOMP_DBG_PRINT("DEBUG Miss[%d]: key=0x%016llX, %s, bucket[%d].count=%d",
                g_debug_miss_count - 1,
                (unsigned long long)key,
                init_status,
                bucket_opcode,
                g_buckets[bucket_opcode].count);
    }

    return 0;
}

int precomputed_lookup_find(
    const disasm_u8* raw_bytes,
    disasm_u8 max_len,
    disasm_inst_t* inst
) {
    /* 这个函数现在不使用，直接返回0 / This function not used, return 0 */
    (void)raw_bytes;
    (void)max_len;
    (void)inst;
    return 0;
}

void precomputed_lookup_get_stats(
    disasm_u64* out_lookups,
    disasm_u64* out_hits,
    double* out_hit_rate
) {
    if (out_lookups) *out_lookups = g_lookups;
    if (out_hits) *out_hits = g_hits;
    if (out_hit_rate) {
        *out_hit_rate = (g_lookups > 0) ? ((double)g_hits / (double)g_lookups * 100.0) : 0.0;
    }
}

void precomputed_lookup_reset_stats(void) {
    g_lookups = 0;
    g_hits = 0;
    g_misses = 0;
    g_debug_miss_count = 0;
}

int precomputed_lookup_is_initialized(void) {
    return g_initialized;
}

/* 打印未命中的调试信息 / Print debug info for misses */
void precomputed_lookup_print_debug_misses(void) {
    printf("\n[Debug: First %d missed lookups]\n", g_debug_miss_count);
    for (int i = 0; i < g_debug_miss_count; i++) {
        printf("  Miss[%d] key=0x%016llX, len=%d, bytes=", 
               i, (unsigned long long)g_debug_miss_keys[i], g_debug_miss_len[i]);
        for (int j = 0; j < g_debug_miss_len[i] && j < 16; j++) {
            printf("%02X ", g_debug_miss_bytes[i][j]);
        }
        printf("\n");
    }
}

/* 使用已解析的值生成key / Generate key using parsed values */
disasm_u64 precomputed_generate_key_from_parsed(
    disasm_u8 prefix_type,
    disasm_u8 prefix_rex,
    disasm_u8 opcode,
    disasm_u8 modrm_reg,
    disasm_u8 vex_mmmmm,
    disasm_u8 vex_w,
    disasm_u8 vex_pp
) {
    /* 生成key: 
     * 前缀类型(8) + 前缀值(8) + 操作码(8) + ModRM reg(8) + 
     * VEX m-mmmm(5) + VEX W(1) + VEX pp(2) + 保留(24)
     * Generate key: 
     * prefix_type(8) + prefix_rex(8) + opcode(8) + modrm_reg(8) +
     * VEX m-mmmm(5) + VEX W(1) + VEX pp(2) + reserved(24)
     */
    disasm_u64 key = 0;
    key |= ((disasm_u64)prefix_type << 56);
    key |= ((disasm_u64)prefix_rex << 48);
    key |= ((disasm_u64)opcode << 40);
    key |= ((disasm_u64)modrm_reg << 32);
    /* VEX 字段打包到 bit[31:24] / Pack VEX fields into bit[31:24] */
    key |= ((disasm_u64)(vex_mmmmm & 0x1F) << 27);  /* m-mmmm [31:27] */
    key |= ((disasm_u64)(vex_w & 0x01) << 26);      /* W [26] */
    key |= ((disasm_u64)(vex_pp & 0x03) << 24);     /* pp [25:24] */
    
    return key;
}
