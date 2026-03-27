/*
 * ============================================================================
 * 交叉引用模块实现 / Cross-Reference Module Implementation
 * ============================================================================
 * 支持内核模式和用户模式 / Supports both kernel and user mode
 */

/* 检测内核模式 / Detect kernel mode */
#include "DisasmTypes.h"

#if DISASM_IS_KERNEL_MODE
    /* 内核模式 / Kernel mode */
    #include <ntddk.h>
    #include <wdf.h>
    /* 内核模式内存分配 / Kernel mode memory allocation */
    #define xref_malloc(size) ExAllocatePool2(POOL_FLAG_NON_PAGED, (size), 'rfxX')
    #define xref_calloc(num, size) ExAllocatePool2(POOL_FLAG_NON_PAGED, (num) * (size), 'rfxX')
    #define xref_free(ptr) ExFreePool((ptr))
    #define xref_realloc(ptr, size) NULL  /* 内核模式不支持 realloc / Kernel mode doesn't support realloc */
    #define xref_memset(dest, val, size) memset((dest), (val), (size))
    #define xref_memcpy(dest, src, size) memcpy((dest), (src), (size))
#else
    /* 用户模式标准库 / User mode standard library */
    #include <stdio.h>
    #include <stdlib.h>
    #include <string.h>
    #define xref_malloc(size) malloc((size))
    #define xref_calloc(num, size) calloc((num), (size))
    #define xref_free(ptr) free((ptr))
    #define xref_realloc(ptr, size) realloc((ptr), (size))
    #define xref_memset(dest, val, size) memset((dest), (val), (size))
    #define xref_memcpy(dest, src, size) memcpy((dest), (src), (size))
#endif

#include "XRef.h"

#define INITIAL_CAPACITY 1024
#define HASH_TABLE_SIZE  256

/* 简单哈希函数 / Simple hash function */
static inline ULONG xref_hash_address(ULONG64 address) {
    return (ULONG)(address & 0xFF);
}

/* ============================================================================
 * 公共 API 实现 / Public API Implementation
 * ============================================================================ */

void xref_init(xref_table_t* table) {
    if (!table) return;

    xref_memset(table, 0, sizeof(xref_table_t));
    table->capacity = INITIAL_CAPACITY;
    table->entries = (xref_entry_t*)xref_calloc(table->capacity, sizeof(xref_entry_t));
    if (!table->entries) return;

    table->hash_size = HASH_TABLE_SIZE;
    table->target_hash = (xref_target_t**)xref_calloc(table->hash_size, sizeof(xref_target_t*));
    if (!table->target_hash) {
        xref_free(table->entries);
        table->entries = NULL;
        table->capacity = 0;
    }
}

void xref_cleanup(xref_table_t* table) {
    if (!table) return;

    if (table->entries) {
        xref_free(table->entries);
        table->entries = NULL;
    }

    if (table->target_hash) {
        for (DWORD i = 0; i < table->hash_size; i++) {
            xref_target_t* target = table->target_hash[i];
            while (target) {
                xref_target_t* next = target->next;
                if (target->refs) {
                    xref_free(target->refs);
                }
                xref_free(target);
                target = next;
            }
        }
        xref_free(table->target_hash);
        table->target_hash = NULL;
    }

    xref_memset(table, 0, sizeof(xref_table_t));
}

void xref_add(xref_table_t* table, ULONG64 from, ULONG64 to, xref_type_t type) {
    if (!table || !table->entries) return;

    /* 检查容量并扩容 / Check capacity and resize */
    if (table->count >= table->capacity) {
        DWORD new_capacity = table->capacity * 2;
        xref_entry_t* new_entries = (xref_entry_t*)xref_realloc(table->entries, new_capacity * sizeof(xref_entry_t));
        if (!new_entries) return;
        table->entries = new_entries;
        table->capacity = new_capacity;
    }

    /* 添加条目 / Add entry */
    xref_entry_t* entry = &table->entries[table->count++];
    entry->from = from;
    entry->to = to;
    entry->type = type;
    entry->next = NULL;

    /* 更新目标哈希表 / Update target hash table */
    ULONG hash = xref_hash_address(to);
    xref_target_t* target = table->target_hash[hash];
    xref_target_t* prev = NULL;

    /* 查找现有目标 / Find existing target */
    while (target) {
        if (target->address == to) {
            target->ref_count++;
            target->type_mask |= type;
            return;
        }
        prev = target;
        target = target->next;
    }

    /* 创建新目标 / Create new target */
    target = (xref_target_t*)xref_malloc(sizeof(xref_target_t));
    if (!target) return;

    target->address = to;
    target->ref_count = 1;
    target->type_mask = type;
    target->refs = NULL;
    target->next = NULL;

    if (prev) {
        prev->next = target;
    } else {
        table->target_hash[hash] = target;
    }

    table->target_count++;
}

void xref_analyze_inst(xref_table_t* table, const disasm_inst_t* inst, ULONG64 address) {
    if (!table || !inst) return;

    /* 使用 inst->attributes 判断指令类型 / Use inst->attributes to check instruction type */
    xref_type_t type = 0;
    
    /* 检查是否是调用指令 / Check if it's a call instruction */
    if (inst->attributes & DISASM_ATTR_CALL) {
        type = XREF_CALL;
    }
    /* 检查是否是跳转指令 / Check if it's a branch/jump instruction */
    else if (inst->attributes & DISASM_ATTR_BRANCH) {
        /* 区分条件跳转和无条件跳转 */
        /* 对于 x86，可以通过 opcode 判断：
         * - 0xE9 (JMP near), 0xEB (JMP short) = 无条件跳转
         * - 0x70-0x7F, 0x0F 0x80-0x8F = 条件跳转
         * - 0xE0-0xE3 (LOOP/LOOPcc/JRCXZ) = 条件跳转
         */
        if (inst->opcode == 0xE9 || inst->opcode == 0xEB) {
            type = XREF_JUMP;
        } else if (inst->opcode >= 0xE0 && inst->opcode <= 0xE3) {
            /* LOOP, LOOPcc, JRCXZ are conditional jumps */
            type = XREF_JCC;
        } else {
            type = XREF_JCC;
        }
    }
    /* 返回指令不需要添加交叉引用（没有目标地址） */
    else if (inst->attributes & DISASM_ATTR_RET) {
        return;
    }
    
    /* 如果不是跳转或调用指令，直接返回 */
    if (type == 0) return;
    
    /* 计算目标地址 / Calculate target address */
    ULONG64 target = 0;
    disasm_s64 rel_offset = 0;
    disasm_bool found_rel = DISASM_FALSE;
    
    /* 查找相对偏移操作数 / Find relative offset operand */
    for (disasm_u8 i = 0; i < inst->operandCount; i++) {
        if (inst->operands[i].type == DISASM_OP_REL) {
            rel_offset = inst->operands[i].rel.offset;
            found_rel = DISASM_TRUE;
            break;
        }
    }
    
    /* 如果没有找到相对操作数，检查内存操作数（RIP相对寻址） */
    /* For FF /2 CALL [rip+disp] and FF /4 JMP [rip+disp] */
    if (!found_rel && inst->operandCount > 0) {
        const disasm_operand_t* op = &inst->operands[0];
        if (op->type == DISASM_OP_MEM && op->mem.base == DISASM_REG_NONE) {
            /* RIP相对寻址：目标 = 当前地址 + 指令长度 + 位移 */
            /* RIP-relative addressing: target = current + length + displacement */
            rel_offset = op->mem.disp;
            found_rel = DISASM_TRUE;
        }
    }
    
    /* 如果还是没有找到，使用 displacement 字段（备选） */
    if (!found_rel && inst->displacement != 0) {
        rel_offset = inst->displacement;
    }
    
    /* 相对跳转：目标 = 当前地址 + 指令长度 + 相对偏移 */
    target = address + inst->length + rel_offset;
    
    /* 验证目标地址不等于当前地址（避免错误添加） */
    if (target != address) {
        /* 添加交叉引用 */
        xref_add(table, address, target, type);
    }
}

bool xref_is_target(xref_table_t* table, ULONG64 address) {
    if (!table || !table->target_hash) return false;

    ULONG hash = xref_hash_address(address);
    xref_target_t* target = table->target_hash[hash];

    while (target) {
        if (target->address == address) {
            return true;
        }
        target = target->next;
    }

    return false;
}

bool xref_get_target_info_fast(xref_table_t* table, ULONG64 address, 
                                DWORD* ref_count, DWORD* type_mask) {
    if (!table || !table->target_hash) return false;

    ULONG hash = xref_hash_address(address);
    xref_target_t* target = table->target_hash[hash];

    while (target) {
        if (target->address == address) {
            if (ref_count) *ref_count = target->ref_count;
            if (type_mask) *type_mask = target->type_mask;
            return true;
        }
        target = target->next;
    }

    return false;
}

DWORD xref_find_to(xref_table_t* table, ULONG64 to, xref_entry_t* out_entries, DWORD max_entries) {
    if (!table || !table->entries || !out_entries || max_entries == 0) return 0;

    DWORD count = 0;
    for (DWORD i = 0; i < table->count && count < max_entries; i++) {
        xref_entry_t* entry = &table->entries[i];
        if (entry->to == to) {
            out_entries[count++] = *entry;
        }
    }

    return count;
}

DWORD xref_find_from(xref_table_t* table, ULONG64 from, xref_entry_t* out_entries, DWORD max_entries) {
    if (!table || !table->entries || !out_entries || max_entries == 0) return 0;

    DWORD count = 0;
    for (DWORD i = 0; i < table->count && count < max_entries; i++) {
        xref_entry_t* entry = &table->entries[i];
        if (entry->from == from) {
            out_entries[count++] = *entry;
        }
    }

    return count;
}

DWORD xref_get_ref_count(xref_table_t* table, ULONG64 address) {
    if (!table || !table->target_hash) return 0;

    ULONG hash = xref_hash_address(address);
    xref_target_t* target = table->target_hash[hash];

    while (target) {
        if (target->address == address) {
            return target->ref_count;
        }
        target = target->next;
    }

    return 0;
}

DWORD xref_get_incoming_count(xref_table_t* table, ULONG64 address) {
    return xref_get_ref_count(table, address);
}

bool xref_get_target_types(xref_table_t* table, ULONG64 address, bool* has_call, bool* has_jump, bool* has_jcc) {
    if (!table || !table->target_hash) return false;

    ULONG hash = xref_hash_address(address);
    xref_target_t* target = table->target_hash[hash];

    while (target) {
        if (target->address == address) {
            if (has_call) *has_call = (target->type_mask & XREF_CALL) != 0;
            if (has_jump) *has_jump = (target->type_mask & XREF_JUMP) != 0;
            if (has_jcc) *has_jcc = (target->type_mask & XREF_JCC) != 0;
            return true;
        }
        target = target->next;
    }

    return false;
}

#ifndef SYMBOL_PARSER_KERNEL_MODE
void xref_generate_report(xref_table_t* table, FILE* output) {
    if (!table || !table->entries || !output) return;

    fprintf(output, "Cross-Reference Report\n");
    fprintf(output, "========================\n");
    fprintf(output, "Total entries: %u\n", table->count);
    fprintf(output, "Total targets: %u\n", table->target_count);
    fprintf(output, "\n");

    for (DWORD i = 0; i < table->count; i++) {
        xref_entry_t* entry = &table->entries[i];
        const char* type_str = xref_type_string(entry->type);
        fprintf(output, "0x%llX -> 0x%llX (%s)\n", entry->from, entry->to, type_str);
    }
}

const char* xref_type_string(xref_type_t type) {
    switch (type) {
        case XREF_CALL: return "CALL";
        case XREF_JUMP: return "JUMP";
        case XREF_JCC:  return "JCC";
        case XREF_DATA: return "DATA";
        default:        return "UNKNOWN";
    }
}
#endif

/* ============================================================================
 * 分析辅助函数 / Analysis Helper Functions
 * ============================================================================ */

bool xref_is_call(xref_type_t type) {
    return (type & XREF_CALL) != 0;
}

bool xref_is_jump(xref_type_t type) {
    return (type & XREF_JUMP) != 0;
}

bool xref_is_jcc(xref_type_t type) {
    return (type & XREF_JCC) != 0;
}
