#pragma once

/*
 * ============================================================================
 * 交叉引用模块 / Cross-Reference Module
 * ============================================================================
 *
 * 记录代码中的跳转和调用关系
 * Records jump and call relationships in code
 *
 * 支持内核模式和用户模式 / Supports both kernel and user mode
 * ============================================================================
 */

/* 检测内核模式 / Detect kernel mode */
#include "DisasmTypes.h"

#if DISASM_IS_KERNEL_MODE
    #define SYMBOL_PARSER_KERNEL_MODE 1
    /* 内核模式 / Kernel mode */
    #include <ntddk.h>
    #include <wdf.h>
#else
    /* 用户模式 / User mode */
    #include <windows.h>
#endif

#include "Decoder.h"
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

/* 引用类型 / Reference type */
typedef enum {
    XREF_CALL = 0x01,      /* 调用 / Call */
    XREF_JUMP = 0x02,      /* 跳转 / Jump */
    XREF_JCC  = 0x04,      /* 条件跳转 / Conditional jump */
    XREF_DATA = 0x08       /* 数据引用 / Data reference */
} xref_type_t;

/* 交叉引用条目 / Cross-reference entry */
typedef struct xref_entry_s {
    ULONG64 from;              /* 源地址 / Source address */
    ULONG64 to;                /* 目标地址 / Target address */
    xref_type_t type;          /* 引用类型 / Reference type */
    struct xref_entry_s* next; /* 链表下一个 / Next in list */
} xref_entry_t;

/* 目标节点（用于快速查找）/ Target node for fast lookup */
typedef struct xref_target_s {
    ULONG64 address;           /* 目标地址 / Target address */
    DWORD ref_count;           /* 引用计数 / Reference count */
    DWORD type_mask;           /* 引用类型掩码 / Type mask (XREF_CALL|XREF_JUMP|XREF_JCC) */
    void* refs;                /* 引用列表（内部使用 ref_node_t）/ Reference list (internal ref_node_t) */
    struct xref_target_s* next; /* 哈希冲突链表 / Hash collision chain */
} xref_target_t;

/* 交叉引用表 / Cross-reference table */
typedef struct {
    xref_entry_t* entries;      /* 所有条目数组 / All entries array */
    DWORD count;                /* 条目数量 / Entry count */
    DWORD capacity;             /* 数组容量 / Array capacity */
    
    /* 目标地址哈希表（用于快速查找）/ Target address hash table */
    xref_target_t** target_hash;
    DWORD hash_size;
    DWORD target_count;
} xref_table_t;

/* 初始化交叉引用表 / Initialize cross-reference table */
void xref_init(xref_table_t* table);

/* 清理交叉引用表 / Cleanup cross-reference table */
void xref_cleanup(xref_table_t* table);

/* 添加交叉引用 / Add cross-reference */
void xref_add(xref_table_t* table, ULONG64 from, ULONG64 to, xref_type_t type);

/* 分析指令并记录交叉引用 / Analyze instruction and record cross-reference */
void xref_analyze_inst(xref_table_t* table, const disasm_inst_t* inst, ULONG64 address);

/* 快速检查地址是否是跳转目标 / Fast check if address is a jump target */
bool xref_is_target(xref_table_t* table, ULONG64 address);

/* 快速获取目标信息（O(1) 时间复杂度）/ Fast get target info (O(1) complexity) */
bool xref_get_target_info_fast(xref_table_t* table, ULONG64 address, 
                                DWORD* ref_count, DWORD* type_mask);

/* 查找目标地址的所有引用 / Find all references to target address */
DWORD xref_find_to(xref_table_t* table, ULONG64 to, xref_entry_t* out_entries, DWORD max_entries);

/* 查找源地址的所有引用 / Find all references from source address */
DWORD xref_find_from(xref_table_t* table, ULONG64 from, xref_entry_t* out_entries, DWORD max_entries);

/* 获取地址的引用数量 / Get reference count for address */
DWORD xref_get_ref_count(xref_table_t* table, ULONG64 address);

/* 获取地址作为跳转目标的数量 / Get count of references to address as jump target */
DWORD xref_get_incoming_count(xref_table_t* table, ULONG64 address);

/* 获取地址作为跳转目标的引用类型 / Get reference types to address */
bool xref_get_target_types(xref_table_t* table, ULONG64 address, bool* has_call, bool* has_jump, bool* has_jcc);

/* 生成交叉引用报告 / Generate cross-reference report */
/* 注意: 内核模式下此函数不可用 / Note: Not available in kernel mode */
#ifndef SYMBOL_PARSER_KERNEL_MODE
void xref_generate_report(xref_table_t* table, FILE* output);
const char* xref_type_string(xref_type_t type);
#endif

#ifdef __cplusplus
}
#endif
