#pragma once

/*
 * ============================================================================
 * 符号缓存模块 - 链表冲突解决版 / Symbol Cache Module - Linked List Collision Resolution
 * ============================================================================
 *
 * 使用链表解决哈希冲突，确保所有符号都能被缓存
 * Uses linked list to resolve hash collisions, ensuring all symbols can be cached
 *
 * 支持内核模式和用户模式 / Supports both kernel and user mode
 * ============================================================================
 */

/* 检测内核模式 / Detect kernel mode */
#include "DisasmTypes.h"

#if DISASM_IS_KERNEL_MODE
    #define SYMBOL_CACHE_KERNEL_MODE 1
    /* 内核模式 / Kernel mode */
    #include <ntddk.h>
    #include <wdf.h>
#else
    /* 用户模式 / User mode */
    #include <windows.h>
#endif

#include "SymbolParser.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * 常量定义 / Constants
 * ============================================================================ */

#define SYMBOL_CACHE_BUCKET_COUNT 16384     /* 哈希桶数量 / Hash bucket count (power of 2) */
#define SYMBOL_CACHE_BUCKET_MASK (SYMBOL_CACHE_BUCKET_COUNT - 1)
#define SYMBOL_CACHE_MAX_NAME_LEN 128       /* 最大符号名长度 / Max symbol name length */

/* ============================================================================
 * 缓存条目 / Cache Entry
 * ============================================================================ */

typedef struct _symbol_cache_entry {
    ULONG64 address;                    /* 符号地址 / Symbol address */
    char name[SYMBOL_CACHE_MAX_NAME_LEN]; /* 符号名称 / Symbol name */
    ULONG64 displacement;               /* 偏移量 / Displacement */
    struct _symbol_cache_entry* next;   /* 下一个条目 / Next entry in chain */
} symbol_cache_entry_t;

/* ============================================================================
 * 符号缓存表 / Symbol Cache
 * ============================================================================ */

typedef struct _symbol_cache {
    symbol_cache_entry_t* buckets[SYMBOL_CACHE_BUCKET_COUNT];  /* 哈希桶数组 / Hash buckets */
    volatile LONG entry_count;          /* 条目总数 / Total entry count */
    volatile LONG hit_count;            /* 命中次数 / Hit count */
    volatile LONG miss_count;           /* 未命中次数 / Miss count */
    volatile LONG cleanup_lock;         /* 清理锁 / Cleanup lock (0=free, 1=locked) */
#ifdef SYMBOL_PARSER_KERNEL_MODE
    KSPIN_LOCK spin_lock;               /* 内核自旋锁 / Kernel spin lock */
    KIRQL old_irql;                     /* 保存的旧 IRQL / Saved old IRQL */
#else
    CRITICAL_SECTION cs;                /* 临界区保护 / Critical section for protection */
#endif
} symbol_cache_t;

/* ============================================================================
 * 缓存 API / Cache API
 * ============================================================================ */

/* 初始化缓存 / Initialize cache */
void symbol_cache_init(symbol_cache_t* cache);

/* 清理缓存 / Cleanup cache */
void symbol_cache_cleanup(symbol_cache_t* cache);

/* 查找符号 / Lookup symbol (thread-safe) */
/* 返回: TRUE 找到, name_buffer 填充符号名 */
BOOL symbol_cache_lookup(symbol_cache_t* cache,
                          ULONG64 address,
                          char* name_buffer,
                          size_t name_size,
                          ULONG64* displacement);

/* 查找符号指针 / Lookup symbol pointer (thread-safe) */
/* 返回: 符号名字符串指针, 未找到返回NULL */
/* 注意: 返回的指针指向缓存内部存储, 不需要释放 */

const char* symbol_cache_lookup_ptr(symbol_cache_t* cache,
                                     ULONG64 address,
                                     disasm_u8* out_len);

/* 插入符号 / Insert symbol (thread-safe) */
/* 如果地址已存在则更新，否则添加新条目 */
void symbol_cache_insert(symbol_cache_t* cache, 
                          ULONG64 address, 
                          const char* name,
                          ULONG64 displacement);

/* 从导出表加载符号 / Load symbols from export table */
void symbol_cache_load_exports(symbol_cache_t* cache, export_parser_t parser);

#ifndef SYMBOL_PARSER_KERNEL_MODE
/* 从PDB加载符号 - 仅用户模式 / Load symbols from PDB - user mode only */
DWORD symbol_cache_insert_from_pdb(symbol_cache_t* cache, struct _pdb_parser* parser);
#endif

/* 清空缓存 / Clear all entries */
void symbol_cache_clear(symbol_cache_t* cache);

/* 获取统计信息 / Get statistics */
void symbol_cache_stats(symbol_cache_t* cache, 
                         LONG* hit_count, 
                         LONG* miss_count,
                         LONG* entry_count);

/* 兼容旧 API / Compatibility with old API */
void symbol_cache_destroy(symbol_cache_t* cache);
void symbol_cache_get_stats(symbol_cache_t* cache, LONG* hits, LONG* misses);
#ifndef SYMBOL_PARSER_KERNEL_MODE
float symbol_cache_hit_rate(symbol_cache_t* cache);
#endif
void symbol_cache_insert_from_exports(symbol_cache_t* cache, export_parser_t parser);

#ifdef __cplusplus
}
#endif
