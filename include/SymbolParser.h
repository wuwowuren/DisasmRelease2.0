#pragma once

/*
 * ============================================================================
 * 符号解析模块 / Symbol Parser Module
 * ============================================================================
 *
 * 提供 PDB 文件解析和 PE 模块导出表解析功能
 * 支持用户模式和内核模式
 *
 * Provides PDB file parsing and PE module export table parsing
 * Supports both user-mode and kernel-mode
 *
 * ============================================================================
 */

/* 检测内核模式 / Detect kernel mode */
#include "DisasmTypes.h"

#if DISASM_IS_KERNEL_MODE
    #define SYMBOL_PARSER_KERNEL_MODE 1
#endif

#ifdef SYMBOL_PARSER_KERNEL_MODE
    /* 内核模式头文件 / Kernel mode headers */
    #include <ntddk.h>
    #include <wdf.h>
    #include <ntimage.h>  /* PE 结构定义 / PE structure definitions */
    
    /* 内核模式类型映射 / Kernel mode type mapping */
    #define BOOL BOOLEAN
    /* TRUE/FALSE 已在 ntdef.h 中定义 / TRUE/FALSE already defined in ntdef.h */
    #ifndef TRUE
        #define TRUE TRUE
    #endif
    #ifndef FALSE
        #define FALSE FALSE
    #endif
    #define DWORD ULONG
    #define WORD USHORT
    #define BYTE UCHAR
    #define CHAR char
    #define WCHAR wchar_t
    #define PVOID void*
    #define HANDLE PVOID
    #define HMODULE PVOID
    #define MAX_PATH 260
    #define INVALID_HANDLE_VALUE ((HANDLE)(LONG_PTR)-1)
    
    /* 内核模式字符串函数 / Kernel mode string functions
     * 使用 ntstrsafe.h 提供的安全字符串函数
     */
    #include <ntstrsafe.h>
    #define memcpy(dest, src, count) RtlCopyMemory((dest), (src), (count))
    #define memset(dest, val, count) RtlFillMemory((dest), (count), (val))
    #define strlen(s) RtlStringCchLengthA((s), MAX_PATH, NULL)
    static inline int symbol_stricmp(const char* s1, const char* s2) {
        while (*s1 && *s2) {
            char c1 = (*s1 >= 'A' && *s1 <= 'Z') ? (*s1 + 32) : *s1;
            char c2 = (*s2 >= 'A' && *s2 <= 'Z') ? (*s2 + 32) : *s2;
            if (c1 != c2) return c1 - c2;
            s1++;
            s2++;
        }
        return *s1 - *s2;
    }
    #define _stricmp(s1, s2) symbol_stricmp((s1), (s2))
    
    /* 内核模式内存分配 / Kernel mode memory allocation */
    //#define malloc(size) ExAllocatePool2(POOL_FLAG_NON_PAGED, (size), 'mboS')
    //#define calloc(num, size) ExAllocatePool2(POOL_FLAG_NON_PAGED | POOL_FLAG_ZERO_ALLOCATION, (num) * (size), 'mboS')
   // #define free(ptr) ExFreePool((ptr))
    
    /* 内核模式临界区 / Kernel mode spin lock */
    typedef KSPIN_LOCK CRITICAL_SECTION;
    #define InitializeCriticalSection(cs) KeInitializeSpinLock((cs))
    #define EnterCriticalSection(cs) KeAcquireSpinLock((cs), &g_oldIrql)
    #define LeaveCriticalSection(cs) KeReleaseSpinLock((cs), g_oldIrql)
    #define DeleteCriticalSection(cs) ((void)0)
    static KIRQL g_oldIrql;
    
    /* 内核模式文件 I/O / Kernel mode file I/O */
    typedef struct _FILE_HANDLE {
        HANDLE FileHandle;
    } FILE_HANDLE, *PFILE_HANDLE;
    
#else
    /* 用户模式头文件 / User mode headers */
    #include <windows.h>
    #include <winnt.h>
    #include <dbghelp.h>
    #include <stdio.h>
    #include <stdlib.h>
    #include <string.h>
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * 类型定义 / Type Definitions
 * ============================================================================ */

/* 符号信息结构 / Symbol information structure */
typedef struct _symbol_info_t {
    char name[256];           /* 符号名称 / Symbol name */
    ULONG64 address;          /* 符号地址 / Symbol address */
    ULONG size;               /* 符号大小 / Symbol size */
    ULONG tag;                /* 符号类型标签 / Symbol type tag */
    struct _symbol_info_t* next; /* 链表下一个 / Next in list */
} symbol_info_t;

/* 导出函数信息结构 / Export function information structure */
typedef struct _export_info_t {
    char name[256];           /* 导出函数名称 / Export function name */
    DWORD ordinal;            /* 导出序号 / Export ordinal */
    ULONG64 address;          /* 导出地址 / Export address */
    ULONG64 rva;              /* 相对虚拟地址 / Relative virtual address */
    struct _export_info_t* next; /* 链表下一个 / Next in list */
} export_info_t;

/* 模块信息结构 / Module information structure */
typedef struct _module_info_t {
    char name[256];           /* 模块名称 / Module name */
    char path[MAX_PATH];      /* 模块路径 / Module path */
    ULONG64 base;             /* 基地址 / Base address */
    DWORD size;               /* 模块大小 / Module size */
} module_info_t;

/* ============================================================================
 * PDB 解析 API / PDB Parsing API (仅用户模式 / User mode only)
 * ============================================================================ */

#ifndef SYMBOL_PARSER_KERNEL_MODE

/* PDB 解析器句柄 / PDB parser handle */
typedef struct _pdb_parser* pdb_parser_t;

/*
 * 初始化 PDB 解析器
 * Initialize PDB parser
 */
pdb_parser_t pdb_parser_init(const char* pdb_path, const char* executable_path);

/*
 * 从模块加载 PDB
 * Load PDB from module
 */
pdb_parser_t pdb_parser_load_from_module(const char* module_path, const char* symbol_path);

/*
 * 根据 GUID 和 Age 查找 PDB
 * Find PDB by GUID and Age
 */
BOOL symbol_find_pdb_by_guid(const char* guid, DWORD age, const char* symbol_path, char* pdb_path, size_t pdb_path_size);

/*
 * 根据 PDB 名称、GUID 和 Age 查找 PDB
 * Find PDB by name, GUID and Age
 */
BOOL symbol_find_pdb_by_name_and_guid(const char* pdb_name, const char* guid, const char* symbol_path, char* pdb_path, size_t pdb_path_size);

/*
 * 计算文件的 MD5
 * Calculate file MD5
 */
BOOL symbol_calculate_md5(const char* file_path, char* md5_buffer, size_t md5_buffer_size);

/*
 * 根据 MD5 在符号服务器查找 PDB
 * Find PDB by MD5 in symbol server
 */
BOOL symbol_find_pdb_by_md5(const char* md5, const char* symbol_path, char* pdb_path, size_t pdb_path_size);

/*
 * 从 PE 文件提取 PDB GUID 和 Age
 * Extract PDB GUID and Age from PE file
 */
BOOL symbol_get_pdb_info_from_pe(const char* module_path, char* guid, size_t guid_size, DWORD* age, char* pdb_name, size_t pdb_name_size);

/*
 * 关闭 PDB 解析器
 * Close PDB parser
 */
void pdb_parser_close(pdb_parser_t parser);

/*
 * 获取符号数量
 * Get symbol count
 */
DWORD pdb_parser_get_symbol_count(pdb_parser_t parser);

/*
 * 查找符号
 * Find symbol by address
 */
symbol_info_t* pdb_parser_find_symbol(pdb_parser_t parser, ULONG64 address, ULONG64* displacement);

/*
 * 查找符号（按名称）
 * Find symbol by name
 */
symbol_info_t* pdb_parser_find_symbol_by_name(pdb_parser_t parser, const char* name);

/*
 * 枚举所有符号
 * Enumerate all symbols
 */
typedef BOOL (*symbol_enum_callback_t)(symbol_info_t* symbol, void* user_data);
void pdb_parser_enum_symbols(pdb_parser_t parser, symbol_enum_callback_t callback, void* user_data);

/*
 * 获取模块信息
 * Get module information
 */
BOOL pdb_parser_get_module_info(pdb_parser_t parser, module_info_t* info);

/*
 * 获取源文件行号信息
 * Get source file line information
 */
BOOL pdb_parser_get_line_info(pdb_parser_t parser, ULONG64 address, 
                               char* file_name, DWORD file_name_size, 
                               DWORD* line_number);

#endif /* !SYMBOL_PARSER_KERNEL_MODE */

/* ============================================================================
 * 导出表解析 API / Export Table Parsing API (用户模式和内核模式都支持)
 * Export table parsing supported in both user and kernel mode
 * ============================================================================ */

/* 导出解析器句柄 / Export parser handle */
typedef struct _export_parser* export_parser_t;

#ifndef SYMBOL_PARSER_KERNEL_MODE
/*
 * 初始化导出表解析器（文件路径）- 仅用户模式
 * Initialize export table parser from file path - user mode only
 */
export_parser_t export_parser_init(const char* module_path);

/*
 * 从内存初始化导出表解析器 - 仅用户模式
 * Initialize export table parser from memory - user mode only
 */
export_parser_t export_parser_init_from_memory(HMODULE module_base);

/*
 * 从内存初始化导出表解析器（指定基地址）- 仅用户模式
 * Initialize export table parser from memory with custom base - user mode only
 */
export_parser_t export_parser_init_from_memory_ex(HMODULE module_base, ULONG64 preferred_base);

#else
/* 内核模式专用函数 / Kernel mode specific functions */

/*
 * 从内存映射初始化导出表解析器 - 内核模式
 * Initialize export table parser from mapped memory - kernel mode
 */
export_parser_t export_parser_init_from_mapped_memory(
    _In_ PVOID MappedBase,
    _In_ ULONG64 ImageBase
);

/*
 * 从内核驱动对象加载导出表 - 内核模式
 * Load export table from kernel driver object - kernel mode
 */
export_parser_t export_parser_init_from_driver(
    _In_ PDRIVER_OBJECT DriverObject
);

/*
 * 从模块基地址加载导出表 - 内核模式
 * Load export table from module base address - kernel mode
 */
export_parser_t export_parser_init_from_module_base(
    _In_ ULONG64 ModuleBase
);

#endif /* SYMBOL_PARSER_KERNEL_MODE */

/*
 * 关闭导出表解析器
 * Close export table parser
 */
void export_parser_close(export_parser_t parser);

/*
 * 获取导出函数数量
 * Get export function count
 */
DWORD export_parser_get_count(export_parser_t parser);

/*
 * 查找导出函数
 * Find export by name
 */
export_info_t* export_parser_find_by_name(export_parser_t parser, const char* name);

/*
 * 查找导出函数（按序号）
 * Find export by ordinal
 */
export_info_t* export_parser_find_by_ordinal(export_parser_t parser, DWORD ordinal);

/*
 * 查找导出函数（按地址）
 * Find export by address
 */
export_info_t* export_parser_find_by_address(export_parser_t parser, ULONG64 address);

/*
 * 枚举所有导出
 * Enumerate all exports
 */
typedef BOOL (*export_enum_callback_t)(export_info_t* export_info, void* user_data);
void export_parser_enum_exports(export_parser_t parser, export_enum_callback_t callback, void* user_data);

/*
 * 获取模块基地址
 * Get module base address
 */
ULONG64 export_parser_get_base(export_parser_t parser);

/* ============================================================================
 * 综合符号解析 API / Unified Symbol Resolution API
 * ============================================================================ */

/* 符号解析器类型 / Symbol resolver type */
typedef enum _symbol_resolver_type {
    RESOLVER_TYPE_NONE = 0,
#ifndef SYMBOL_PARSER_KERNEL_MODE
    RESOLVER_TYPE_PDB,      /* PDB 符号 / PDB symbols (用户模式 only) */
#endif
    RESOLVER_TYPE_EXPORT,   /* 导出表 / Export table */
    RESOLVER_TYPE_BOTH      /* 两者都使用 / Both (用户模式下) */
} symbol_resolver_type_t;

/* 统一符号解析器句柄 / Unified symbol resolver handle */
typedef struct _symbol_resolver* symbol_resolver_t;

#ifndef SYMBOL_PARSER_KERNEL_MODE
/*
 * 创建符号解析器 - 用户模式
 * Create symbol resolver - user mode
 */
symbol_resolver_t symbol_resolver_create(const char* module_path, 
                                          symbol_resolver_type_t type,
                                          const char* symbol_search_path);
#else
/*
 * 创建符号解析器 - 内核模式（仅支持导出表）
 * Create symbol resolver - kernel mode (export table only)
 */
symbol_resolver_t symbol_resolver_create_kernel(
    _In_ ULONG64 ModuleBase,
    _In_opt_ PCWSTR ModulePath
);
#endif

/*
 * 销毁符号解析器
 * Destroy symbol resolver
 */
void symbol_resolver_destroy(symbol_resolver_t resolver);

/*
 * 解析地址到符号
 * Resolve address to symbol
 */
BOOL symbol_resolver_resolve_address(symbol_resolver_t resolver, 
                                      ULONG64 address,
                                      char* name_buffer, 
                                      size_t name_size,
                                      ULONG64* displacement);

/*
 * 解析名称到地址
 * Resolve name to address
 */
BOOL symbol_resolver_resolve_name(symbol_resolver_t resolver,
                                   const char* name,
                                   ULONG64* address);

/*
 * 获取符号源类型
 * Get symbol source type
 */
symbol_resolver_type_t symbol_resolver_get_source(symbol_resolver_t resolver, ULONG64 address);

/* ============================================================================
 * 工具函数 / Utility Functions
 * ============================================================================ */

/*
 * 格式化符号字符串
 * Format symbol string
 */
void symbol_format(const char* name, ULONG64 displacement, char* buffer, size_t size);

#ifndef SYMBOL_PARSER_KERNEL_MODE
/*
 * 解码符号名（去除修饰）- 仅用户模式（需要 DbgHelp）
 * Undecorate symbol name - user mode only (requires DbgHelp)
 */
BOOL symbol_undecorate(const char* decorated, char* undecorated, size_t size);

/*
 * 检查文件是否存在 - 仅用户模式
 * Check if file exists - user mode only
 */
BOOL symbol_file_exists(const char* path);

/*
 * 获取系统目录中的模块路径 - 仅用户模式
 * Get module path in system directory - user mode only
 */
BOOL symbol_get_system_module_path(const char* module_name, char* buffer, size_t size);

#endif /* !SYMBOL_PARSER_KERNEL_MODE */

#ifdef __cplusplus
}
#endif
