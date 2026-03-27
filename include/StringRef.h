#pragma once

/*
 * ============================================================================
 * 字符串引用检测模块 / String Reference Detection Module
 * ============================================================================
 *
 * 检测 RIP-relative 寻址中的字符串引用
 * Detects string references in RIP-relative addressing
 *
 * 支持内核模式和用户模式 / Supports both kernel and user mode
 * ============================================================================
 */

#include <stdbool.h>

/* 检测内核模式 / Detect kernel mode */
#include "DisasmTypes.h"

#if DISASM_IS_KERNEL_MODE
    #define SYMBOL_PARSER_KERNEL_MODE 1
    /* 内核模式 / Kernel mode */
    #include <ntddk.h>
    #include <wdf.h>
    /* 类型别名 / Type aliases */
    typedef ULONG stringref_count_t;
    typedef UCHAR* stringref_byte_p;
    typedef ULONG stringref_size_t;
#else
    /* 用户模式 / User mode */
    #include <windows.h>
    typedef DWORD stringref_count_t;
    typedef BYTE* stringref_byte_p;
    typedef DWORD stringref_size_t;
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* 字符串引用信息 / String reference info */
typedef struct {
    ULONG64 address;        /* 字符串地址 / String address */
    char content[256];      /* 字符串内容 / String content */
    bool isUnicode;         /* 是否为 Unicode / Is Unicode */
} string_ref_t;

/* 字符串引用表 / String reference table */
typedef struct {
    string_ref_t* refs;     /* 引用数组 / Reference array */
    stringref_count_t count;            /* 引用数量 / Reference count */
    stringref_count_t capacity;         /* 数组容量 / Array capacity */
} string_ref_table_t;

/* 初始化字符串引用表 / Initialize string reference table */
void string_ref_init(string_ref_table_t* table);

/* 清理字符串引用表 / Cleanup string reference table */
void string_ref_cleanup(string_ref_table_t* table);

/* 扫描 PE 文件中的字符串 / Scan strings in PE file */
/* 注意: 内核模式下需要传入内存缓冲区 / Note: Kernel mode requires memory buffer */
#ifdef SYMBOL_PARSER_KERNEL_MODE
void string_ref_scan_memory(string_ref_table_t* table, stringref_byte_p data, stringref_size_t size, ULONG64 image_base);
#else
void string_ref_scan_pe(string_ref_table_t* table, const char* pe_file);
#endif

/* 查找地址对应的字符串 / Find string at address */
const char* string_ref_find(string_ref_table_t* table, ULONG64 address, bool* isUnicode);

/* 检查地址是否在字符串范围内 / Check if address points to string */
bool string_ref_contains(string_ref_table_t* table, ULONG64 address);

#ifdef __cplusplus
}
#endif
