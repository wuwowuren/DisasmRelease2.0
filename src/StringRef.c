/*
 * ============================================================================
 * 字符串引用检测模块实现 / String Reference Detection Module Implementation
 * ============================================================================
 * 支持内核模式和用户模式 / Supports both kernel and user mode
 */

/* 检测内核模式 / Detect kernel mode */
#include "DisasmTypes.h"

#if DISASM_IS_KERNEL_MODE
    #define SYMBOL_PARSER_KERNEL_MODE 1
#endif

#include "StringRef.h"

#ifdef SYMBOL_PARSER_KERNEL_MODE
    #include <ntimage.h>  /* PE 结构定义 / PE structure definitions */
    #include <ntstrsafe.h>  /* 安全字符串函数 / Safe string functions */
    /* 内核模式内存分配 / Kernel mode memory allocation */
    #define strref_malloc(size) ExAllocatePool2(POOL_FLAG_NON_PAGED, (size), 'frtS')
    #define strref_calloc(num, size) ExAllocatePool2(POOL_FLAG_NON_PAGED, (num) * (size), 'frtS')
    #define strref_free(ptr) ExFreePool((ptr))
    #define strref_realloc(ptr, size) NULL  /* 内核模式不支持 realloc */
    #define strref_memcpy(dest, src, size) RtlCopyMemory((dest), (src), (size))
    /* 使用 ntstrsafe.h 提供的安全字符串函数 */
    #define strref_strncpy(dest, destsz, src) RtlStringCbCopyA((dest), (destsz), (src))
#else
    /* 用户模式标准库 / User mode standard library */
    #include <stdio.h>
    #include <stdlib.h>
    #include <string.h>
    #define strref_malloc(size) malloc((size))
    #define strref_calloc(num, size) calloc((num), (size))
    #define strref_free(ptr) free((ptr))
    #define strref_realloc(ptr, size) realloc((ptr), (size))
    #define strref_memcpy(dest, src, size) memcpy((dest), (src), (size))
    #define strref_strncpy(dest, destsz, src) strncpy_s((dest), (destsz), (src), _TRUNCATE)
#endif

#define INITIAL_CAPACITY 1024
#define MIN_STRING_LENGTH 4

/* 检查是否为可打印 ASCII / Check if printable ASCII */
static inline bool is_printable(char c) {
    return (c >= 0x20 && c <= 0x7E) || c == '\0';
}

/* 检查是否为有效的字符串字节 / Check if valid string byte */
static inline bool is_valid_string_byte(unsigned char c, bool allowExtended) {
    if (c >= 0x20 && c <= 0x7E) return true;  /* 可打印 ASCII */
    if (c == '\0') return true;               /* 空字符 */
    if (c == '\n' || c == '\r' || c == '\t') return true;  /* 换行制表 */
    if (allowExtended && c >= 0x80) return true;  /* 扩展 ASCII */
    return false;
}

/* 读取 PE 文件到内存 - 仅用户模式 / Read PE file to memory - user mode only */
#ifndef SYMBOL_PARSER_KERNEL_MODE
static stringref_byte_p read_pe_file(const char* file_path, stringref_size_t* out_size) {
    HANDLE hFile = CreateFileA(file_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hFile == INVALID_HANDLE_VALUE) {
        return NULL;
    }
    
    DWORD fileSize = GetFileSize(hFile, NULL);
    if (fileSize == INVALID_FILE_SIZE || fileSize == 0) {
        CloseHandle(hFile);
        return NULL;
    }
    
    stringref_byte_p data = (stringref_byte_p)strref_malloc(fileSize);
    if (!data) {
        CloseHandle(hFile);
        return NULL;
    }
    
    DWORD bytesRead;
    if (!ReadFile(hFile, data, fileSize, &bytesRead, NULL) || bytesRead != fileSize) {
        strref_free(data);
        CloseHandle(hFile);
        return NULL;
    }
    
    CloseHandle(hFile);
    *out_size = fileSize;
    return data;
}
#endif

/* 获取 PE 文件的 ImageBase / Get PE file ImageBase */
static ULONG64 get_image_base(stringref_byte_p pe_data) {
    PIMAGE_DOS_HEADER dosHeader = (PIMAGE_DOS_HEADER)pe_data;
    if (dosHeader->e_magic != IMAGE_DOS_SIGNATURE) {
        return 0;
    }
    
    PIMAGE_NT_HEADERS ntHeaders = (PIMAGE_NT_HEADERS)(pe_data + dosHeader->e_lfanew);
    if (ntHeaders->Signature != IMAGE_NT_SIGNATURE) {
        return 0;
    }
    
    return ntHeaders->OptionalHeader.ImageBase;
}

/* 添加字符串引用 / Add string reference */
static void add_string_ref(string_ref_table_t* table, ULONG64 addr, const char* content, bool isUnicode) {
    if (!table || !content) return;
    
    /* 扩容检查 / Check capacity */
    if (table->count >= table->capacity) {
        stringref_count_t new_capacity = table->capacity * 2;
#ifdef SYMBOL_PARSER_KERNEL_MODE
        /* 内核模式: 分配新内存并复制 / Kernel mode: allocate new memory and copy */
        string_ref_t* new_refs = (string_ref_t*)strref_malloc(new_capacity * sizeof(string_ref_t));
        if (!new_refs) return;
        strref_memcpy(new_refs, table->refs, table->count * sizeof(string_ref_t));
        strref_free(table->refs);
#else
        string_ref_t* new_refs = (string_ref_t*)strref_realloc(table->refs, new_capacity * sizeof(string_ref_t));
        if (!new_refs) return;
#endif
        table->refs = new_refs;
        table->capacity = new_capacity;
    }
    
    /* 添加新引用 / Add new reference */
    string_ref_t* ref = &table->refs[table->count++];
    ref->address = addr;
    strref_strncpy(ref->content, sizeof(ref->content), content);
    ref->isUnicode = isUnicode;
}

/* 扫描 ASCII 字符串 / Scan ASCII strings */
static void scan_ascii_strings(string_ref_table_t* table, stringref_byte_p data, stringref_size_t size, ULONG64 image_base) {
    stringref_size_t i = 0;
    while (i < size - MIN_STRING_LENGTH) {
        /* 寻找字符串开始 / Find string start */
        if (is_valid_string_byte(data[i], false)) {
            stringref_size_t start = i;
            stringref_size_t len = 0;
            
            /* 计算字符串长度 / Calculate string length */
            while (i < size && is_valid_string_byte(data[i], false) && len < 255) {
                len++;
                i++;
            }
            
            /* 检查是否为有效字符串 / Check if valid string */
            if (len >= MIN_STRING_LENGTH) {
                char buffer[256];
                stringref_size_t copy_len = len > 255 ? 255 : len;
                strref_memcpy(buffer, data + start, copy_len);
                buffer[copy_len] = '\0';
                
                /* 计算虚拟地址 / Calculate virtual address */
                ULONG64 va = image_base + start;
                add_string_ref(table, va, buffer, false);
            }
        } else {
            i++;
        }
    }
}

/* 扫描 Unicode 字符串 / Scan Unicode strings */
static void scan_unicode_strings(string_ref_table_t* table, stringref_byte_p data, stringref_size_t size, ULONG64 image_base) {
    stringref_size_t i = 0;
    while (i < size - MIN_STRING_LENGTH * 2) {
        /* 检查是否为 Unicode 字符串模式 / Check for Unicode string pattern */
        //bool is_unicode = true;
        stringref_size_t len = 0;
        
        while (i + len * 2 + 1 < size && len < 255) {
            unsigned char c1 = data[i + len * 2];
            unsigned char c2 = data[i + len * 2 + 1];
            
            /* 检查是否为 ASCII 字符的 Unicode 表示 / Check for ASCII in Unicode */
            if (c2 == 0 && is_valid_string_byte(c1, false)) {
                len++;
            } else {
                break;
            }
        }
        
        /* 检查是否为有效 Unicode 字符串 / Check if valid Unicode string */
        if (len >= MIN_STRING_LENGTH) {
            char buffer[256];
            for (stringref_size_t j = 0; j < len && j < 255; j++) {
                buffer[j] = (char)data[i + j * 2];
            }
            buffer[len > 255 ? 255 : len] = '\0';
            
            ULONG64 va = image_base + i;
            add_string_ref(table, va, buffer, true);
            i += len * 2;
        } else {
            i++;
        }
    }
}

/* ============================================================================
 * 公共 API 实现 / Public API Implementation
 * ============================================================================ */

void string_ref_init(string_ref_table_t* table) {
    if (!table) return;
    
    table->refs = (string_ref_t*)strref_calloc(INITIAL_CAPACITY, sizeof(string_ref_t));
    table->count = 0;
    table->capacity = INITIAL_CAPACITY;
}

void string_ref_cleanup(string_ref_table_t* table) {
    if (!table) return;
    
    if (table->refs) {
        strref_free(table->refs);
        table->refs = NULL;
    }
    table->count = 0;
    table->capacity = 0;
}

/* 扫描内存中的字符串 - 内核模式 / Scan strings in memory - kernel mode */
#ifdef SYMBOL_PARSER_KERNEL_MODE
void string_ref_scan_memory(string_ref_table_t* table, stringref_byte_p data, stringref_size_t size, ULONG64 image_base) {
    if (!table || !data || size == 0) return;
    
    /* 扫描 ASCII 字符串 / Scan ASCII strings */
    scan_ascii_strings(table, data, size, image_base);
    
    /* 扫描 Unicode 字符串 / Scan Unicode strings */
    scan_unicode_strings(table, data, size, image_base);
}
#else
/* 扫描 PE 文件中的字符串 - 用户模式 / Scan strings in PE file - user mode */
void string_ref_scan_pe(string_ref_table_t* table, const char* pe_file) {
    if (!table || !pe_file) return;
    
    stringref_size_t file_size = 0;
    stringref_byte_p data = read_pe_file(pe_file, &file_size);
    if (!data) {
        printf("[WARN] Failed to read PE file for string scanning: %s\n", pe_file);
        return;
    }
    
    ULONG64 image_base = get_image_base(data);
    if (image_base == 0) {
        printf("[WARN] Invalid PE file: %s\n", pe_file);
        strref_free(data);
        return;
    }
    
    printf("[INFO] Scanning for strings in: %s\n", pe_file);
    printf("[INFO] ImageBase: 0x%llX, Size: 0x%X\n", image_base, (unsigned int)file_size);
    
    /* 扫描 ASCII 字符串 / Scan ASCII strings */
    scan_ascii_strings(table, data, file_size, image_base);
    printf("[INFO] Found %lu string references\n", (unsigned long)table->count);
    
    /* 扫描 Unicode 字符串 / Scan Unicode strings */
    stringref_count_t ascii_count = table->count;
    scan_unicode_strings(table, data, file_size, image_base);
    printf("[INFO] Found %lu Unicode string references\n", (unsigned long)(table->count - ascii_count));
    
    strref_free(data);
}
#endif

const char* string_ref_find(string_ref_table_t* table, ULONG64 address, bool* isUnicode) {
    if (!table || !table->refs) return NULL;
    
    for (stringref_count_t i = 0; i < table->count; i++) {
        if (table->refs[i].address == address) {
            if (isUnicode) *isUnicode = table->refs[i].isUnicode;
            return table->refs[i].content;
        }
    }
    return NULL;
}

bool string_ref_contains(string_ref_table_t* table, ULONG64 address) {
    if (!table || !table->refs) return false;
    
    for (stringref_count_t i = 0; i < table->count; i++) {
        if (table->refs[i].address == address) {
            return true;
        }
    }
    return false;
}
