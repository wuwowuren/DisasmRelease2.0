/*
 * ============================================================================
 * 符号解析模块实现 / Symbol Parser Module Implementation
 * ============================================================================
 *
 * 支持用户模式和内核模式
 * Supports both user-mode and kernel-mode
 */

/* 检测内核模式 / Detect kernel mode */
#include "DisasmTypes.h"

#if DISASM_IS_KERNEL_MODE
    #define SYMBOL_PARSER_KERNEL_MODE 1
#endif

#include "SymbolParser.h"

#ifdef SYMBOL_PARSER_KERNEL_MODE
    #include <ntimage.h>  /* PE 结构定义 / PE structure definitions */
#else
    #include <stdarg.h>  /* for va_list */
#endif

/* 用户模式特定头文件 / User mode specific headers */
#ifndef SYMBOL_PARSER_KERNEL_MODE
#include <shlwapi.h>
#include <wincrypt.h>
#include <dbghelp.h>

#pragma comment(lib, "dbghelp.lib")
#pragma comment(lib, "shlwapi.lib")
#pragma comment(lib, "advapi32.lib")  /* for CryptAPI */
#endif

/* ============================================================================
 * 内存分配宏 / Memory allocation macros
 * ============================================================================ */

#ifdef SYMBOL_PARSER_KERNEL_MODE
    #define symbol_malloc(size) ExAllocatePool2(POOL_FLAG_NON_PAGED, (size), 'mbyS')
    #define symbol_calloc(num, size) ExAllocatePool2(POOL_FLAG_NON_PAGED, (num) * (size), 'mbyS')
    #define symbol_free(ptr) ExFreePool((ptr))
    /* 使用 ntstrsafe.h 提供的安全字符串函数 */
    #define symbol_strncpy(dest, destsz, src) RtlStringCbCopyA((dest), (destsz), (src))
    #define symbol_snprintf(dest, destsz, fmt, ...) RtlStringCbPrintfA((dest), (destsz), (fmt), ##__VA_ARGS__)
#else
    #define symbol_malloc(size) malloc((size))
    #define symbol_calloc(num, size) calloc((num), (size))
    #define symbol_free(ptr) free((ptr))
    #define symbol_strncpy(dest, destsz, src) strncpy_s((dest), (destsz), (src), _TRUNCATE)
    #define symbol_snprintf(dest, destsz, fmt, ...) snprintf((dest), (destsz), (fmt), ##__VA_ARGS__)
#endif

/* ============================================================================
 * PDB 解析器内部结构 / PDB Parser Internal Structure
 * 仅用户模式 / User mode only
 * ============================================================================ */

#ifndef SYMBOL_PARSER_KERNEL_MODE

typedef struct _pdb_parser {
    HANDLE process;
    ULONG64 base;
    char pdb_path[MAX_PATH];
    char exe_path[MAX_PATH];
    BOOL initialized;
    symbol_info_t* symbol_cache;
    DWORD symbol_count;
} pdb_parser_internal_t;

#endif /* !SYMBOL_PARSER_KERNEL_MODE */

/* ============================================================================
 * 导出解析器内部结构 / Export Parser Internal Structure
 * 用户模式和内核模式都支持 / Supported in both user and kernel mode
 * ============================================================================ */

typedef struct _export_parser {
    BYTE* file_data;
    size_t file_size;
    HMODULE hModule;
    BOOL is_memory_mapped;
    
    PIMAGE_DOS_HEADER dos_header;
    PIMAGE_NT_HEADERS nt_headers;
    PIMAGE_EXPORT_DIRECTORY export_dir;
    DWORD* export_table;
    DWORD* name_table;
    WORD* ordinal_table;
    
    ULONG64 base_address;
    DWORD export_count;
    export_info_t* export_cache;
} export_parser_internal_t;

/* ============================================================================
 * 统一解析器内部结构 / Unified Resolver Internal Structure
 * ============================================================================ */

typedef struct _symbol_resolver {
#ifndef SYMBOL_PARSER_KERNEL_MODE
    pdb_parser_t pdb;           /* 仅用户模式 / User mode only */
#endif
    export_parser_t export;
    symbol_resolver_type_t type;
    char module_path[MAX_PATH];
} symbol_resolver_internal_t;

/* ============================================================================
 * 静态 DbgHelp 初始化标志 / Static DbgHelp initialization flag
 * 仅用户模式 / User mode only
 * ============================================================================ */

#ifndef SYMBOL_PARSER_KERNEL_MODE

static BOOL g_dbghelp_initialized = FALSE;
static CRITICAL_SECTION g_dbghelp_cs;
static BOOL g_cs_initialized = FALSE;

/* ============================================================================
 * PDB 解析器实现 / PDB Parser Implementation
 * ============================================================================ */

BOOL symbol_init_dbghelp(void) {
    if (g_dbghelp_initialized) {
        return TRUE;
    }
    
    if (!g_cs_initialized) {
        InitializeCriticalSection(&g_dbghelp_cs);
        g_cs_initialized = TRUE;
    }
    
    EnterCriticalSection(&g_dbghelp_cs);
    
    if (!g_dbghelp_initialized) {
        /* 设置 DbgHelp 选项
         * SYMOPT_UNDNAME - 显示未修饰的符号名
         * SYMOPT_LOAD_LINES - 加载行号信息
         * SYMOPT_LOAD_ANYTHING - 加载所有符号
         * SYMOPT_INCLUDE_32BIT_MODULES - 包含32位模块
         */
        SymSetOptions(SYMOPT_UNDNAME | SYMOPT_LOAD_LINES | SYMOPT_LOAD_ANYTHING | SYMOPT_INCLUDE_32BIT_MODULES);
        
        if (SymInitialize(GetCurrentProcess(), NULL, FALSE)) {
            g_dbghelp_initialized = TRUE;
        }
    }
    
    LeaveCriticalSection(&g_dbghelp_cs);
    
    return g_dbghelp_initialized;
}

void symbol_cleanup_dbghelp(void) {
    if (g_dbghelp_initialized) {
        EnterCriticalSection(&g_dbghelp_cs);
        
        if (g_dbghelp_initialized) {
            SymCleanup(GetCurrentProcess());
            g_dbghelp_initialized = FALSE;
        }
        
        LeaveCriticalSection(&g_dbghelp_cs);
    }
    
    if (g_cs_initialized) {
        DeleteCriticalSection(&g_dbghelp_cs);
        g_cs_initialized = FALSE;
    }
}

pdb_parser_t pdb_parser_init(const char* pdb_path, const char* executable_path) {
    if (!symbol_init_dbghelp()) {
        return NULL;
    }
    
    pdb_parser_internal_t* parser = (pdb_parser_internal_t*)calloc(1, sizeof(pdb_parser_internal_t));
    if (!parser) {
        return NULL;
    }
    
    parser->process = GetCurrentProcess();
    strncpy_s(parser->pdb_path, MAX_PATH, pdb_path, _TRUNCATE);
    if (executable_path) {
        strncpy_s(parser->exe_path, MAX_PATH, executable_path, _TRUNCATE);
    }
    
    /* 加载模块符号 / Load module symbols */
    DWORD64 base = SymLoadModuleEx(parser->process, NULL, 
                                   executable_path ? executable_path : pdb_path,
                                   NULL, 0, 0, NULL, 0);
    
    if (base == 0) {
        symbol_free(parser);
        return NULL;
    }
    
    parser->base = base;
    parser->initialized = TRUE;
    
    /* 强制加载模块的符号 / Force load module symbols */
    SymLoadModule64(parser->process, NULL, executable_path, NULL, base, 0);
    
    /* 检查是否加载了 PDB / Check if PDB was loaded */
    IMAGEHLP_MODULE64 mod_info = {0};
    mod_info.SizeOfStruct = sizeof(IMAGEHLP_MODULE64);
    if (SymGetModuleInfo64(parser->process, base, &mod_info)) {
        printf("[DEBUG] Module loaded: %s\n", mod_info.ImageName);
        printf("[DEBUG] PDB path: %s\n", mod_info.LoadedPdbName);
        printf("[DEBUG] Symbol type: %d (11=SymPdb, 2=SymExport, 4=SymDeferred)\n", mod_info.SymType);
    }
    
    return (pdb_parser_t)parser;
}

pdb_parser_t pdb_parser_load_from_module(const char* module_path, const char* symbol_path) {
    /* 先初始化 DbgHelp / Initialize DbgHelp first */
    if (!symbol_init_dbghelp()) {
        return NULL;
    }
    
    /* 设置符号搜索路径 / Set symbol search path */
    char search_path[MAX_PATH * 2] = {0};
    if (symbol_path) {
        /* 直接使用本地路径 / Use local path directly */
        snprintf(search_path, sizeof(search_path), "%s", symbol_path);
    } else {
        /* 默认符号路径 / Default symbol path */
        char temp_path[MAX_PATH];
        GetTempPathA(MAX_PATH, temp_path);
        snprintf(search_path, sizeof(search_path), "SRV*%s*http://msdl.microsoft.com/download/symbols", temp_path);
    }
    
    SymSetSearchPath(GetCurrentProcess(), search_path);
    
    return pdb_parser_init(module_path, module_path);
}

void pdb_parser_close(pdb_parser_t parser) {
    if (!parser) return;
    
    pdb_parser_internal_t* p = (pdb_parser_internal_t*)parser;
    
    if (p->initialized && p->base != 0) {
        SymUnloadModule64(p->process, p->base);
    }
    
    /* 释放符号缓存 / Free symbol cache */
    symbol_info_t* sym = p->symbol_cache;
    while (sym) {
        symbol_info_t* next = sym->next;
        symbol_free(sym);
        sym = next;
    }
    
    symbol_free(p);
}

DWORD pdb_parser_get_symbol_count(pdb_parser_t parser) {
    if (!parser) return 0;
    
    pdb_parser_internal_t* p = (pdb_parser_internal_t*)parser;
    return p->symbol_count;
}

symbol_info_t* pdb_parser_find_symbol(pdb_parser_t parser, ULONG64 address, ULONG64* displacement) {
    if (!parser) return NULL;
    
    pdb_parser_internal_t* p = (pdb_parser_internal_t*)parser;
    
    char buffer[sizeof(SYMBOL_INFO) + MAX_SYM_NAME];
    PSYMBOL_INFO sym_info = (PSYMBOL_INFO)buffer;
    sym_info->SizeOfStruct = sizeof(SYMBOL_INFO);
    sym_info->MaxNameLen = MAX_SYM_NAME;
    
    ULONG64 disp = 0;
    if (SymFromAddr(p->process, address, &disp, sym_info)) {
        if (displacement) {
            *displacement = disp;
        }
        
        symbol_info_t* result = (symbol_info_t*)calloc(1, sizeof(symbol_info_t));
        if (result) {
            strncpy_s(result->name, sizeof(result->name), sym_info->Name, _TRUNCATE);
            result->address = sym_info->Address;
            result->size = sym_info->Size;
            result->tag = sym_info->Tag;
        }
        
        return result;
    }
    
    return NULL;
}

symbol_info_t* pdb_parser_find_symbol_by_name(pdb_parser_t parser, const char* name) {
    if (!parser || !name) return NULL;
    
    pdb_parser_internal_t* p = (pdb_parser_internal_t*)parser;
    
    char buffer[sizeof(SYMBOL_INFO) + MAX_SYM_NAME];
    PSYMBOL_INFO sym_info = (PSYMBOL_INFO)buffer;
    sym_info->SizeOfStruct = sizeof(SYMBOL_INFO);
    sym_info->MaxNameLen = MAX_SYM_NAME;
    
    if (SymFromName(p->process, (char*)name, sym_info)) {
        symbol_info_t* result = (symbol_info_t*)calloc(1, sizeof(symbol_info_t));
        if (result) {
            strncpy_s(result->name, sizeof(result->name), sym_info->Name, _TRUNCATE);
            result->address = sym_info->Address;
            result->size = sym_info->Size;
            result->tag = sym_info->Tag;
        }
        
        return result;
    }
    
    return NULL;
}

/* 枚举回调包装结构 / Enum callback wrapper structure */
typedef struct {
    symbol_enum_callback_t callback;
    void* user_data;
    DWORD count;  /* 计数器用于调试 / Counter for debugging */
} enum_callback_wrapper_t;

static BOOL CALLBACK EnumSymbolsCallback(PSYMBOL_INFO pSymInfo, ULONG SymbolSize, PVOID UserContext) {
    enum_callback_wrapper_t* wrapper = (enum_callback_wrapper_t*)UserContext;
    
    /* 只处理函数和公共符号 / Only process function and public symbols */
    /* SymTagFunction = 5, SymTagPublicSymbol = 10 */
    if (pSymInfo->Tag != 5 && pSymInfo->Tag != 10) {
        return TRUE; /* 继续枚举 / Continue enumeration */
    }
    
    /* 打印前10个符号用于调试 / Print first 10 symbols for debugging */
    wrapper->count++;
    if (wrapper->count <= 10) {
        printf("[DEBUG] PDB Symbol %lu: %s at 0x%llX (tag=%u)\n", 
               wrapper->count, pSymInfo->Name, pSymInfo->Address, pSymInfo->Tag);
    }
    
    symbol_info_t symbol = {0};
    strncpy_s(symbol.name, sizeof(symbol.name), pSymInfo->Name, _TRUNCATE);
    symbol.address = pSymInfo->Address;
    symbol.size = pSymInfo->Size;
    symbol.tag = pSymInfo->Tag;
    
    return wrapper->callback(&symbol, wrapper->user_data);
}

void pdb_parser_enum_symbols(pdb_parser_t parser, symbol_enum_callback_t callback, void* user_data) {
    if (!parser || !callback) return;
    
    pdb_parser_internal_t* p = (pdb_parser_internal_t*)parser;
    
    enum_callback_wrapper_t wrapper = { callback, user_data, 0 };
    
    /* 使用 SymEnumSymbolsEx 枚举所有符号，包括私有符号
     * SYMENUM_OPTIONS_DEFAULT = 0x00000001 - 枚举所有符号
     */
    BOOL result = SymEnumSymbolsEx(p->process, p->base, NULL, EnumSymbolsCallback, (PVOID)&wrapper, 0);
    
    if (!result) {
        DWORD error = GetLastError();
        printf("[WARN] SymEnumSymbolsEx failed with error: %lu\n", error);
    }
}

BOOL pdb_parser_get_module_info(pdb_parser_t parser, module_info_t* info) {
    if (!parser || !info) return FALSE;
    
    pdb_parser_internal_t* p = (pdb_parser_internal_t*)parser;
    
    IMAGEHLP_MODULE64 module_info = {0};
    module_info.SizeOfStruct = sizeof(IMAGEHLP_MODULE64);
    
    if (SymGetModuleInfo64(p->process, p->base, &module_info)) {
        strncpy_s(info->name, sizeof(info->name), module_info.ModuleName, _TRUNCATE);
        strncpy_s(info->path, sizeof(info->path), module_info.ImageName, _TRUNCATE);
        info->base = module_info.BaseOfImage;
        info->size = module_info.ImageSize;
        return TRUE;
    }
    
    return FALSE;
}

BOOL pdb_parser_get_line_info(pdb_parser_t parser, ULONG64 address, 
                               char* file_name, DWORD file_name_size, 
                               DWORD* line_number) {
    if (!parser) return FALSE;
    
    pdb_parser_internal_t* p = (pdb_parser_internal_t*)parser;
    
    IMAGEHLP_LINE64 line = {0};
    line.SizeOfStruct = sizeof(IMAGEHLP_LINE64);
    
    DWORD displacement = 0;
    if (SymGetLineFromAddr64(p->process, address, &displacement, &line)) {
        if (file_name && file_name_size > 0) {
            strncpy_s(file_name, file_name_size, line.FileName, _TRUNCATE);
        }
        if (line_number) {
            *line_number = line.LineNumber;
        }
        return TRUE;
    }
    
    return FALSE;
}

#endif /* !SYMBOL_PARSER_KERNEL_MODE */

/* ============================================================================
 * 导出表解析器实现 / Export Parser Implementation
 * 用户模式和内核模式都支持 / Supported in both user and kernel mode
 * ============================================================================ */

#ifndef SYMBOL_PARSER_KERNEL_MODE

/* 用户模式文件读取 / User mode file reading */
static BYTE* read_file_to_buffer(const char* path, size_t* size) {
    FILE* fp;
    if (fopen_s(&fp, path, "rb") != 0 || !fp) {
        return NULL;
    }
    
    fseek(fp, 0, SEEK_END);
    *size = ftell(fp);
    fseek(fp, 0, SEEK_SET);
    
    BYTE* buffer = (BYTE*)malloc(*size);
    if (!buffer) {
        fclose(fp);
        return NULL;
    }
    
    if (fread(buffer, 1, *size, fp) != *size) {
        symbol_free(buffer);
        fclose(fp);
        return NULL;
    }
    
    fclose(fp);
    return buffer;
}

#else

/* 内核模式文件读取 / Kernel mode file reading */
static BYTE* read_file_to_buffer(const char* path, size_t* size) {
    UNICODE_STRING uniPath;
    OBJECT_ATTRIBUTES objAttr;
    IO_STATUS_BLOCK ioStatus;
    HANDLE hFile = NULL;
    BYTE* buffer = NULL;
    
    /* 转换路径为 NT 路径 / Convert path to NT path */
    //WCHAR widePath[MAX_PATH];
    ANSI_STRING ansiPath;
    RtlInitAnsiString(&ansiPath, path);
    RtlAnsiStringToUnicodeString(&uniPath, &ansiPath, TRUE);
    
    InitializeObjectAttributes(&objAttr, &uniPath, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
    
    /* 打开文件 / Open file */
    NTSTATUS status = ZwCreateFile(&hFile, GENERIC_READ, &objAttr, &ioStatus, NULL, 
                                    FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, FILE_OPEN, 
                                    FILE_NON_DIRECTORY_FILE, NULL, 0);
    
    RtlFreeUnicodeString(&uniPath);
    
    if (!NT_SUCCESS(status)) {
        return NULL;
    }
    
    /* 获取文件大小 / Get file size */
    FILE_STANDARD_INFORMATION fileInfo;
    status = ZwQueryInformationFile(hFile, &ioStatus, &fileInfo, sizeof(fileInfo), FileStandardInformation);
    if (!NT_SUCCESS(status)) {
        ZwClose(hFile);
        return NULL;
    }
    
    *size = (size_t)fileInfo.EndOfFile.QuadPart;
    
    /* 分配内存 / Allocate memory */
    buffer = (BYTE*)ExAllocatePool2(POOL_FLAG_NON_PAGED, *size, 'mboS');
    if (!buffer) {
        ZwClose(hFile);
        return NULL;
    }
    
    /* 读取文件 / Read file */
    status = ZwReadFile(hFile, NULL, NULL, NULL, &ioStatus, buffer, (ULONG)*size, NULL, NULL);
    ZwClose(hFile);
    
    if (!NT_SUCCESS(status)) {
        ExFreePool(buffer);
        return NULL;
    }
    
    return buffer;
}

#endif /* SYMBOL_PARSER_KERNEL_MODE */

export_parser_t export_parser_init(const char* module_path) {
    export_parser_internal_t* parser = (export_parser_internal_t*)symbol_calloc(1, sizeof(export_parser_internal_t));
    if (!parser) {
        return NULL;
    }

    parser->file_data = read_file_to_buffer(module_path, &parser->file_size);
    if (!parser->file_data) {
        symbol_free(parser);
        return NULL;
    }

    parser->is_memory_mapped = FALSE;

    /* 解析 PE 头 / Parse PE headers */
    parser->dos_header = (PIMAGE_DOS_HEADER)parser->file_data;
    if (parser->dos_header->e_magic != IMAGE_DOS_SIGNATURE) {
        symbol_free(parser->file_data);
        symbol_free(parser);
        return NULL;
    }

    parser->nt_headers = (PIMAGE_NT_HEADERS)(parser->file_data + parser->dos_header->e_lfanew);
    if (parser->nt_headers->Signature != IMAGE_NT_SIGNATURE) {
        symbol_free(parser->file_data);
        symbol_free(parser);
        return NULL;
    }

    parser->base_address = parser->nt_headers->OptionalHeader.ImageBase;

    /* 获取导出目录 / Get export directory */
    DWORD export_rva = parser->nt_headers->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
   // DWORD export_size = parser->nt_headers->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size;

    if (export_rva == 0) {
        /* 无导出表 / No export table */
        symbol_free(parser->file_data);
        symbol_free(parser);
        return NULL;
    }

    /* 将 RVA 转换为文件偏移 / Convert RVA to file offset */
    PIMAGE_SECTION_HEADER sections = IMAGE_FIRST_SECTION(parser->nt_headers);
    DWORD file_offset = 0;

    for (WORD i = 0; i < parser->nt_headers->FileHeader.NumberOfSections; i++) {
        if (export_rva >= sections[i].VirtualAddress &&
            export_rva < sections[i].VirtualAddress + sections[i].Misc.VirtualSize) {
            file_offset = sections[i].PointerToRawData + (export_rva - sections[i].VirtualAddress);
            break;
        }
    }

    if (file_offset == 0) {
        symbol_free(parser->file_data);
        symbol_free(parser);
        return NULL;
    }
    
    parser->export_dir = (PIMAGE_EXPORT_DIRECTORY)(parser->file_data + file_offset);
    parser->export_count = parser->export_dir->NumberOfNames;
    
    /* 获取导出表 / Get export tables */
    DWORD addr_table_rva = parser->export_dir->AddressOfFunctions;
    DWORD name_table_rva = parser->export_dir->AddressOfNames;
    DWORD ord_table_rva = parser->export_dir->AddressOfNameOrdinals;
    
    /* 转换为文件偏移 / Convert to file offsets */
    for (WORD i = 0; i < parser->nt_headers->FileHeader.NumberOfSections; i++) {
        if (addr_table_rva >= sections[i].VirtualAddress && 
            addr_table_rva < sections[i].VirtualAddress + sections[i].Misc.VirtualSize) {
            DWORD offset = sections[i].PointerToRawData + (addr_table_rva - sections[i].VirtualAddress);
            parser->export_table = (DWORD*)(parser->file_data + offset);
        }
        
        if (name_table_rva >= sections[i].VirtualAddress && 
            name_table_rva < sections[i].VirtualAddress + sections[i].Misc.VirtualSize) {
            DWORD offset = sections[i].PointerToRawData + (name_table_rva - sections[i].VirtualAddress);
            parser->name_table = (DWORD*)(parser->file_data + offset);
        }
        
        if (ord_table_rva >= sections[i].VirtualAddress && 
            ord_table_rva < sections[i].VirtualAddress + sections[i].Misc.VirtualSize) {
            DWORD offset = sections[i].PointerToRawData + (ord_table_rva - sections[i].VirtualAddress);
            parser->ordinal_table = (WORD*)(parser->file_data + offset);
        }
    }
    
    return (export_parser_t)parser;
}

export_parser_t export_parser_init_from_memory(HMODULE module_base) {
    export_parser_internal_t* parser = (export_parser_internal_t*)symbol_calloc(1, sizeof(export_parser_internal_t));
    if (!parser) {
        return NULL;
    }

    parser->hModule = module_base;
    parser->is_memory_mapped = TRUE;
    parser->base_address = (ULONG64)module_base;

    /* 解析 PE 头 / Parse PE headers */
    parser->dos_header = (PIMAGE_DOS_HEADER)module_base;
    if (parser->dos_header->e_magic != IMAGE_DOS_SIGNATURE) {
        symbol_free(parser);
        return NULL;
    }

    parser->nt_headers = (PIMAGE_NT_HEADERS)((BYTE*)module_base + parser->dos_header->e_lfanew);
    if (parser->nt_headers->Signature != IMAGE_NT_SIGNATURE) {
        symbol_free(parser);
        return NULL;
    }

    /* 获取导出目录 / Get export directory */
    DWORD export_rva = parser->nt_headers->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;

    if (export_rva == 0) {
        symbol_free(parser);
        return NULL;
    }
    
    parser->export_dir = (PIMAGE_EXPORT_DIRECTORY)((BYTE*)module_base + export_rva);
    parser->export_count = parser->export_dir->NumberOfNames;
    
    /* 获取导出表 / Get export tables */
    parser->export_table = (DWORD*)((BYTE*)module_base + parser->export_dir->AddressOfFunctions);
    parser->name_table = (DWORD*)((BYTE*)module_base + parser->export_dir->AddressOfNames);
    parser->ordinal_table = (WORD*)((BYTE*)module_base + parser->export_dir->AddressOfNameOrdinals);
    
    return (export_parser_t)parser;
}

export_parser_t export_parser_init_from_memory_ex(HMODULE module_base, ULONG64 preferred_base) {
    export_parser_internal_t* parser = (export_parser_internal_t*)symbol_calloc(1, sizeof(export_parser_internal_t));
    if (!parser) {
        return NULL;
    }

    parser->hModule = module_base;
    parser->is_memory_mapped = TRUE;
    /* 使用用户指定的首选基地址 / Use user-specified preferred base address */
    parser->base_address = preferred_base;

    /* 解析 PE 头 / Parse PE headers */
    parser->dos_header = (PIMAGE_DOS_HEADER)module_base;
    if (parser->dos_header->e_magic != IMAGE_DOS_SIGNATURE) {
        symbol_free(parser);
        return NULL;
    }

    parser->nt_headers = (PIMAGE_NT_HEADERS)((BYTE*)module_base + parser->dos_header->e_lfanew);
    if (parser->nt_headers->Signature != IMAGE_NT_SIGNATURE) {
        symbol_free(parser);
        return NULL;
    }

    /* 获取导出目录 / Get export directory */
    DWORD export_rva = parser->nt_headers->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;

    if (export_rva == 0) {
        symbol_free(parser);
        return NULL;
    }
    
    parser->export_dir = (PIMAGE_EXPORT_DIRECTORY)((BYTE*)module_base + export_rva);
    parser->export_count = parser->export_dir->NumberOfNames;
    
    /* 获取导出表 / Get export tables */
    parser->export_table = (DWORD*)((BYTE*)module_base + parser->export_dir->AddressOfFunctions);
    parser->name_table = (DWORD*)((BYTE*)module_base + parser->export_dir->AddressOfNames);
    parser->ordinal_table = (WORD*)((BYTE*)module_base + parser->export_dir->AddressOfNameOrdinals);
    
    return (export_parser_t)parser;
}

#ifdef SYMBOL_PARSER_KERNEL_MODE

/* 内核模式：从内存映射初始化 / Kernel mode: init from mapped memory */
export_parser_t export_parser_init_from_mapped_memory(PVOID MappedBase, ULONG64 ImageBase) {
    export_parser_internal_t* parser = (export_parser_internal_t*)symbol_calloc(1, sizeof(export_parser_internal_t));
    if (!parser) {
        return NULL;
    }

    parser->hModule = MappedBase;
    parser->is_memory_mapped = TRUE;
    parser->base_address = ImageBase;

    /* 解析 PE 头 / Parse PE headers */
    parser->dos_header = (PIMAGE_DOS_HEADER)MappedBase;
    if (parser->dos_header->e_magic != IMAGE_DOS_SIGNATURE) {
        symbol_free(parser);
        return NULL;
    }

    parser->nt_headers = (PIMAGE_NT_HEADERS)((BYTE*)MappedBase + parser->dos_header->e_lfanew);
    if (parser->nt_headers->Signature != IMAGE_NT_SIGNATURE) {
        symbol_free(parser);
        return NULL;
    }

    /* 获取导出目录 / Get export directory */
    DWORD export_rva = parser->nt_headers->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;

    if (export_rva == 0) {
        symbol_free(parser);
        return NULL;
    }
    
    parser->export_dir = (PIMAGE_EXPORT_DIRECTORY)((BYTE*)MappedBase + export_rva);
    parser->export_count = parser->export_dir->NumberOfNames;
    
    /* 获取导出表 / Get export tables */
    parser->export_table = (DWORD*)((BYTE*)MappedBase + parser->export_dir->AddressOfFunctions);
    parser->name_table = (DWORD*)((BYTE*)MappedBase + parser->export_dir->AddressOfNames);
    parser->ordinal_table = (WORD*)((BYTE*)MappedBase + parser->export_dir->AddressOfNameOrdinals);
    
    return (export_parser_t)parser;
}

/* 内核模式：从驱动对象初始化 / Kernel mode: init from driver object */
export_parser_t export_parser_init_from_driver(PDRIVER_OBJECT DriverObject) {
    if (!DriverObject || !DriverObject->DriverStart) {
        return NULL;
    }
    
    return export_parser_init_from_mapped_memory(DriverObject->DriverStart, (ULONG64)DriverObject->DriverStart);
}

/* 内核模式：从模块基地址初始化 / Kernel mode: init from module base */
export_parser_t export_parser_init_from_module_base(ULONG64 ModuleBase) {
    if (!ModuleBase) {
        return NULL;
    }
    
    /* 验证 DOS 头 / Validate DOS header */
    PIMAGE_DOS_HEADER dosHeader = (PIMAGE_DOS_HEADER)ModuleBase;
    if (dosHeader->e_magic != IMAGE_DOS_SIGNATURE) {
        return NULL;
    }
    
    return export_parser_init_from_mapped_memory((PVOID)ModuleBase, ModuleBase);
}

#endif /* SYMBOL_PARSER_KERNEL_MODE */

void export_parser_close(export_parser_t parser) {
    if (!parser) return;

    export_parser_internal_t* p = (export_parser_internal_t*)parser;

    if (!p->is_memory_mapped && p->file_data) {
        symbol_free(p->file_data);
    }

    /* 释放导出缓存 / Free export cache */
    export_info_t* exp = p->export_cache;
    while (exp) {
        export_info_t* next = exp->next;
        symbol_free(exp);
        exp = next;
    }

    symbol_free(p);
}

DWORD export_parser_get_count(export_parser_t parser) {
    if (!parser) return 0;
    
    export_parser_internal_t* p = (export_parser_internal_t*)parser;
    return p->export_count;
}

export_info_t* export_parser_find_by_name(export_parser_t parser, const char* name) {
    if (!parser || !name) return NULL;
    
    export_parser_internal_t* p = (export_parser_internal_t*)parser;
    
    for (DWORD i = 0; i < p->export_dir->NumberOfNames; i++) {
        const char* export_name;
        
        if (p->is_memory_mapped) {
            export_name = (const char*)((BYTE*)p->hModule + p->name_table[i]);
        } else {
            /* 需要转换 RVA 到文件偏移 / Need to convert RVA to file offset */
            PIMAGE_SECTION_HEADER sections = IMAGE_FIRST_SECTION(p->nt_headers);
            DWORD name_rva = p->name_table[i];
            DWORD file_offset = 0;
            
            for (WORD j = 0; j < p->nt_headers->FileHeader.NumberOfSections; j++) {
                if (name_rva >= sections[j].VirtualAddress && 
                    name_rva < sections[j].VirtualAddress + sections[j].Misc.VirtualSize) {
                    file_offset = sections[j].PointerToRawData + (name_rva - sections[j].VirtualAddress);
                    break;
                }
            }
            
            export_name = (const char*)(p->file_data + file_offset);
        }
        
        if (_stricmp(export_name, name) == 0) {
            WORD ordinal = p->ordinal_table[i];
            DWORD func_rva = p->export_table[ordinal];

            export_info_t* result = (export_info_t*)symbol_calloc(1, sizeof(export_info_t));
            if (result) {
                symbol_strncpy(result->name, sizeof(result->name), export_name);
                result->ordinal = ordinal + p->export_dir->Base;
                result->rva = func_rva;
                result->address = p->base_address + func_rva;
            }

            return result;
        }
    }

    return NULL;
}

export_info_t* export_parser_find_by_ordinal(export_parser_t parser, DWORD ordinal) {
    if (!parser) return NULL;

    export_parser_internal_t* p = (export_parser_internal_t*)parser;

    DWORD index = ordinal - p->export_dir->Base;
    if (index >= p->export_dir->NumberOfFunctions) {
        return NULL;
    }

    DWORD func_rva = p->export_table[index];

    export_info_t* result = (export_info_t*)symbol_calloc(1, sizeof(export_info_t));
    if (result) {
        result->ordinal = ordinal;
        result->rva = func_rva;
        result->address = p->base_address + func_rva;
        symbol_snprintf(result->name, sizeof(result->name), "Ordinal_%lu", ordinal);
    }

    return result;
}

export_info_t* export_parser_find_by_address(export_parser_t parser, ULONG64 address) {
    if (!parser) return NULL;
    
    export_parser_internal_t* p = (export_parser_internal_t*)parser;
    
    ULONG64 rva = address - p->base_address;
    
    for (DWORD i = 0; i < p->export_dir->NumberOfFunctions; i++) {
        if (p->export_table[i] == rva) {
            /* 查找对应的名称 / Find corresponding name */
            const char* export_name = NULL;
            
            for (DWORD j = 0; j < p->export_dir->NumberOfNames; j++) {
                if (p->ordinal_table[j] == i) {
                    if (p->is_memory_mapped) {
                        export_name = (const char*)((BYTE*)p->hModule + p->name_table[j]);
                    } else {
                        PIMAGE_SECTION_HEADER sections = IMAGE_FIRST_SECTION(p->nt_headers);
                        DWORD name_rva = p->name_table[j];
                        DWORD file_offset = 0;
                        
                        for (WORD k = 0; k < p->nt_headers->FileHeader.NumberOfSections; k++) {
                            if (name_rva >= sections[k].VirtualAddress && 
                                name_rva < sections[k].VirtualAddress + sections[k].Misc.VirtualSize) {
                                file_offset = sections[k].PointerToRawData + (name_rva - sections[k].VirtualAddress);
                                break;
                            }
                        }
                        
                        export_name = (const char*)(p->file_data + file_offset);
                    }
                    break;
                }
            }
            
            export_info_t* result = (export_info_t*)symbol_calloc(1, sizeof(export_info_t));
            if (result) {
                if (export_name) {
                    symbol_strncpy(result->name, sizeof(result->name), export_name);
                } else {
                    symbol_snprintf(result->name, sizeof(result->name), "Ordinal_%lu", i + p->export_dir->Base);
                }
                result->ordinal = i + p->export_dir->Base;
                result->rva = (DWORD)rva;
                result->address = address;
            }

            return result;
        }
    }

    return NULL;
}

void export_parser_enum_exports(export_parser_t parser, export_enum_callback_t callback, void* user_data) {
    if (!parser || !callback) return;
    
    export_parser_internal_t* p = (export_parser_internal_t*)parser;
    
    for (DWORD i = 0; i < p->export_dir->NumberOfNames; i++) {
        const char* export_name;
        
        if (p->is_memory_mapped) {
            export_name = (const char*)((BYTE*)p->hModule + p->name_table[i]);
        } else {
            PIMAGE_SECTION_HEADER sections = IMAGE_FIRST_SECTION(p->nt_headers);
            DWORD name_rva = p->name_table[i];
            DWORD file_offset = 0;
            
            for (WORD j = 0; j < p->nt_headers->FileHeader.NumberOfSections; j++) {
                if (name_rva >= sections[j].VirtualAddress && 
                    name_rva < sections[j].VirtualAddress + sections[j].Misc.VirtualSize) {
                    file_offset = sections[j].PointerToRawData + (name_rva - sections[j].VirtualAddress);
                    break;
                }
            }
            
            export_name = (const char*)(p->file_data + file_offset);
        }
        
        WORD ordinal = p->ordinal_table[i];
        DWORD func_rva = p->export_table[ordinal];

        export_info_t info = {0};
        symbol_strncpy(info.name, sizeof(info.name), export_name);
        info.ordinal = ordinal + p->export_dir->Base;
        info.rva = func_rva;
        info.address = p->base_address + func_rva;
        
        if (!callback(&info, user_data)) {
            break;
        }
    }
}

ULONG64 export_parser_get_base(export_parser_t parser) {
    if (!parser) return 0;
    
    export_parser_internal_t* p = (export_parser_internal_t*)parser;
    return p->base_address;
}

/* ============================================================================
 * 统一符号解析器实现 / Unified Symbol Resolver Implementation
 * ============================================================================ */

symbol_resolver_t symbol_resolver_create(const char* module_path,
                                          symbol_resolver_type_t type,
                                          const char* symbol_search_path) {
    symbol_resolver_internal_t* resolver = (symbol_resolver_internal_t*)symbol_calloc(1, sizeof(symbol_resolver_internal_t));
    (VOID)symbol_search_path;
    
    if (!resolver) {
        return NULL;
    }

    symbol_strncpy(resolver->module_path, MAX_PATH, module_path);
    resolver->type = type;

#ifndef SYMBOL_PARSER_KERNEL_MODE
    if (type == RESOLVER_TYPE_PDB || type == RESOLVER_TYPE_BOTH) {
        resolver->pdb = pdb_parser_load_from_module(module_path, symbol_search_path);
    }
#endif

    if (type == RESOLVER_TYPE_EXPORT || type == RESOLVER_TYPE_BOTH) {
        resolver->export = export_parser_init(module_path);
    }

#ifndef SYMBOL_PARSER_KERNEL_MODE
    if (type == RESOLVER_TYPE_BOTH && !resolver->pdb && !resolver->export) {
        symbol_free(resolver);
        return NULL;
    }

    if ((type == RESOLVER_TYPE_PDB && !resolver->pdb) ||
        (type == RESOLVER_TYPE_EXPORT && !resolver->export)) {
        symbol_resolver_destroy((symbol_resolver_t)resolver);
        return NULL;
    }
#else
    /* 内核模式：只检查导出表 / Kernel mode: only check export table */
    if (!resolver->export) {
        symbol_resolver_destroy((symbol_resolver_t)resolver);
        return NULL;
    }
#endif

    return (symbol_resolver_t)resolver;
}

#ifdef SYMBOL_PARSER_KERNEL_MODE

/* 内核模式符号解析器创建 / Kernel mode symbol resolver creation */
symbol_resolver_t symbol_resolver_create_kernel(ULONG64 ModuleBase, PCWSTR ModulePath) {
    symbol_resolver_internal_t* resolver = (symbol_resolver_internal_t*)symbol_calloc(1, sizeof(symbol_resolver_internal_t));
    if (!resolver) {
        return NULL;
    }

    resolver->type = RESOLVER_TYPE_EXPORT;

    /* 保存模块路径（转换为 ANSI）/ Save module path (convert to ANSI) */
    if (ModulePath) {
        UNICODE_STRING uniPath;
        ANSI_STRING ansiPath;
        RtlInitUnicodeString(&uniPath, ModulePath);
        RtlUnicodeStringToAnsiString(&ansiPath, &uniPath, TRUE);
        symbol_strncpy(resolver->module_path, MAX_PATH, ansiPath.Buffer);
        RtlFreeAnsiString(&ansiPath);
    } else {
        symbol_snprintf(resolver->module_path, MAX_PATH, "0x%llX", ModuleBase);
    }

    /* 从模块基地址加载导出表 / Load export table from module base */
    resolver->export = export_parser_init_from_module_base(ModuleBase);

    if (!resolver->export) {
        symbol_free(resolver);
        return NULL;
    }

    return (symbol_resolver_t)resolver;
}

#endif /* SYMBOL_PARSER_KERNEL_MODE */

void symbol_resolver_destroy(symbol_resolver_t resolver) {
    if (!resolver) return;

    symbol_resolver_internal_t* r = (symbol_resolver_internal_t*)resolver;

#ifndef SYMBOL_PARSER_KERNEL_MODE
    if (r->pdb) {
        pdb_parser_close(r->pdb);
    }
#endif

    if (r->export) {
        export_parser_close(r->export);
    }

    symbol_free(r);
}

BOOL symbol_resolver_resolve_address(symbol_resolver_t resolver,
                                      ULONG64 address,
                                      char* name_buffer,
                                      size_t name_size,
                                      ULONG64* displacement) {
    if (!resolver || !name_buffer || name_size == 0) return FALSE;

    symbol_resolver_internal_t* r = (symbol_resolver_internal_t*)resolver;

#ifndef SYMBOL_PARSER_KERNEL_MODE
    /* 优先使用 PDB / Prefer PDB first (仅用户模式) */
    if (r->pdb) {
        symbol_info_t* sym = pdb_parser_find_symbol(r->pdb, address, displacement);
        if (sym) {
            symbol_strncpy(name_buffer, name_size, sym->name);
            symbol_free(sym);
            return TRUE;
        }
    }
#endif

    /* 回退到导出表 / Fall back to export table */
    if (r->export) {
        export_info_t* exp = export_parser_find_by_address(r->export, address);
        if (exp) {
            symbol_strncpy(name_buffer, name_size, exp->name);
            if (displacement) {
                *displacement = address - exp->address;
            }
            symbol_free(exp);
            return TRUE;
        }
    }

    return FALSE;
}

BOOL symbol_resolver_resolve_name(symbol_resolver_t resolver,
                                   const char* name,
                                   ULONG64* address) {
    if (!resolver || !name || !address) return FALSE;

    symbol_resolver_internal_t* r = (symbol_resolver_internal_t*)resolver;

#ifndef SYMBOL_PARSER_KERNEL_MODE
    /* 优先使用 PDB / Prefer PDB first (仅用户模式) */
    if (r->pdb) {
        symbol_info_t* sym = pdb_parser_find_symbol_by_name(r->pdb, name);
        if (sym) {
            *address = sym->address;
            symbol_free(sym);
            return TRUE;
        }
    }
#endif

    /* 回退到导出表 / Fall back to export table */
    if (r->export) {
        export_info_t* exp = export_parser_find_by_name(r->export, name);
        if (exp) {
            *address = exp->address;
            symbol_free(exp);
            return TRUE;
        }
    }
    
    return FALSE;
}

symbol_resolver_type_t symbol_resolver_get_source(symbol_resolver_t resolver, ULONG64 address) {
    if (!resolver) return RESOLVER_TYPE_NONE;

    symbol_resolver_internal_t* r = (symbol_resolver_internal_t*)resolver;

#ifndef SYMBOL_PARSER_KERNEL_MODE
    if (r->pdb) {
        symbol_info_t* sym = pdb_parser_find_symbol(r->pdb, address, NULL);
        if (sym) {
            symbol_free(sym);
            return RESOLVER_TYPE_PDB;
        }
    }
#endif

    if (r->export) {
        export_info_t* exp = export_parser_find_by_address(r->export, address);
        if (exp) {
            symbol_free(exp);
            return RESOLVER_TYPE_EXPORT;
        }
    }

    return RESOLVER_TYPE_NONE;
}

/* ============================================================================
 * 工具函数实现 / Utility Functions Implementation
 * ============================================================================ */

void symbol_format(const char* name, ULONG64 displacement, char* buffer, size_t size) {
    if (!name || !buffer || size == 0) return;

    if (displacement > 0) {
        symbol_snprintf(buffer, size, "%s+0x%llX", name, displacement);
    } else {
        symbol_strncpy(buffer, size, name);
    }
}

#ifndef SYMBOL_PARSER_KERNEL_MODE

BOOL symbol_undecorate(const char* decorated, char* undecorated, size_t size) {
    if (!decorated || !undecorated || size == 0) return FALSE;
    
    if (!symbol_init_dbghelp()) {
        return FALSE;
    }
    
    DWORD result = UnDecorateSymbolName(decorated, undecorated, (DWORD)size, 
                                         UNDNAME_COMPLETE);
    
    return (result != 0);
}

BOOL symbol_file_exists(const char* path) {
    if (!path) return FALSE;
    return (GetFileAttributesA(path) != INVALID_FILE_ATTRIBUTES);
}

BOOL symbol_get_system_module_path(const char* module_name, char* buffer, size_t size) {
    if (!module_name || !buffer || size == 0) return FALSE;
    
    char system_dir[MAX_PATH];
    if (GetSystemDirectoryA(system_dir, MAX_PATH) == 0) {
        return FALSE;
    }
    
    snprintf(buffer, size, "%s\\%s", system_dir, module_name);
    
    return symbol_file_exists(buffer);
}

#endif /* !SYMBOL_PARSER_KERNEL_MODE */

/* ============================================================================
 * MD5 和 PDB 查找实现 / MD5 and PDB Lookup Implementation
 * 仅用户模式 / User mode only
 * ============================================================================ */

#ifndef SYMBOL_PARSER_KERNEL_MODE

/*
 * 计算文件的 MD5
 * Calculate file MD5
 */
BOOL symbol_calculate_md5(const char* file_path, char* md5_buffer, size_t md5_buffer_size) {
    if (!file_path || !md5_buffer || md5_buffer_size < 33) {
        return FALSE;
    }
    
    HANDLE hFile = CreateFileA(file_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hFile == INVALID_HANDLE_VALUE) {
        return FALSE;
    }
    
    HCRYPTPROV hProv = 0;
    HCRYPTHASH hHash = 0;
    BOOL result = FALSE;
    
    if (!CryptAcquireContext(&hProv, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT)) {
        CloseHandle(hFile);
        return FALSE;
    }
    
    if (!CryptCreateHash(hProv, CALG_MD5, 0, 0, &hHash)) {
        CryptReleaseContext(hProv, 0);
        CloseHandle(hFile);
        return FALSE;
    }
    
    BYTE buffer[8192];
    DWORD bytesRead;
    while (ReadFile(hFile, buffer, sizeof(buffer), &bytesRead, NULL) && bytesRead > 0) {
        if (!CryptHashData(hHash, buffer, bytesRead, 0)) {
            goto cleanup;
        }
    }
    
    BYTE hash[16];
    DWORD hashLen = sizeof(hash);
    if (CryptGetHashParam(hHash, HP_HASHVAL, hash, &hashLen, 0)) {
        for (int i = 0; i < 16; i++) {
            sprintf_s(md5_buffer + i * 2, md5_buffer_size - i * 2, "%02X", hash[i]);
        }
        result = TRUE;
    }
    
cleanup:
    CryptDestroyHash(hHash);
    CryptReleaseContext(hProv, 0);
    CloseHandle(hFile);
    
    return result;
}

/*
 * 辅助函数：解析符号路径获取本地缓存目录
 * Helper: Parse symbol path to get local cache directory
 */
static BOOL parse_symbol_path(const char* symbol_path, char* local_cache, size_t cache_size) {
    if (!symbol_path || !local_cache || cache_size == 0) {
        return FALSE;
    }
    
    if (strncmp(symbol_path, "srv*", 4) == 0) {
        const char* p = symbol_path + 4;
        const char* next_star = strchr(p, '*');
        if (next_star) {
            size_t len = next_star - p;
            if (len < cache_size) {
                strncpy_s(local_cache, cache_size, p, len);
                return TRUE;
            }
        } else {
            strncpy_s(local_cache, cache_size, p, cache_size - 1);
            return TRUE;
        }
    } else {
        strncpy_s(local_cache, cache_size, symbol_path, cache_size - 1);
        return TRUE;
    }
    
    return FALSE;
}

/*
 * 根据 PDB 名称、GUID 和 Age 查找 PDB
 * Find PDB by name, GUID and Age
 */
BOOL symbol_find_pdb_by_name_and_guid(const char* pdb_name, const char* guid, const char* symbol_path, char* pdb_path, size_t pdb_path_size) {
    if (!pdb_name || !guid || !symbol_path || !pdb_path || pdb_path_size == 0) {
        return FALSE;
    }
    
    char local_cache[MAX_PATH] = {0};
    if (!parse_symbol_path(symbol_path, local_cache, sizeof(local_cache))) {
        return FALSE;
    }
    
    if (strlen(local_cache) == 0) {
        return FALSE;
    }
    
    /* 构建 PDB 路径 / Build PDB path */
    /* 格式: 缓存目录\文件名\GUIDAge\文件名 */
    /* Format: cache_dir\file_name\GUIDAge\file_name */
    char temp_path[MAX_PATH];
    
    /* 直接使用 GUID+Age 作为文件夹名 / Use GUID+Age directly as folder name */
    sprintf_s(temp_path, sizeof(temp_path), "%s\\%s\\%s\\%s",
             local_cache, pdb_name, guid, pdb_name);
    
    if (symbol_file_exists(temp_path)) {
        strncpy_s(pdb_path, pdb_path_size, temp_path, MAX_PATH);
        return TRUE;
    }
    
    return FALSE;
}

/*
 * 根据 GUID 和 Age 查找 PDB
 * Find PDB by GUID and Age
 */
BOOL symbol_find_pdb_by_guid(const char* guid, DWORD age, const char* symbol_path, char* pdb_path, size_t pdb_path_size) {
    if (!guid || !symbol_path || !pdb_path || pdb_path_size == 0) {
        return FALSE;
    }
    
    char local_cache[MAX_PATH] = {0};
    if (!parse_symbol_path(symbol_path, local_cache, sizeof(local_cache))) {
        return FALSE;
    }
    
    /* 确保本地缓存目录存在 / Ensure local cache directory exists */
    if (strlen(local_cache) > 0) {
        CreateDirectoryA(local_cache, NULL);
    }
    
    /* 尝试在本地缓存中查找 / Try to find in local cache */
    if (strlen(local_cache) > 0) {
        /* 构建可能的 PDB 路径 / Build possible PDB paths */
        char temp_path[MAX_PATH];
        
        /* 尝试不同的 PDB 文件名 / Try different PDB file names */
        const char* common_pdbs[] = {"ntoskrnl.pdb", "ntdll.pdb", "kernel32.pdb", "kernelbase.pdb"};
        
        for (int i = 0; i < sizeof(common_pdbs) / sizeof(common_pdbs[0]); i++) {
            /* 构建 GUIDAge 字符串 / Build GUIDAge string */
            char guid_age[64];
            sprintf_s(guid_age, sizeof(guid_age), "%s%d", guid, age);
            
            /* 移除 GUID 中的连字符 / Remove hyphens from GUID */
            char guid_no_hyphen[40] = {0};
            int j = 0;
            for (const char* p = guid; *p && j < sizeof(guid_no_hyphen) - 1; p++) {
                if (*p != '-') {
                    guid_no_hyphen[j++] = *p;
                }
            }
            
            /* 构建路径 / Build path: cache\file.pdb\GUIDAge\file.pdb */
            sprintf_s(temp_path, sizeof(temp_path), "%s\\%s\\%s%s\\%s",
                     local_cache, common_pdbs[i], guid_no_hyphen, guid_age, common_pdbs[i]);
            
            if (symbol_file_exists(temp_path)) {
                strncpy_s(pdb_path, pdb_path_size, temp_path, MAX_PATH);
                return TRUE;
            }
            
            /* 尝试另一种格式 / Try alternative format */
            sprintf_s(temp_path, sizeof(temp_path), "%s\\%s\\%s%d\\%s",
                     local_cache, common_pdbs[i], guid_no_hyphen, age, common_pdbs[i]);
            
            if (symbol_file_exists(temp_path)) {
                strncpy_s(pdb_path, pdb_path_size, temp_path, MAX_PATH);
                return TRUE;
            }
        }
    }
    
    return FALSE;
}

/*
 * 从 PE 文件提取 PDB GUID 和 Age
 * Extract PDB GUID and Age from PE file
 */
BOOL symbol_get_pdb_info_from_pe(const char* module_path, char* guid, size_t guid_size, DWORD* age, char* pdb_name, size_t pdb_name_size) {
    if (!module_path || !guid || guid_size < 33 || !age || !pdb_name || pdb_name_size == 0) {
        return FALSE;
    }
    
    HANDLE hFile = CreateFileA(module_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hFile == INVALID_HANDLE_VALUE) {
        return FALSE;
    }
    
    HANDLE hMapping = CreateFileMapping(hFile, NULL, PAGE_READONLY, 0, 0, NULL);
    if (!hMapping) {
        CloseHandle(hFile);
        return FALSE;
    }
    
    BYTE* base = (BYTE*)MapViewOfFile(hMapping, FILE_MAP_READ, 0, 0, 0);
    if (!base) {
        CloseHandle(hMapping);
        CloseHandle(hFile);
        return FALSE;
    }
    
    BOOL result = FALSE;
    
    /* 解析 DOS 头 / Parse DOS header */
    PIMAGE_DOS_HEADER dosHeader = (PIMAGE_DOS_HEADER)base;
    if (dosHeader->e_magic != IMAGE_DOS_SIGNATURE) {
        goto cleanup;
    }
    
    /* 解析 NT 头 / Parse NT header */
    PIMAGE_NT_HEADERS ntHeaders = (PIMAGE_NT_HEADERS)(base + dosHeader->e_lfanew);
    if (ntHeaders->Signature != IMAGE_NT_SIGNATURE) {
        goto cleanup;
    }
    
    /* 获取调试目录 / Get debug directory */
    DWORD debugRVA = ntHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG].VirtualAddress;
    DWORD debugSize = ntHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG].Size;
    
    if (debugRVA == 0 || debugSize == 0) {
        goto cleanup;
    }
    
    /* 计算文件偏移 / Calculate file offset */
    DWORD debugOffset = 0;
    PIMAGE_SECTION_HEADER sections = IMAGE_FIRST_SECTION(ntHeaders);
    for (WORD i = 0; i < ntHeaders->FileHeader.NumberOfSections; i++) {
        if (debugRVA >= sections[i].VirtualAddress && 
            debugRVA < sections[i].VirtualAddress + sections[i].Misc.VirtualSize) {
            debugOffset = sections[i].PointerToRawData + (debugRVA - sections[i].VirtualAddress);
            break;
        }
    }
    
    if (debugOffset == 0) {
        goto cleanup;
    }
    
    /* 遍历调试目录项 / Iterate debug directory entries */
    PIMAGE_DEBUG_DIRECTORY debugDir = (PIMAGE_DEBUG_DIRECTORY)(base + debugOffset);
    DWORD numEntries = debugSize / sizeof(IMAGE_DEBUG_DIRECTORY);
    
    for (DWORD i = 0; i < numEntries; i++) {
        if (debugDir[i].Type == IMAGE_DEBUG_TYPE_CODEVIEW) {
            /* 找到 CodeView 调试信息 / Found CodeView debug info */
            DWORD cvOffset = debugDir[i].PointerToRawData;
            
            /* 检查签名 / Check signature */
            DWORD* signature = (DWORD*)(base + cvOffset);
            if (*signature == 0x53445352) {  /* "RSDS" */
                /* RSDS 格式 / RSDS format */
                GUID* pdbGuid = (GUID*)(base + cvOffset + 4);
                *age = *(DWORD*)(base + cvOffset + 20);
                const char* pdbPath = (const char*)(base + cvOffset + 24);
                
                /* 格式化 GUID / Format GUID */
                sprintf_s(guid, guid_size, "%08X%04X%04X%02X%02X%02X%02X%02X%02X%02X%02X%d",
                         pdbGuid->Data1, pdbGuid->Data2, pdbGuid->Data3,
                         pdbGuid->Data4[0], pdbGuid->Data4[1], pdbGuid->Data4[2], pdbGuid->Data4[3],
                         pdbGuid->Data4[4], pdbGuid->Data4[5], pdbGuid->Data4[6], pdbGuid->Data4[7],
                         *age);
                
                /* 提取 PDB 文件名 / Extract PDB file name */
                const char* pdbFileName = strrchr(pdbPath, '\\');
                if (!pdbFileName) {
                    pdbFileName = strrchr(pdbPath, '/');
                }
                if (pdbFileName) {
                    pdbFileName++;  /* 跳过路径分隔符 / Skip path separator */
                } else {
                    pdbFileName = pdbPath;
                }
                strncpy_s(pdb_name, pdb_name_size, pdbFileName, _TRUNCATE);
                
                result = TRUE;
                break;
            }
        }
    }
    
cleanup:
    UnmapViewOfFile(base);
    CloseHandle(hMapping);
    CloseHandle(hFile);
    
    return result;
}

/*
 * 根据 MD5 在符号服务器查找 PDB
 * Find PDB by MD5 in symbol server
 */
BOOL symbol_find_pdb_by_md5(const char* md5, const char* symbol_path, char* pdb_path, size_t pdb_path_size) {
    if (!md5 || !symbol_path || !pdb_path || pdb_path_size == 0) {
        return FALSE;
    }
    
    /* 解析符号路径获取本地缓存 / Parse symbol path to get local cache */
    char local_cache[MAX_PATH] = {0};
    
    if (strncmp(symbol_path, "srv*", 4) == 0) {
        const char* p = symbol_path + 4;
        const char* next_star = strchr(p, '*');
        if (next_star) {
            size_t len = next_star - p;
            if (len < MAX_PATH) {
                strncpy_s(local_cache, sizeof(local_cache), p, len);
            }
        } else {
            strncpy_s(local_cache, sizeof(local_cache), p, MAX_PATH - 1);
        }
    } else {
        strncpy_s(local_cache, sizeof(local_cache), symbol_path, MAX_PATH - 1);
    }
    
    if (strlen(local_cache) == 0) {
        return FALSE;
    }
    
    /* 在缓存目录中搜索匹配的 PDB / Search for matching PDB in cache */
    char search_path[MAX_PATH];
    sprintf_s(search_path, sizeof(search_path), "%s\\*", local_cache);
    
    WIN32_FIND_DATAA findData;
    HANDLE hFind = FindFirstFileA(search_path, &findData);
    
    if (hFind == INVALID_HANDLE_VALUE) {
        return FALSE;
    }
    
    do {
        if (findData.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            if (strcmp(findData.cFileName, ".") == 0 || strcmp(findData.cFileName, "..") == 0) {
                continue;
            }
            
            /* 检查是否是 .pdb 目录 / Check if it's a .pdb directory */
            size_t name_len = strlen(findData.cFileName);
            if (name_len > 4 && _stricmp(findData.cFileName + name_len - 4, ".pdb") == 0) {
                /* 在子目录中查找 / Search in subdirectory */
                char subdir_path[MAX_PATH];
                sprintf_s(subdir_path, sizeof(subdir_path), "%s\\%s\\*", local_cache, findData.cFileName);
                
                WIN32_FIND_DATAA subFindData;
                HANDLE hSubFind = FindFirstFileA(subdir_path, &subFindData);
                
                if (hSubFind != INVALID_HANDLE_VALUE) {
                    do {
                        if (subFindData.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                            if (strcmp(subFindData.cFileName, ".") == 0 || strcmp(subFindData.cFileName, "..") == 0) {
                                continue;
                            }
                            
                            /* 检查子目录中的 PDB 文件 / Check PDB file in subdirectory */
                            char pdb_file_path[MAX_PATH];
                            sprintf_s(pdb_file_path, sizeof(pdb_file_path), "%s\\%s\\%s\\%s",
                                     local_cache, findData.cFileName, subFindData.cFileName, findData.cFileName);
                            
                            if (symbol_file_exists(pdb_file_path)) {
                                /* 计算 PDB 的 MD5 / Calculate PDB MD5 */
                                char pdb_md5[33];
                                if (symbol_calculate_md5(pdb_file_path, pdb_md5, sizeof(pdb_md5))) {
                                    if (_stricmp(pdb_md5, md5) == 0) {
                                        strncpy_s(pdb_path, pdb_path_size, pdb_file_path, MAX_PATH);
                                        FindClose(hSubFind);
                                        FindClose(hFind);
                                        return TRUE;
                                    }
                                }
                            }
                        }
                    } while (FindNextFileA(hSubFind, &subFindData));
                    FindClose(hSubFind);
                }
            }
        }
    } while (FindNextFileA(hFind, &findData));
    
    FindClose(hFind);
    return FALSE;
}

#endif /* !SYMBOL_PARSER_KERNEL_MODE */
