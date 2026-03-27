/*
 * ============================================================================
 * 反汇编 .text 段到文本文件 / Disassemble .text section to text file
 * ============================================================================
 *
 * 用法: DisasmTextSection.exe <PE文件> [选项]
 * 选项:
 *   -s, --strings    启用字符串引用标注 / Enable string reference annotation
 *   -f, --functions  启用函数识别 / Enable function detection
 *   -x, --xrefs      启用交叉引用 / Enable cross-reference
 *   -h, --help       显示帮助 / Show help
 *
 * ============================================================================
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <windows.h>
#include <dbghelp.h>
#include <emmintrin.h>
#include <tmmintrin.h>
#include "Decoder.h"
#include "DecoderFast.h"
#include "InstructionDefs.h"
#include "Formatter.h"
#include "DisasmEngine.h"
#include "SymbolParser.h"
#include "SymbolCache.h"
#include "StringRef.h"
#include "XRef.h"
#include "../include/PrecomputedLookup.h"
#define DISASM_STATIC_LIB
#include "../include/DisasmLib.h"
#include "../tools/precomputed_table_generator.h"

#pragma comment(lib, "dbghelp.lib")

#define OUTPUT_FILE "disasm_output.txt"
#define ERROR_FILE "disasm_errors.txt"
#define MAX_INSTRUCTION_LENGTH 15

/* 输出缓冲区大小 / Output buffer size */
#define OUTPUT_BUFFER_SIZE (10 * 1024 * 1024)  /* 10MB 缓冲区 / 10MB buffer */
#define OUTPUT_BUFFER_FLUSH_THRESHOLD (9 * 1024 * 1024)  /* 9MB 刷新阈值 / 9MB flush threshold */

/* 输出缓冲区结构 / Output buffer structure */
typedef struct {
    char* buffer;           /* 缓冲区指针 / Buffer pointer */
    size_t size;            /* 缓冲区总大小 / Total buffer size */
    size_t used;            /* 已使用大小 / Used size */
    FILE* file;             /* 输出文件 / Output file */
} output_buffer_t;

/* 初始化输出缓冲区 / Initialize output buffer */
static output_buffer_t* output_buffer_create(FILE* file) {
    output_buffer_t* ob = (output_buffer_t*)malloc(sizeof(output_buffer_t));
    if (!ob) return NULL;
    
    ob->buffer = (char*)malloc(OUTPUT_BUFFER_SIZE);
    if (!ob->buffer) {
        free(ob);
        return NULL;
    }
    
    ob->size = OUTPUT_BUFFER_SIZE;
    ob->used = 0;
    ob->file = file;
    return ob;
}

/* 刷新输出缓冲区 / Flush output buffer */
static void output_buffer_flush(output_buffer_t* ob) {
    if (ob && ob->used > 0 && ob->file) {
        fwrite(ob->buffer, 1, ob->used, ob->file);
        ob->used = 0;
    }
}

/* 释放输出缓冲区 / Free output buffer */
static void output_buffer_free(output_buffer_t* ob) {
    if (ob) {
        output_buffer_flush(ob);
        free(ob->buffer);
        free(ob);
    }
}

/* 格式化写入缓冲区 / Formatted write to buffer */
static void output_buffer_printf(output_buffer_t* ob, const char* fmt, ...) {
    if (!ob || !ob->buffer) return;
    
    /* 检查是否需要刷新 / Check if flush needed */
    if (ob->used >= OUTPUT_BUFFER_FLUSH_THRESHOLD) {
        output_buffer_flush(ob);
    }
    
    va_list args;
    va_start(args, fmt);
    
    /* 计算剩余空间 / Calculate remaining space */
    size_t remaining = ob->size - ob->used;
    
    /* 格式化到缓冲区 / Format to buffer */
    int written = vsnprintf(ob->buffer + ob->used, remaining, fmt, args);
    
    va_end(args);
    
    if (written > 0) {
        if ((size_t)written < remaining) {
            ob->used += written;
        } else {
            /* 缓冲区已满，先刷新再重试 / Buffer full, flush and retry */
            output_buffer_flush(ob);
            va_start(args, fmt);
            remaining = ob->size - ob->used;
            written = vsnprintf(ob->buffer + ob->used, remaining, fmt, args);
            va_end(args);
            if (written > 0 && (size_t)written < remaining) {
                ob->used += written;
            }
        }
    }
}

/* 直接写入字符串到缓冲区 / Write string directly to buffer */
static void output_buffer_puts(output_buffer_t* ob, const char* str) {
    if (!ob || !str) return;
    
    size_t len = strlen(str);
    if (len == 0) return;
    
    /* 检查是否需要刷新 / Check if flush needed */
    if (ob->used + len >= OUTPUT_BUFFER_FLUSH_THRESHOLD) {
        output_buffer_flush(ob);
    }
    
    /* 如果字符串太大，直接写入文件 / If string too large, write directly to file */
    if (len >= ob->size - 1) {
        fwrite(str, 1, len, ob->file);
        return;
    }
    
    /* 复制到缓冲区 / Copy to buffer */
    if (ob->used + len < ob->size) {
        memcpy(ob->buffer + ob->used, str, len);
        ob->used += len;
    } else {
        /* 缓冲区空间不足，先刷新 / Not enough space, flush first */
        output_buffer_flush(ob);
        if (len < ob->size) {
            memcpy(ob->buffer + ob->used, str, len);
            ob->used += len;
        }
    }
}

/* 功能开关 / Feature flags */
typedef struct {
    bool enable_strings;    /* 字符串引用 / String references */
    bool enable_functions;  /* 函数识别 / Function detection */
    bool enable_xrefs;      /* 交叉引用 / Cross references */
    bool enable_cfa;        /* 控制流分析 / Control flow analysis */
} feature_flags_t;

/* 测试模式 / Test modes */
typedef enum {
    TEST_MODE_NONE = 0,     /* 正常模式 / Normal mode */
    TEST_MODE_DECODE_ONLY,  /* 1. 纯解码性能测试 / Pure decode performance test */
    TEST_MODE_DECODE_FORMAT,/* 2. 解码+格式化性能测试 / Decode+format performance test */
    TEST_MODE_FILE_OUTPUT,  /* 3. 文件输出性能测试 / File output performance test */
    TEST_MODE_XREFS,        /* 4. 交叉引用性能测试 / Cross-reference performance test */
    TEST_MODE_PDATA,        /* 5. .pdata函数解码性能测试 / .pdata function decode test */
    TEST_MODE_AESNI_AVX     /* 6. AES-NI和AVX指令测试 / AES-NI and AVX instruction test */
} test_mode_t;

typedef struct {
    BYTE* data;
    DWORD size;
    ULONG64 virtualAddress;
    char name[9];
} section_info_t;

#define MAX_CODE_SECTIONS 32

/* 输出行缓存结构 / Output line cache structure */
typedef struct {
    char* target_marker;      /* 目标标记行 / Target marker line (NULL if not a target) */
    char* disasm_line;        /* 反汇编行 / Disassembly line */
    ULONG64 address;          /* 指令地址 / Instruction address */
} output_line_t;

#define MAX_CACHED_LINES 100000  /* 最大缓存行数 / Max cached lines per section */

typedef struct {
    section_info_t sections[MAX_CODE_SECTIONS];
    DWORD count;
    ULONG64 imageBase;
} code_sections_t;

/* 函数信息 / Function information from .pdata */
typedef struct {
    ULONG64 beginAddress;    /* 函数开始地址 / Function start address */
    ULONG64 endAddress;      /* 函数结束地址 / Function end address */
} function_info_t;

/* 函数表 / Function table */
typedef struct {
    function_info_t* functions;
    DWORD count;
    DWORD capacity;
} function_table_t;

/* 初始化函数表 / Initialize function table */
static void function_table_init(function_table_t* table) {
    table->functions = NULL;
    table->count = 0;
    table->capacity = 0;
}

/* 释放函数表 / Free function table */
static void function_table_free(function_table_t* table) {
    if (table) {
        free(table->functions);
        table->functions = NULL;
        table->count = 0;
        table->capacity = 0;
    }
}

/* 添加函数信息 / Add function info */
static BOOL function_table_add(function_table_t* table, ULONG64 begin, ULONG64 end) {
    if (table->count >= table->capacity) {
        /* 扩容 / Expand capacity */
        DWORD new_capacity = (table->capacity == 0) ? 1024 : table->capacity * 2;
        function_info_t* new_functions = (function_info_t*)realloc(
            table->functions, new_capacity * sizeof(function_info_t));
        if (!new_functions) return FALSE;
        
        table->functions = new_functions;
        table->capacity = new_capacity;
    }
    
    table->functions[table->count].beginAddress = begin;
    table->functions[table->count].endAddress = end;
    table->count++;
    return TRUE;
}

/* 检查地址是否在函数范围内 / Check if address is within any function */
static BOOL function_table_contains(function_table_t* table, ULONG64 address) {
    if (!table || !table->functions) return FALSE;
    
    /* 二分查找 / Binary search */
    DWORD left = 0;
    DWORD right = table->count - 1;
    
    while (left <= right) {
        DWORD mid = (left + right) / 2;
        function_info_t* func = &table->functions[mid];
        
        if (address >= func->beginAddress && address < func->endAddress) {
            return TRUE;
        } else if (address < func->beginAddress) {
            right = mid - 1;
        } else {
            left = mid + 1;
        }
    }
    
    return FALSE;
}

/* 读取 .pdata 段获取函数信息 / Read .pdata section to get function information */
static BOOL read_pdata_functions(const char* file_path, function_table_t* table, ULONG64* imageBase) {
    HANDLE hFile = CreateFileA(file_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hFile == INVALID_HANDLE_VALUE) {
        printf("[ERROR] Cannot open file: %s\n", file_path);
        return FALSE;
    }
    
    DWORD fileSize = GetFileSize(hFile, NULL);
    if (fileSize == INVALID_FILE_SIZE) {
        CloseHandle(hFile);
        return FALSE;
    }
    
    BYTE* fileData = (BYTE*)malloc(fileSize);
    if (!fileData) {
        CloseHandle(hFile);
        return FALSE;
    }
    
    DWORD bytesRead;
    if (!ReadFile(hFile, fileData, fileSize, &bytesRead, NULL) || bytesRead != fileSize) {
        free(fileData);
        CloseHandle(hFile);
        return FALSE;
    }
    
    CloseHandle(hFile);
    
    /* 解析 PE 头 / Parse PE header */
    PIMAGE_DOS_HEADER dosHeader = (PIMAGE_DOS_HEADER)fileData;
    if (dosHeader->e_magic != IMAGE_DOS_SIGNATURE) {
        printf("[ERROR] Invalid DOS signature\n");
        free(fileData);
        return FALSE;
    }
    
    PIMAGE_NT_HEADERS ntHeaders = (PIMAGE_NT_HEADERS)(fileData + dosHeader->e_lfanew);
    if (ntHeaders->Signature != IMAGE_NT_SIGNATURE) {
        printf("[ERROR] Invalid NT signature\n");
        free(fileData);
        return FALSE;
    }
    
    *imageBase = ntHeaders->OptionalHeader.ImageBase;
    
    /* 查找 .pdata 段 / Find .pdata section */
    PIMAGE_SECTION_HEADER sections = IMAGE_FIRST_SECTION(ntHeaders);
    PIMAGE_SECTION_HEADER pdataSection = NULL;
    
    for (WORD i = 0; i < ntHeaders->FileHeader.NumberOfSections; i++) {
        char sectionName[9] = {0};
        memcpy(sectionName, sections[i].Name, 8);
        
        if (strcmp(sectionName, ".pdata") == 0) {
            pdataSection = &sections[i];
            break;
        }
    }
    
    if (!pdataSection) {
        printf("[WARN] No .pdata section found\n");
        free(fileData);
        return FALSE;
    }
    
    /* 读取 .pdata 段数据 / Read .pdata section data */
    DWORD pdataSize = pdataSection->Misc.VirtualSize;
    if (pdataSize == 0) pdataSize = pdataSection->SizeOfRawData;
    
    /* .pdata 段包含 RUNTIME_FUNCTION 数组 / .pdata contains RUNTIME_FUNCTION array */
    DWORD runtimeFuncCount = pdataSize / sizeof(RUNTIME_FUNCTION);
    RUNTIME_FUNCTION* runtimeFuncs = (RUNTIME_FUNCTION*)(fileData + pdataSection->PointerToRawData);
    
    printf("[INFO] Found %d functions in .pdata section\n", runtimeFuncCount);
    
    /* 读取所有函数信息 / Read all function information */
    for (DWORD i = 0; i < runtimeFuncCount; i++) {
        ULONG64 beginAddr = *imageBase + runtimeFuncs[i].BeginAddress;
        ULONG64 endAddr = *imageBase + runtimeFuncs[i].EndAddress;
        
        if (!function_table_add(table, beginAddr, endAddr)) {
            printf("[WARN] Failed to add function at 0x%llX\n", beginAddr);
        }
    }
    
    free(fileData);
    return table->count > 0;
}

/* 读取 PE 文件的所有代码段 / Read all code sections from PE file */
BOOL read_code_sections(const char* file_path, code_sections_t* codeSections) {
    HANDLE hFile = CreateFileA(file_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hFile == INVALID_HANDLE_VALUE) {
        printf("[ERROR] Cannot open file: %s\n", file_path);
        return FALSE;
    }
    
    DWORD fileSize = GetFileSize(hFile, NULL);
    if (fileSize == INVALID_FILE_SIZE) {
        CloseHandle(hFile);
        return FALSE;
    }
    
    BYTE* fileData = (BYTE*)malloc(fileSize);
    if (!fileData) {
        CloseHandle(hFile);
        return FALSE;
    }
    
    DWORD bytesRead;
    if (!ReadFile(hFile, fileData, fileSize, &bytesRead, NULL) || bytesRead != fileSize) {
        free(fileData);
        CloseHandle(hFile);
        return FALSE;
    }
    
    CloseHandle(hFile);
    
    /* 解析 PE 头 / Parse PE header */
    PIMAGE_DOS_HEADER dosHeader = (PIMAGE_DOS_HEADER)fileData;
    if (dosHeader->e_magic != IMAGE_DOS_SIGNATURE) {
        printf("[ERROR] Invalid DOS signature\n");
        free(fileData);
        return FALSE;
    }
    
    PIMAGE_NT_HEADERS ntHeaders = (PIMAGE_NT_HEADERS)(fileData + dosHeader->e_lfanew);
    if (ntHeaders->Signature != IMAGE_NT_SIGNATURE) {
        printf("[ERROR] Invalid NT signature\n");
        free(fileData);
        return FALSE;
    }
    
    /* 查找所有代码段 / Find all code sections */
    PIMAGE_SECTION_HEADER sections = IMAGE_FIRST_SECTION(ntHeaders);
    codeSections->count = 0;
    codeSections->imageBase = ntHeaders->OptionalHeader.ImageBase;
    
    for (WORD i = 0; i < ntHeaders->FileHeader.NumberOfSections && codeSections->count < MAX_CODE_SECTIONS; i++) {
        /* 检查是否为代码段 / Check if code section */
        /* 更严格的判断：必须同时包含代码标志、可执行标志、可读标志 */
        /* Stricter check: must have CODE, EXECUTE, and READ flags */
        BOOL isCodeSection = (sections[i].Characteristics & IMAGE_SCN_CNT_CODE) != 0;
        BOOL isExecutable = (sections[i].Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0;
        BOOL isReadable = (sections[i].Characteristics & IMAGE_SCN_MEM_READ) != 0;
        BOOL isWritable = (sections[i].Characteristics & IMAGE_SCN_MEM_WRITE) != 0;
        
        char sectionName[9] = {0};
        memcpy(sectionName, sections[i].Name, 8);
        
        /* 排除明显的数据段 / Exclude obvious data sections */
        BOOL isDataSection = (strcmp(sectionName, ".data") == 0) ||
                             (strcmp(sectionName, ".rdata") == 0) ||
                             (strcmp(sectionName, ".bss") == 0) ||
                             (strcmp(sectionName, ".pdata") == 0) ||
                             (strcmp(sectionName, ".xdata") == 0) ||
                             (strcmp(sectionName, ".idata") == 0) ||
                             (strcmp(sectionName, ".edata") == 0);
        
        /* 只处理真正的代码段 / Only process real code sections */
        /* 必须是代码段、可执行、可读，且不是明显的数据段 */
        if (isCodeSection && isExecutable && isReadable && !isDataSection) {
            DWORD idx = codeSections->count;
            codeSections->sections[idx].size = sections[i].Misc.VirtualSize;
            codeSections->sections[idx].virtualAddress = ntHeaders->OptionalHeader.ImageBase + sections[i].VirtualAddress;
            memcpy(codeSections->sections[idx].name, sectionName, 9);
            
            /* 分配内存并复制段数据 / Allocate memory and copy section data */
            codeSections->sections[idx].data = (BYTE*)malloc(codeSections->sections[idx].size);
            if (!codeSections->sections[idx].data) {
                printf("[ERROR] Failed to allocate memory for section %s\n", sectionName);
                continue;
            }
            
            /* 从文件读取段数据 / Read section data from file */
            DWORD fileOffset = sections[i].PointerToRawData;
            memcpy(codeSections->sections[idx].data, fileData + fileOffset, codeSections->sections[idx].size);
            
            codeSections->count++;
        }
    }
    
    free(fileData);
    return codeSections->count > 0;
}

/* 代码可达性分析 / Code reachability analysis */
typedef struct {
    BYTE* reachable;         /* 可达性位图 / Reachability bitmap */
    DWORD size;              /* 位图大小 / Bitmap size */
} reachability_map_t;

/* 初始化可达性位图 / Initialize reachability bitmap */
static reachability_map_t* reachability_map_create(DWORD size) {
    reachability_map_t* map = (reachability_map_t*)malloc(sizeof(reachability_map_t));
    if (!map) return NULL;
    
    map->size = size;
    map->reachable = (BYTE*)calloc((size + 7) / 8, 1);  /* 每字节8位 / 8 bits per byte */
    if (!map->reachable) {
        free(map);
        return NULL;
    }
    
    return map;
}

/* 释放可达性位图 / Free reachability bitmap */
static void reachability_map_free(reachability_map_t* map) {
    if (map) {
        free(map->reachable);
        free(map);
    }
}

/* 标记地址为可达 / Mark address as reachable */
static void reachability_map_set(reachability_map_t* map, DWORD offset) {
    if (map && offset < map->size) {
        map->reachable[offset / 8] |= (1 << (offset % 8));
    }
}

/* 检查地址是否可达 / Check if address is reachable */
static BOOL reachability_map_test(reachability_map_t* map, DWORD offset) {
    if (!map || offset >= map->size) return FALSE;
    return (map->reachable[offset / 8] & (1 << (offset % 8))) != 0;
}

/* 分析代码段的可达性 / Analyze code section reachability */
static void analyze_code_reachability(section_info_t* section, reachability_map_t* map) {
    if (!section || !map || !section->data) return;
    
    /* 创建解码引擎 / Create decode engine */
    disasm_engine_opts_t opts = disasm_engine_opts_default();
    opts.mode = DISASM_MODE_X64;
    disasm_engine_t engine = disasm_engine_create(&opts);
    if (!engine) return;
    
    /* 工作队列 / Work queue */
    typedef struct {
        DWORD offsets[4096];
        DWORD head;
        DWORD tail;
    } work_queue_t;
    
    work_queue_t queue = {0};
    queue.head = 0;
    queue.tail = 0;
    
    /* 从段起始地址开始 / Start from section start */
    queue.offsets[queue.tail++] = 0;
    reachability_map_set(map, 0);
    
    /* 控制流分析 / Control flow analysis */
    while (queue.head < queue.tail) {
        DWORD offset = queue.offsets[queue.head++];
        
        /* 解码指令 / Decode instruction */
        disasm_inst_t inst;
        disasm_status_t status = disasm_disassemble(
            engine,
            section->data + offset,
            (disasm_u32)(section->size - offset),
            section->virtualAddress + offset,
            &inst
        );
        
        if (status != DISASM_STATUS_SUCCESS) break;
        
        /* 检查跳转指令 / Check for jump instructions */
        if (inst.attributes & (DISASM_ATTR_BRANCH | DISASM_ATTR_CALL | DISASM_ATTR_INDIRECT)) {
            /* 检查直接跳转目标 / Check direct jump target */
            if (inst.operandCount >= 1 && inst.operands[0].type == DISASM_OP_REL) {
                /* 计算目标偏移 / Calculate target offset */
                LONG64 target = offset + inst.length + inst.operands[0].rel.offset;
                
                /* 检查目标是否在段内 / Check if target is in section */
                if (target >= 0 && target < (LONG64)section->size) {
                    /* 如果目标未标记，加入队列 / If target not marked, add to queue */
                    if (!reachability_map_test(map, (DWORD)target)) {
                        reachability_map_set(map, (DWORD)target);
                        if (queue.tail < 4096) {
                            queue.offsets[queue.tail++] = (DWORD)target;
                        }
                    }
                }
            }
        }
        
        /* 检查条件跳转 / Check conditional jumps */
        if (inst.attributes & DISASM_ATTR_BRANCH) {
            /* 条件跳转后的下一条指令也是可达的 */
            DWORD next_offset = offset + inst.length;
            if (next_offset < section->size && !reachability_map_test(map, next_offset)) {
                reachability_map_set(map, next_offset);
                if (queue.tail < 4096) {
                    queue.offsets[queue.tail++] = next_offset;
                }
            }
        }
        
        /* 非跳转指令，继续下一条 / Non-jump instruction, continue to next */
        if (!(inst.attributes & (DISASM_ATTR_BRANCH | DISASM_ATTR_CALL | DISASM_ATTR_RET))) {
            DWORD next_offset = offset + inst.length;
            if (next_offset < section->size && !reachability_map_test(map, next_offset)) {
                reachability_map_set(map, next_offset);
                if (queue.tail < 4096) {
                    queue.offsets[queue.tail++] = next_offset;
                }
            }
        }
    }
    
    disasm_engine_destroy(engine);
}

/* 格式化器上下文缓存 / Formatter context cache */
typedef struct {
    disasm_formatter_ctx_t ctx;
    disasm_format_opts_t opts;
    char* buffer;
    size_t buffer_size;
    symbol_cache_t* sym_cache;
    BOOL initialized;
} formatter_cache_t;

/* 初始化格式化器缓存 / Initialize formatter cache */
static void formatter_cache_init(formatter_cache_t* cache, char* buffer, size_t buffer_size, symbol_cache_t* sym_cache) {
    cache->buffer = buffer;
    cache->buffer_size = buffer_size;
    cache->sym_cache = sym_cache;
    
    /* 预配置选项 / Pre-configure options */
    cache->opts = disasm_format_opts_default();
    cache->opts.showAddress = DISASM_FALSE;
    cache->opts.showBytes = DISASM_FALSE;
    cache->opts.showMnemonic = DISASM_TRUE;
    cache->opts.showOperands = DISASM_TRUE;
    cache->opts.uppercase = DISASM_FALSE;
    cache->opts.hexPrefix = DISASM_FALSE;
    cache->opts.resolveSymbols = (sym_cache != NULL) ? DISASM_TRUE : DISASM_FALSE;
    
    cache->initialized = TRUE;
}

/* 超快速格式化指令 - 直接格式化到用户buffer，返回实际长度 / Ultra fast format - format to user buffer, return actual length */
int format_instruction_to_buffer(char* buffer, size_t buffer_size, disasm_inst_t* inst, ULONG64 address, symbol_cache_t* sym_cache) {
    /* 预定义格式: "0000000000000000 | xxxxxxxxxxxxxxxx | mov rax, rbx\n" */
    /* 位置: 0-15=地址, 16=空格, 17=|, 18=空格, 19-50=字节(32字节), 51=空格, 52=|, 53=空格, 54+=汇编代码 */
    
    if (buffer_size < 80) return 0;  /* 缓冲区太小 / Buffer too small */
    
    /* 1. 初始化缓冲区为空格和固定格式 / Init buffer with spaces and fixed format */
    /* 使用memset清空缓冲区为空格 / Clear buffer with spaces */
    memset(buffer, ' ', 54);  /* 清空前54字节（地址+字节区域）/ Clear first 54 bytes (address + bytes area) */
    buffer[16] = '|';
    buffer[17] = ' ';
    buffer[50] = ' ';
    buffer[51] = '|';
    buffer[52] = ' ';
    
    /* 2. 写入地址 (16位十六进制) / Write address (16 hex digits) */
    static const char hex_digits[] = "0123456789ABCDEF";
    ULONG64 addr = address;
    for (int i = 15; i >= 0; i--) {
        buffer[i] = hex_digits[addr & 0xF];
        addr >>= 4;
    }
    
    /* 3. 写入字节码 (最多16字节) / Write bytes (up to 16 bytes) */
    int byte_pos = 19;
    int max_bytes = (inst->length < 16) ? inst->length : 16;
    for (int i = 0; i < max_bytes; i++) {
        BYTE b = inst->bytes[i];
        buffer[byte_pos++] = hex_digits[b >> 4];
        buffer[byte_pos++] = hex_digits[b & 0xF];
        buffer[byte_pos++] = ' ';
    }
    
    /* 4. 直接调用格式化器，传入用户buffer+54位置 / Call formatter directly with user buffer+54 */
    disasm_format_opts_t opts = disasm_format_opts_default();
    opts.showAddress = DISASM_FALSE;
    opts.showBytes = DISASM_FALSE;
    opts.showMnemonic = DISASM_TRUE;
    opts.showOperands = DISASM_TRUE;
    opts.uppercase = DISASM_FALSE;
    opts.hexPrefix = DISASM_FALSE;
    opts.resolveSymbols = (sym_cache != NULL) ? DISASM_TRUE : DISASM_FALSE;  /* 启用符号解析 / Enable symbol resolution */
    
    disasm_formatter_ctx_t fmt_ctx;
    disasm_formatter_init(&fmt_ctx, buffer + 54, buffer_size - 54 - 2, &opts);  /* 预留2字节 / Reserve 2 bytes */
    
    /* 设置符号缓存 / Set symbol cache */
    if (sym_cache != NULL) {
        fmt_ctx.symCache = sym_cache;
    }
    
    disasm_format(&fmt_ctx, inst);
    
    /* 5. 使用格式化器返回的长度，避免strlen / Use formatter returned length, avoid strlen */
    int asm_len = (int)fmt_ctx.length;
    buffer[54 + asm_len] = '\n';
    buffer[54 + asm_len + 1] = '\0';
    
    return 54 + asm_len + 1;  /* 返回总长度 / Return total length */
}

/* 超快速格式化指令 - 使用固定缓冲区格式 / Ultra fast format - fixed buffer format */
void format_instruction_ultrafast(char* buffer, size_t buffer_size, disasm_inst_t* inst, ULONG64 address) {
    format_instruction_to_buffer(buffer, buffer_size, inst, address, NULL);
}

/* 超快速格式化指令（带符号）- 使用固定缓冲区格式 / Ultra fast format with symbols - fixed buffer format */
void format_instruction_ultrafast_sym(char* buffer, size_t buffer_size, disasm_inst_t* inst, ULONG64 address, symbol_cache_t* sym_cache) {
    format_instruction_to_buffer(buffer, buffer_size, inst, address, sym_cache);
}

/* 快速格式化指令 - 只输出地址和汇编代码 / Fast format instruction - only address and asm code */
void format_instruction_fast(char* buffer, size_t buffer_size, disasm_inst_t* inst, ULONG64 address) {
    /* 使用格式化器格式化汇编代码 / Use formatter to format assembly code */
    char asm_str[256] = {0};
    disasm_format_opts_t opts = disasm_format_opts_default();
    opts.showAddress = DISASM_FALSE;
    opts.showBytes = DISASM_FALSE;
    opts.showMnemonic = DISASM_TRUE;
    opts.showOperands = DISASM_TRUE;
    opts.uppercase = DISASM_FALSE;
    opts.hexPrefix = DISASM_FALSE;
    
    disasm_formatter_ctx_t fmt_ctx;
    disasm_formatter_init(&fmt_ctx, asm_str, sizeof(asm_str), &opts);
    disasm_format(&fmt_ctx, inst);
    
    /* 快速拼接 / Fast concat */
    sprintf_s(buffer, buffer_size, "%016llX | %s", address, asm_str);
}

/* 格式化指令为字符串 / Format instruction to string */
void format_instruction(char* buffer, size_t buffer_size, disasm_inst_t* inst, ULONG64 address,
                        string_ref_table_t* string_table, bool enable_strings) {
    /* 格式化地址 / Format address */
    char addr_str[32];
    sprintf_s(addr_str, sizeof(addr_str), "%016llX", address);
    
    /* 格式化字节 / Format bytes */
    char bytes_str[64] = {0};
    for (int i = 0; i < inst->length && i < MAX_INSTRUCTION_LENGTH; i++) {
        char byte_str[4];
        sprintf_s(byte_str, sizeof(byte_str), "%02X ", inst->bytes[i]);
        strcat_s(bytes_str, sizeof(bytes_str), byte_str);
    }
    
    /* 填充字节字符串 / Pad bytes string */
    size_t bytes_len = strlen(bytes_str);
    while (bytes_len < 48) {
        strcat_s(bytes_str, sizeof(bytes_str), " ");
        bytes_len++;
    }
    
    /* 使用格式化器格式化汇编代码 / Use formatter to format assembly code */
    char asm_str[256] = {0};
    disasm_format_opts_t opts = disasm_format_opts_default();
    opts.showAddress = DISASM_FALSE;
    opts.showBytes = DISASM_FALSE;
    opts.showMnemonic = DISASM_TRUE;
    opts.showOperands = DISASM_TRUE;
    opts.uppercase = DISASM_FALSE;
    opts.hexPrefix = DISASM_FALSE;
    
    disasm_formatter_ctx_t fmt_ctx;
    disasm_formatter_init(&fmt_ctx, asm_str, sizeof(asm_str), &opts);
    disasm_format(&fmt_ctx, inst);
    
    /* 检查字符串引用 / Check string reference */
    char comment[256] = {0};
    if (enable_strings && string_table && string_table->count > 0) {
        /* 检查是否为 lea 指令（RIP-relative 寻址）/ Check for lea instruction (RIP-relative) */
        if (inst->operandCount >= 2 && inst->operands[1].type == DISASM_OP_MEM) {
            /* 检查是否为 RIP-relative 寻址 / Check for RIP-relative addressing */
            /* 简化：检查操作数字符串是否包含 [rip+ / Simplified: check if operand string contains [rip+ */
            if (strstr(asm_str, "[rip+") != NULL || strstr(asm_str, "[rip-") != NULL) {
                /* 尝试提取地址 / Try to extract address */
                /* 格式通常是 [rip+0xXXXX] / Format is usually [rip+0xXXXX] */
                char* rip_pos = strstr(asm_str, "[rip");
                if (rip_pos) {
                    /* 计算目标地址：当前地址 + 指令长度 + 偏移 / Calculate target address */
                    ULONG64 target_addr = address + inst->length;
                    
                    /* 尝试解析偏移 / Try to parse offset */
                    char* hex_start = strchr(rip_pos, '0');
                    if (hex_start) {
                        LONG64 offset = strtoll(hex_start, NULL, 16);
                        if (offset > 0x100000000) {
                            /* 可能是负数 / Might be negative */
                            offset = (LONG64)(offset - 0x100000000);
                        }
                        target_addr += offset;
                    }
                    
                    /* 查找字符串 / Find string */
                    bool is_unicode = false;
                    const char* str_content = string_ref_find(string_table, target_addr, &is_unicode);
                    if (str_content) {
                        /* 转义特殊字符 / Escape special characters */
                        char escaped[128] = {0};
                        int j = 0;
                        for (int i = 0; str_content[i] && j < 120; i++) {
                            if (str_content[i] == '\n') {
                                escaped[j++] = '\\';
                                escaped[j++] = 'n';
                            } else if (str_content[i] == '\r') {
                                escaped[j++] = '\\';
                                escaped[j++] = 'r';
                            } else if (str_content[i] == '\t') {
                                escaped[j++] = '\\';
                                escaped[j++] = 't';
                            } else if (str_content[i] >= 0x20 && str_content[i] < 0x7F) {
                                escaped[j++] = str_content[i];
                            } else {
                                break;  /* 非可打印字符，停止 / Non-printable, stop */
                            }
                        }
                        escaped[j] = '\0';
                        
                        if (is_unicode) {
                            sprintf_s(comment, sizeof(comment), " ; L\"%s\"", escaped);
                        } else {
                            sprintf_s(comment, sizeof(comment), " ; \"%s\"", escaped);
                        }
                    }
                }
            }
        }
    }
    
    /* 组合输出 / Combine output */
    sprintf_s(buffer, buffer_size, "%s | %s | %s%s", addr_str, bytes_str, asm_str, comment);
}

/* 显示帮助信息 / Show help message */
static void show_help(const char* program_name) {
    printf("Usage: %s <PE file> [options]\n\n", program_name);
    printf("Options:\n");
    printf("  -s, --strings    Enable string reference annotation\n");
    printf("  -f, --functions  Enable function detection\n");
    printf("  -x, --xrefs      Enable cross-reference\n");
    printf("  -c, --cfa        Enable control flow analysis using .pdata (skip data in .text)\n");
    printf("  -t, --test       Run performance tests (1-4)\n");
    printf("  -h, --help       Show this help message\n");
    printf("\nTest Modes:\n");
    printf("  1 = Pure decode performance\n");
    printf("  2 = Decode + format performance\n");
    printf("  3 = File output performance\n");
    printf("  4 = Cross-reference performance\n");
    printf("\nExamples:\n");
    printf("  %s ntoskrnl.exe\n", program_name);
    printf("  %s ntoskrnl.exe -s\n", program_name);
    printf("  %s ntoskrnl.exe -t 1\n", program_name);
}

/* 解析命令行参数 / Parse command line arguments */
/* 全局测试模式 / Global test mode */
static test_mode_t g_test_mode = TEST_MODE_DECODE_ONLY;

/* 测试函数前向声明 / Test function forward declarations */
static void test_decode_performance(code_sections_t* codeSections, LARGE_INTEGER freq);
static void test_decode_format_performance(code_sections_t* codeSections, LARGE_INTEGER freq);
static void test_file_output_performance(code_sections_t* codeSections, LARGE_INTEGER freq);
static void test_xref_performance(code_sections_t* codeSections, LARGE_INTEGER freq);
static void test_pdata_decode_performance(const char* file_path, LARGE_INTEGER freq);
static void test_aesni_avx_instructions(void);

static bool parse_args(int argc, char* argv[], const char** input_file, feature_flags_t* flags) {
    /* 默认值 / Default values - 默认不启用任何功能 */
    *input_file = NULL;
    flags->enable_strings = false;
    flags->enable_functions = false;
    flags->enable_xrefs = false;
    flags->enable_cfa = false;
    g_test_mode = TEST_MODE_NONE;
    
    if (argc < 2) {
        /* 无参数时使用默认值 / Use defaults when no arguments */
        return true;
    }
    
    /* 第一个参数必须是输入文件 / First argument must be input file */
    if (argv[1][0] != '-') {
        *input_file = argv[1];
    } else {
        /* 第一个参数是选项，使用默认文件 / First arg is option, use default file */
        /* 从索引1开始解析选项 / Parse options starting from index 1 */
        for (int i = 1; i < argc; i++) {
            if (strcmp(argv[i], "-s") == 0 || strcmp(argv[i], "--strings") == 0) {
                flags->enable_strings = true;
            } else if (strcmp(argv[i], "-f") == 0 || strcmp(argv[i], "--functions") == 0) {
                flags->enable_functions = true;
            } else if (strcmp(argv[i], "-x") == 0 || strcmp(argv[i], "--xrefs") == 0) {
                flags->enable_xrefs = true;
            } else if (strcmp(argv[i], "-c") == 0 || strcmp(argv[i], "--cfa") == 0) {
                flags->enable_cfa = true;
            } else if (strcmp(argv[i], "-t") == 0 || strcmp(argv[i], "--test") == 0) {
                /* 测试模式 / Test mode */
                if (i + 1 < argc) {
                    int test_num = atoi(argv[i + 1]);
                    if (test_num >= 1 && test_num <= 6) {
                        g_test_mode = (test_mode_t)test_num;
                    }
                    i++;
                }
            } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
                show_help(argv[0]);
                return false;
            } else {
                printf("[WARN] Unknown option: %s\n", argv[i]);
            }
        }
        return true;
    }
    
    /* 解析选项 / Parse options */
    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "-s") == 0 || strcmp(argv[i], "--strings") == 0) {
            flags->enable_strings = true;
        } else if (strcmp(argv[i], "-f") == 0 || strcmp(argv[i], "--functions") == 0) {
            flags->enable_functions = true;
        } else if (strcmp(argv[i], "-x") == 0 || strcmp(argv[i], "--xrefs") == 0) {
            flags->enable_xrefs = true;
        } else if (strcmp(argv[i], "-c") == 0 || strcmp(argv[i], "--cfa") == 0) {
            flags->enable_cfa = true;
        } else if (strcmp(argv[i], "-t") == 0 || strcmp(argv[i], "--test") == 0) {
            /* 测试模式 / Test mode */
            if (i + 1 < argc) {
                int test_num = atoi(argv[i + 1]);
                if (test_num >= 1 && test_num <= 6) {
                    g_test_mode = (test_mode_t)test_num;
                }
                i++;
            }
        } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            show_help(argv[0]);
            return false;
        } else {
            printf("[WARN] Unknown option: %s\n", argv[i]);
        }
    }
    
    return true;
}

int main(int argc, char* argv[]) {
    printf("[INFO] Starting DisasmTextSection...\n");
    
    /* 解析命令行参数 / Parse command line arguments */
    const char* input_file = NULL;
    feature_flags_t flags = {0};
    
    /* 解析命令行参数 / Parse command line arguments */
    if (!parse_args(argc, argv, &input_file, &flags)) {
        return 1;
    }
    
    /* 如果没有指定输入文件，默认使用 ntoskrnl.exe / If no input file specified, default to ntoskrnl.exe */
    if (!input_file) {
        // C:\\Windows\\System32\\
        //C:\Users\Administrator\Desktop
        input_file = "C:\\Users\\Administrator\\Desktop\\ntoskrnl.exe";
        printf("[INFO] No input file specified, using default: %s\n", input_file);
    }
    
    /* 读取所有代码段 / Read all code sections */
    code_sections_t codeSections = {0};
    if (!read_code_sections(input_file, &codeSections)) {
        printf("[ERROR] Failed to read code sections\n");
        return 1;
    }
    
    /* 读取 .pdata 段获取函数信息 / Read .pdata section to get function information */
    function_table_t funcTable = {0};
    function_table_init(&funcTable);
    ULONG64 pdataImageBase = 0;
    
    if (flags.enable_cfa) {
        printf("[INFO] Reading .pdata section for control flow analysis...\n");
        if (read_pdata_functions(input_file, &funcTable, &pdataImageBase)) {
            printf("[INFO] Loaded %d functions from .pdata\n", funcTable.count);
        } else {
            printf("[WARN] Failed to read .pdata, will decode entire sections\n");
        }
    }
    
    /* 运行性能测试 / Run performance tests */
    if (g_test_mode != TEST_MODE_NONE) {
        LARGE_INTEGER test_freq;
        QueryPerformanceFrequency(&test_freq);
        
        switch (g_test_mode) {
            case TEST_MODE_DECODE_ONLY:
                test_decode_performance(&codeSections, test_freq);
                break;
            case TEST_MODE_DECODE_FORMAT:
                test_decode_format_performance(&codeSections, test_freq);
                break;
            case TEST_MODE_FILE_OUTPUT:
                test_file_output_performance(&codeSections, test_freq);
                break;
            case TEST_MODE_XREFS:
                test_xref_performance(&codeSections, test_freq);
                break;
            case TEST_MODE_PDATA:
                test_pdata_decode_performance(input_file, test_freq);
                break;
            case TEST_MODE_AESNI_AVX:
                test_aesni_avx_instructions();
                break;
            default:
                break;
        }
        
        /* 释放资源并退出 / Cleanup and exit */
        function_table_free(&funcTable);
        for (DWORD i = 0; i < codeSections.count; i++) {
            free(codeSections.sections[i].data);
        }
        return 0;
    }
    
    /* 默认运行性能测试 / Run performance test by default */
    {
        LARGE_INTEGER test_freq;
        QueryPerformanceFrequency(&test_freq);
        test_pdata_decode_performance(input_file, test_freq);
        //test_decode_performance(&codeSections, test_freq);
        //test_decode_format_performance(&codeSections, test_freq);
    }
    
    /* 扫描字符串引用 / Scan string references */
    string_ref_table_t string_table = {0};
    if (flags.enable_strings) {
        string_ref_init(&string_table);
        string_ref_scan_pe(&string_table, input_file);
    }
    
    /* 初始化交叉引用表 / Initialize cross-reference table */
    xref_table_t xref_table = {0};
    LARGE_INTEGER xref_start_time = {0};
    if (flags.enable_xrefs) {
        xref_init(&xref_table);
        QueryPerformanceCounter(&xref_start_time);
    }
    
    /* 打开输出文件 / Open output file */
    FILE* output = NULL;
    errno_t err = fopen_s(&output, OUTPUT_FILE, "w");
    if (err != 0 || !output) {
        printf("[ERROR] Failed to open output file: %s\n", OUTPUT_FILE);
        for (DWORD i = 0; i < codeSections.count; i++) {
            free(codeSections.sections[i].data);
        }
        return 1;
    }
    
    /* 创建输出缓冲区 / Create output buffer */
    output_buffer_t* out_buf = output_buffer_create(output);
    if (!out_buf) {
        printf("[ERROR] Failed to create output buffer\n");
        fclose(output);
        for (DWORD i = 0; i < codeSections.count; i++) {
            free(codeSections.sections[i].data);
        }
        return 1;
    }
    
    /* 打开错误日志文件 / Open error log file */
    FILE* error_log = NULL;
    errno_t err2 = fopen_s(&error_log, ERROR_FILE, "w");
    if (err2 != 0 || !error_log) {
        printf("[ERROR] Failed to open error log file: %s\n", ERROR_FILE);
        output_buffer_free(out_buf);
        fclose(output);
        for (DWORD i = 0; i < codeSections.count; i++) {
            free(codeSections.sections[i].data);
        }
        return 1;
    }
    
    /* 创建错误日志缓冲区 / Create error log buffer */
    output_buffer_t* err_buf = output_buffer_create(error_log);
    if (!err_buf) {
        printf("[ERROR] Failed to create error log buffer\n");
        output_buffer_free(out_buf);
        fclose(error_log);
        fclose(output);
        for (DWORD i = 0; i < codeSections.count; i++) {
            free(codeSections.sections[i].data);
        }
        return 1;
    }
    
    /* 写入错误日志文件头 / Write error log header */
    output_buffer_printf(err_buf, "================================================================================\n");
    output_buffer_printf(err_buf, "  Disassembly Errors from: %s\n", input_file);
    output_buffer_printf(err_buf, "  Format: [Section] [Address] [Offset] [Bytes...] [Context]\n");
    output_buffer_printf(err_buf, "================================================================================\n\n");
    
    /* 写入文件头 / Write file header */
    output_buffer_printf(out_buf, "================================================================================\n");
    output_buffer_printf(out_buf, "  Disassembly of code sections from: %s\n", input_file);
    output_buffer_printf(out_buf, "  Total code sections: %d\n", codeSections.count);
    output_buffer_printf(out_buf, "================================================================================\n\n");
    
    /* 总计时开始 / Total timing start */
    LARGE_INTEGER total_start_time = {0};
    LARGE_INTEGER pdb_load_start = {0};
    LARGE_INTEGER pdb_load_end = {0};
    LARGE_INTEGER decode_end_time = {0};
    LARGE_INTEGER xref_end_time = {0};
    LARGE_INTEGER write_end_time = {0};
    LARGE_INTEGER freq = {0};
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&total_start_time);
    
    /* 预加载符号 / Pre-load symbols */
    QueryPerformanceCounter(&pdb_load_start);
    symbol_cache_t* global_sym_cache = NULL;
    {
        global_sym_cache = (symbol_cache_t*)malloc(sizeof(symbol_cache_t));
        if (global_sym_cache) {
            symbol_cache_init(global_sym_cache);
            
            /* 尝试加载 PDB 符号 / Try to load PDB symbols */
            char guid[64] = {0};
            DWORD age = 0;
            char pdb_name[MAX_PATH] = {0};
            
            if (symbol_get_pdb_info_from_pe(input_file, guid, sizeof(guid), &age, pdb_name, sizeof(pdb_name))) {
                const char* symbol_path = "C:\\mysymbol";
                
                /* 设置符号搜索路径 / Set symbol search path */
                char search_path[MAX_PATH * 2];
                snprintf(search_path, sizeof(search_path), "SRV*%s*http://msdl.microsoft.com/download/symbols", symbol_path);
                SymSetSearchPath(GetCurrentProcess(), search_path);
                
                /* 加载 PDB / Load PDB */
                pdb_parser_t pdb = pdb_parser_load_from_module(input_file, symbol_path);
                if (pdb) {
                    /* 插入符号到缓存并获取数量 / Insert symbols to cache and get count */
                    symbol_cache_insert_from_pdb(global_sym_cache, pdb);
                    pdb_parser_close(pdb);
                }
            }
        }
    }
    QueryPerformanceCounter(&pdb_load_end);
    double pdb_load_ms = ((double)(pdb_load_end.QuadPart - pdb_load_start.QuadPart) * 1000.0) / freq.QuadPart;
    printf("[INFO] PDB loaded in %.2f ms\n", pdb_load_ms);
    
    /* 反汇编循环 / Disassembly loop */
    disasm_inst_t inst;
    ULONG64 total_instruction_count = 0;
    ULONG64 total_error_count = 0;
    
    /* 解码计时 / Decode timing */
    LARGE_INTEGER decode_start_time = {0};
    LARGE_INTEGER format_start_time = {0};
    QueryPerformanceCounter(&decode_start_time);
    
    /* 分段统计变量 / Segmented statistics variables */
    double total_decode_only_ms = 0;      /* 纯解码时间 / Pure decode time */
    double total_format_only_ms = 0;      /* 纯格式化时间 / Pure format time */
    
    /* 遍历所有代码段 / Iterate through all code sections */
    for (DWORD secIdx = 0; secIdx < codeSections.count; secIdx++) {
        section_info_t* section = &codeSections.sections[secIdx];
        
        /* 每个段的统计信息 / Per-section statistics */
        ULONG64 section_instruction_count = 0;
        ULONG64 section_error_count = 0;
        
        output_buffer_printf(out_buf, "\n================================================================================\n");
        output_buffer_printf(out_buf, "  Section: %s\n", section->name);
        output_buffer_printf(out_buf, "  Virtual Address: 0x%016llX\n", section->virtualAddress);
        output_buffer_printf(out_buf, "  Section Size: 0x%08X (%u bytes)\n", section->size, section->size);
        output_buffer_printf(out_buf, "================================================================================\n\n");
        output_buffer_printf(out_buf, "%-16s | %-48s | %s\n", "Address", "Bytes", "Disassembly");
        output_buffer_printf(out_buf, "--------------------------------------------------------------------------------\n");
        
        /* 创建解码器上下文 / Create decoder context */
        disasm_decoder_ctx_t ctx;
        disasm_decode_status_t status = disasm_decoder_init(&ctx, section->data, section->size,
                                                             section->virtualAddress, DISASM_MODE_X64);
        if (status != DISASM_DECODE_OK) {
            printf("[ERROR] Failed to initialize decoder for section %s: %d\n", section->name, status);
            continue;
        }
        
        /* 设置全局符号缓存 / Set global symbol cache */
        if (global_sym_cache) {
            ctx.symCache = global_sym_cache;
            disasm_decoder_set_resolve_symbols(&ctx, DISASM_TRUE);
        }
        
        /* 分配输出行缓存 / Allocate output line cache */
        output_line_t* line_cache = NULL;
        DWORD line_count = 0;
        /* 根据代码段大小估算缓存容量（假设平均指令长度8字节）/ Estimate capacity based on section size (avg 8 bytes per instruction) */
        DWORD line_capacity = section->size / 4;  /* 保守估计：平均4字节一条指令 / Conservative: 4 bytes per instruction */
        if (line_capacity < 10000) line_capacity = 10000;  /* 最小1万行 / Minimum 10K lines */
        if (line_capacity > 10000000) line_capacity = 10000000;  /* 最大1000万行 / Maximum 10M lines */
        
        if (flags.enable_xrefs) {
            line_cache = (output_line_t*)calloc(line_capacity, sizeof(output_line_t));
            if (!line_cache) {
                /* 如果大缓存分配失败，尝试小缓存 / If large cache fails, try smaller */
                line_capacity = 100000;
                line_cache = (output_line_t*)calloc(line_capacity, sizeof(output_line_t));
                if (!line_cache) {
                    line_capacity = 10000;
                    line_cache = (output_line_t*)calloc(line_capacity, sizeof(output_line_t));
                    if (!line_cache) {
                        printf("[WARNING] Failed to allocate line cache, disabling xrefs for this section\n");
                        flags.enable_xrefs = false;
                    }
                }
            }
        }
        
        /* 反汇编缓冲区（定义在循环外，避免重复分配栈空间）/ Disassembly buffer (outside loop to avoid stack reallocation) */
        char disasm_line[512];
        
        /* 反汇编当前段 - 单遍扫描，缓存结果 / Disassemble current section - single pass with caching */
        while (disasm_decoder_remaining(&ctx) > 0) {
            /* 获取当前地址（解码前）/ Get current address (before decode) */
            ULONG64 current_offset = disasm_decoder_offset(&ctx);
            ULONG64 va = section->virtualAddress + current_offset;
            
            /* 如果启用了控制流分析，检查地址是否在函数范围内 */
            /* If control flow analysis is enabled, check if address is within function range */
            if (flags.enable_cfa && funcTable.count > 0) {
                if (!function_table_contains(&funcTable, va)) {
                    /* 不在任何函数范围内，跳过这个地址 */
                    /* Not within any function, skip this address */
                    /* 跳过到下一个可能的函数开始位置（简单跳过1字节） */
                    /* Skip to next possible function start (simple 1 byte skip) */
                    disasm_decoder_skip(&ctx, 1);
                    continue;
                }
            }
            
            /* 清理指令结构体 / Clear instruction structure */
            memset(&inst, 0, sizeof(disasm_inst_t));
            inst.copyBytes = 1;  /* 启用字节复制 / Enable byte copying */
            
            /* 纯解码计时开始 / Pure decode timing start */
            LARGE_INTEGER decode_inst_start = {0};
            QueryPerformanceCounter(&decode_inst_start);
        
        /* 解码指令 / Decode instruction */
        status = disasm_decode_Fast(&ctx, &inst);
        
        /* 纯解码计时结束 / Pure decode timing end */
        LARGE_INTEGER decode_inst_end = {0};
        QueryPerformanceCounter(&decode_inst_end);
        total_decode_only_ms += ((double)(decode_inst_end.QuadPart - decode_inst_start.QuadPart) * 1000.0) / freq.QuadPart;
        
        /* 使用解码器计算的地址 / Use address calculated by decoder */
        ULONG64 inst_va = (status == DISASM_DECODE_OK) ? inst.address : va;
        
        if (status == DISASM_DECODE_OK) {
            /* 分析交叉引用（收集跳转目标）/ Analyze cross-reference (collect branch targets) */
            if (flags.enable_xrefs) {
                xref_analyze_inst(&xref_table, &inst, inst_va);
            }
            
            /* 格式化计时开始 / Format timing start */
            LARGE_INTEGER format_inst_start = {0};
            QueryPerformanceCounter(&format_inst_start);
            
            /* 格式化反汇编行 / Format disassembly line */
            if (flags.enable_strings) {
                format_instruction(disasm_line, sizeof(disasm_line), &inst, inst_va, 
                                   &string_table, true);
            } else if (global_sym_cache) {
                /* 使用带符号的格式化 / Use symbol-aware formatting */
                format_instruction_ultrafast_sym(disasm_line, sizeof(disasm_line), &inst, inst_va, global_sym_cache);
            } else {
                format_instruction_ultrafast(disasm_line, sizeof(disasm_line), &inst, inst_va);
            }
            
            /* 格式化计时结束 / Format timing end */
            LARGE_INTEGER format_inst_end = {0};
            QueryPerformanceCounter(&format_inst_end);
            total_format_only_ms += ((double)(format_inst_end.QuadPart - format_inst_start.QuadPart) * 1000.0) / freq.QuadPart;
            
            if (flags.enable_xrefs && line_cache) {
                /* 扩展缓存 / Expand cache if needed */
                if (line_count >= line_capacity) {
                    line_capacity *= 2;
                    output_line_t* new_cache = (output_line_t*)realloc(line_cache, line_capacity * sizeof(output_line_t));
                    if (!new_cache) {
                        /* 扩展失败，直接输出 / Expansion failed, output directly */
                        free(line_cache);
                        line_cache = NULL;
                        fprintf(output, "%s", disasm_line);
                    } else {
                        line_cache = new_cache;
                        memset(&line_cache[line_count], 0, (line_capacity - line_count) * sizeof(output_line_t));
                    }
                }
                
                if (line_cache) {
                    /* 缓存当前行 / Cache current line */
                    line_cache[line_count].address = inst_va;
                    line_cache[line_count].disasm_line = _strdup(disasm_line);
                    line_cache[line_count].target_marker = NULL;
                    line_count++;
                }
            } else {
                /* 无缓存，直接输出 / No caching, output directly */
                output_buffer_puts(out_buf, disasm_line);
            }
            
            section_instruction_count++;
            total_instruction_count++;
        } else {
            /* 解码失败，分析是否为数据区域 / Decode failed, analyze if data region */
            BYTE error_bytes[32];
            int bytes_to_read = (int)(section->size - current_offset);
            if (bytes_to_read > 32) bytes_to_read = 32;
            if (bytes_to_read < 0) bytes_to_read = 0;
            
            for (int i = 0; i < bytes_to_read; i++) {
                error_bytes[i] = section->data[current_offset + i];
            }
            
            /* 判断是否为数据 / Determine if this is data */
            BOOL is_data = FALSE;
            const char* data_type = "";
            int skip_bytes = 1;
            
            if (bytes_to_read >= 1) {
                /* 检查是否全是零 / Check if all zeros */
                BOOL all_zero = TRUE;
                for (int i = 0; i < bytes_to_read && i < 16; i++) {
                    if (error_bytes[i] != 0) {
                        all_zero = FALSE;
                        break;
                    }
                }
                if (all_zero) {
                    is_data = TRUE;
                    data_type = "Data padding (zeros)";
                    skip_bytes = (bytes_to_read >= 16) ? 16 : bytes_to_read;
                }
                /* 检查是否是INT3填充 / Check if INT3 padding */
                else if (error_bytes[0] == 0xCC) {
                    int cc_count = 0;
                    while (cc_count < bytes_to_read && error_bytes[cc_count] == 0xCC) cc_count++;
                    if (cc_count >= 4) {
                        is_data = TRUE;
                        data_type = "INT3 padding";
                        skip_bytes = cc_count;
                    }
                }
                /* 检查是否是NOP填充 / Check if NOP padding */
                else if (error_bytes[0] == 0x90) {
                    int nop_count = 0;
                    while (nop_count < bytes_to_read && error_bytes[nop_count] == 0x90) nop_count++;
                    if (nop_count >= 4) {
                        is_data = TRUE;
                        data_type = "NOP padding";
                        skip_bytes = nop_count;
                    }
                }
                /* 检查是否可能是字符串数据 / Check if possible string data */
                else if (error_bytes[0] >= 0x20 && error_bytes[0] <= 0x7E) {
                    int str_len = 0;
                    while (str_len < bytes_to_read && 
                           ((error_bytes[str_len] >= 0x20 && error_bytes[str_len] <= 0x7E) || 
                            error_bytes[str_len] == 0)) str_len++;
                    if (str_len >= 4) {
                        is_data = TRUE;
                        data_type = "String data";
                        skip_bytes = str_len;
                    }
                }
                /* 检查是否可能是跳转表 / Check if possible jump table */
                else if (bytes_to_read >= 8 && (current_offset % 4 == 0)) {
                    /* 检查是否看起来像地址表 / Check if looks like address table */
                    BOOL looks_like_table = TRUE;
                    for (int i = 0; i < 8 && i < bytes_to_read; i += 4) {
                        /* 简单启发：检查是否可能是有效的内核地址 / Simple heuristic: check if could be valid kernel address */
                        if (error_bytes[i+3] != 0x01 && error_bytes[i+3] != 0x00) {
                            looks_like_table = FALSE;
                            break;
                        }
                    }
                    if (looks_like_table) {
                        is_data = TRUE;
                        data_type = "Jump table";
                        skip_bytes = (bytes_to_read >= 16) ? 16 : (bytes_to_read & ~3);
                    }
                }
                /* 检查是否可能是未初始化数据 / Check if possible uninitialized data */
                else if (error_bytes[0] == 0xFF) {
                    int ff_count = 0;
                    while (ff_count < bytes_to_read && error_bytes[ff_count] == 0xFF) ff_count++;
                    if (ff_count >= 4) {
                        is_data = TRUE;
                        data_type = "Uninitialized data";
                        skip_bytes = ff_count;
                    }
                }
            }
            
            if (is_data) {
                /* 是数据，打印字节 / Is data, print bytes */
                output_buffer_printf(out_buf, "%016llX | ", inst_va);
                int print_bytes = (skip_bytes > 16) ? 16 : skip_bytes;
                for (int i = 0; i < print_bytes; i++) {
                    output_buffer_printf(out_buf, "%02X ", error_bytes[i]);
                }
                if (skip_bytes > 16) {
                    output_buffer_printf(out_buf, "... ");
                }
                output_buffer_printf(out_buf, "| ; %s (%d bytes)\n", data_type, skip_bytes);
                
                /* 记录到错误日志 / Log to error file */
                output_buffer_printf(err_buf, "[%s] %016llX %08llX ", section->name, inst_va, current_offset);
                for (int i = 0; i < print_bytes && i < 16; i++) {
                    output_buffer_printf(err_buf, "%02X ", error_bytes[i]);
                }
                output_buffer_printf(err_buf, "; %s (%d bytes)\n", data_type, skip_bytes);
                
                /* 跳过数据块 / Skip data block */
                disasm_decoder_skip(&ctx, skip_bytes);
                section_instruction_count++;  /* 数据块也算作一个条目 / Count data block as an entry */
                total_instruction_count++;
            } else {
                /* 不是数据，是真正的解码错误 / Not data, real decode error */
                output_buffer_printf(out_buf, "%016llX | ?? | ; Decode error\n", inst_va);
                
                /* 记录错误 / Log error */
                output_buffer_printf(err_buf, "[%s] %016llX %08llX ", section->name, inst_va, current_offset);
                for (int i = 0; i < bytes_to_read && i < 16; i++) {
                    output_buffer_printf(err_buf, "%02X ", error_bytes[i]);
                }
                output_buffer_printf(err_buf, "; Unknown code or data\n");
                
                /* 跳过一个字节 / Skip one byte */
                disasm_decoder_skip(&ctx, 1);
                section_error_count++;
                total_error_count++;
            }
        }
        }  /* end while */
        
        /* 输出缓存的行（带目标标记）/ Output cached lines with target markers */
        if (flags.enable_xrefs && line_cache && line_count > 0) {
            for (DWORD i = 0; i < line_count; i++) {
                /* 检查是否是跳转目标 / Check if this is a jump target */
                DWORD ref_count = 0, type_mask = 0;
                if (xref_get_target_info_fast(&xref_table, line_cache[i].address, &ref_count, &type_mask)) {
                    /* 构建标记字符串 / Build marker string */
                    char markers[16] = "";
                    int pos = 0;
                    if (type_mask & 0x01) markers[pos++] = 'c';  /* XREF_CALL - call */
                    if (type_mask & 0x02) markers[pos++] = 'j';  /* XREF_JUMP - jump */
                    if (type_mask & 0x04) markers[pos++] = 'j';  /* XREF_JCC - conditional jump */
                    markers[pos] = '\0';
                    
                    output_buffer_printf(out_buf, "; <<< TARGET [%s] %lu refs", markers, ref_count);
                    
                    /* 获取并显示引用源地址 / Get and display source addresses */
                    xref_entry_t refs[8];  /* 最多显示8个引用 / Show up to 8 refs */
                    DWORD found = xref_find_to(&xref_table, line_cache[i].address, refs, 8);
                    if (found > 0) {
                        output_buffer_printf(out_buf, " from:");
                        for (DWORD j = 0; j < found && j < 4; j++) {  /* 最多显示4个 / Show up to 4 */
                            output_buffer_printf(out_buf, " %016llX", refs[j].from);
                        }
                        if (ref_count > 4) {
                            output_buffer_printf(out_buf, " ... (%lu more)", ref_count - 4);
                        }
                    }
                    output_buffer_printf(out_buf, "\n");
                }
                
                /* 输出反汇编行 / Output disassembly line */
                output_buffer_puts(out_buf, line_cache[i].disasm_line);
                
                /* 释放缓存的字符串 / Free cached strings */
                free(line_cache[i].disasm_line);
                free(line_cache[i].target_marker);
            }
            
            /* 释放缓存数组 / Free cache array */
            free(line_cache);
            line_cache = NULL;
        }
        
        /* 输出当前段的统计信息 / Output section statistics */
        output_buffer_printf(out_buf, "--------------------------------------------------------------------------------\n");
        output_buffer_printf(out_buf, "  Section %s Summary: %llu instructions, %llu decode errors\n", 
                section->name, section_instruction_count, section_error_count);
        output_buffer_printf(out_buf, "================================================================================\n");
        
        /* 注意：不清理符号缓存，因为它是全局共享的 / Note: don't cleanup symCache as it's shared globally */
        ctx.symCache = NULL;  /* 避免重复释放 / Avoid double free */
    }  /* end for each section */
    
    /* 解码完成计时 / Decode complete timing */
    QueryPerformanceCounter(&decode_end_time);
    double decode_time_ms = ((double)(decode_end_time.QuadPart - decode_start_time.QuadPart) * 1000.0) / freq.QuadPart;
    double decode_time_sec = decode_time_ms / 1000.0;
    double mips = (decode_time_sec > 0) ? ((double)total_instruction_count / decode_time_sec / 1000000.0) : 0;  /* Million instructions per second */
    
    /* 生成交叉引用报告 / Generate cross-reference report */
    if (flags.enable_xrefs) {
        QueryPerformanceCounter(&xref_end_time);
        double xref_time_ms = ((double)(xref_end_time.QuadPart - xref_start_time.QuadPart) * 1000.0) / freq.QuadPart;
        output_buffer_printf(out_buf, "\n; Cross-reference analysis time: %.2f ms\n", xref_time_ms);
        /* 先刷新缓冲区，然后 xref_generate_report 直接写入文件 / Flush buffer first, then xref_generate_report writes directly to file */
        output_buffer_flush(out_buf);
        xref_generate_report(&xref_table, output);
    } else {
        xref_end_time = decode_end_time;
    }
    
    /* 刷新缓冲区 / Flush buffer */
    LARGE_INTEGER flush_start = {0};
    QueryPerformanceCounter(&flush_start);
    output_buffer_flush(out_buf);
    
    /* 文件写入完成计时 / File write complete timing */
    QueryPerformanceCounter(&write_end_time);
    double write_time_ms = ((double)(write_end_time.QuadPart - xref_end_time.QuadPart) * 1000.0) / freq.QuadPart;
    double flush_time_ms = ((double)(write_end_time.QuadPart - flush_start.QuadPart) * 1000.0) / freq.QuadPart;
    
    /* 总耗时 / Total time */
    double total_time_ms = ((double)(write_end_time.QuadPart - total_start_time.QuadPart) * 1000.0) / freq.QuadPart;
    
    /* 计算分段统计 / Calculate segmented statistics */
    double decode_only_sec = total_decode_only_ms / 1000.0;
    double format_only_sec = total_format_only_ms / 1000.0;
    double decode_plus_format_ms = total_decode_only_ms + total_format_only_ms;
    double decode_plus_format_sec = decode_plus_format_ms / 1000.0;
    
    double mips_pure_decode = (decode_only_sec > 0) ? ((double)total_instruction_count / decode_only_sec / 1000000.0) : 0;
    double mips_decode_format = (decode_plus_format_sec > 0) ? ((double)total_instruction_count / decode_plus_format_sec / 1000000.0) : 0;
    
    /* 控制台输出统计 / Console output statistics */
    printf("\n");
    printf("[INFO] Performance Summary:\n");
    printf("       PDB Load:           %10.2f ms\n", pdb_load_ms);
    printf("       ----------------------------------------\n");
    printf("       Pure Decode:        %10.2f ms (%.2f MIPS)\n", total_decode_only_ms, mips_pure_decode);
    printf("       Format Only:        %10.2f ms\n", total_format_only_ms);
    printf("       Decode+Format:      %10.2f ms (%.2f MIPS)\n", decode_plus_format_ms, mips_decode_format);
    printf("       ----------------------------------------\n");
    printf("       Total Decode:       %10.2f ms (%.2f MIPS)\n", decode_time_ms, mips);
    printf("       Write File:         %10.2f ms\n", write_time_ms);
    printf("       Total:         %10.2f ms\n", total_time_ms);
    printf("       Instructions:  %10llu\n", total_instruction_count);
    
    /* 写入统计信息到文件 / Write statistics to file */
    output_buffer_printf(out_buf, "\n================================================================================\n");
    output_buffer_printf(out_buf, "  Disassembly Complete\n");
    output_buffer_printf(out_buf, "================================================================================\n");
    output_buffer_printf(out_buf, "  Total instructions: %llu\n", total_instruction_count);
    output_buffer_printf(out_buf, "  Total decode errors: %llu\n", total_error_count);
    output_buffer_printf(out_buf, "  PDB Load time: %.2f ms\n", pdb_load_ms);
    output_buffer_printf(out_buf, "  Decode time: %.2f ms (%.2f MIPS)\n", decode_time_ms, mips);
    output_buffer_printf(out_buf, "  Write file time: %.2f ms\n", write_time_ms);
    output_buffer_printf(out_buf, "  Total time: %.2f ms\n", total_time_ms);
    output_buffer_printf(out_buf, "================================================================================\n");
    
    /* 写入错误日志尾部 / Write error log footer */
    output_buffer_printf(err_buf, "\n================================================================================\n");
    output_buffer_printf(err_buf, "  Total decode errors: %llu\n", total_error_count);
    output_buffer_printf(err_buf, "================================================================================\n");
    output_buffer_printf(err_buf, "\nNotes:\n");
    output_buffer_printf(err_buf, "  - Data padding (zeros): Section alignment padding\n");
    output_buffer_printf(err_buf, "  - INT3 padding (0xCC): Debug breakpoint padding\n");
    output_buffer_printf(err_buf, "  - NOP padding (0x90): Code alignment padding\n");
    output_buffer_printf(err_buf, "  - String data: ASCII string in code section\n");
    output_buffer_printf(err_buf, "  - Jump table: Function pointer table\n");
    output_buffer_printf(err_buf, "  - Uninitialized data: Zero or 0xFF filled data\n");
    output_buffer_printf(err_buf, "  - Unknown code or data: May need manual analysis\n");
    
    /* 清理 / Cleanup */
    output_buffer_free(out_buf);
    output_buffer_free(err_buf);
    fclose(output);
    fclose(error_log);
    
    /* 释放所有段数据 / Free all section data */
    for (DWORD i = 0; i < codeSections.count; i++) {
        free(codeSections.sections[i].data);
    }
    
    /* 清理全局符号缓存 / Cleanup global symbol cache */
    if (global_sym_cache) {
        symbol_cache_cleanup(global_sym_cache);
        free(global_sym_cache);
    }
    
    printf("[OK] Done\n");
    
    /* 清理字符串引用表 / Cleanup string reference table */
    if (flags.enable_strings) {
        string_ref_cleanup(&string_table);
    }
    
    /* 清理交叉引用表 / Cleanup cross-reference table */
    if (flags.enable_xrefs) {
        xref_cleanup(&xref_table);
    }
    
    return 0;
}

/* ============================================================================
 * 性能测试函数 / Performance Test Functions
 * ============================================================================ */

/* 测试1: 纯解码性能测试（标准 vs Fast）/ Test 1: Pure decode performance (standard vs Fast) */
static void test_decode_performance(code_sections_t* codeSections, LARGE_INTEGER freq) {
    printf("\n[TEST 1] Pure Decode Performance Test\n");
    printf("========================================\n");
    fflush(stdout);

    disasm_inst_t inst = {0};
    ULONG64 total_instructions = 0;
    
    LARGE_INTEGER start, end;
    double time_ms = 0, mips = 0;
    
    /* 测试1a: 标准解码 / Test 1a: Standard decode */
    printf("\n[1a] Standard Decode:\n");
    total_instructions = 0;
    QueryPerformanceCounter(&start);
    
    for (DWORD secIdx = 0; secIdx < codeSections->count; secIdx++) {
        section_info_t* section = &codeSections->sections[secIdx];
        disasm_decoder_ctx_t ctx;
        disasm_decode_status_t status = disasm_decoder_init(&ctx, section->data, section->size,
                                                             section->virtualAddress, DISASM_MODE_X64);
        if (status != DISASM_DECODE_OK) continue;
        
        while (disasm_decoder_remaining(&ctx) > 0) {
           
            disasm_decode_Fast(&ctx, &inst);  /* 使用标准解码 / Use standard decode */
            total_instructions++;
        }
    }
    
    QueryPerformanceCounter(&end);
    time_ms = ((double)(end.QuadPart - start.QuadPart) * 1000.0) / freq.QuadPart;
    mips = (time_ms > 0) ? ((double)total_instructions / (time_ms / 1000.0) / 1000000.0) : 0;
    printf("       Instructions: %llu\n", total_instructions);
    printf("       Time:         %.2f ms\n", time_ms);
    printf("       Speed:        %.2f MIPS\n", mips);
    
    /* 测试1b: disasm_decode_Fast 快速解码 / Test 1b: disasm_decode_Fast decode */
    printf("\n[1b] disasm_decode_Fast:\n");
    total_instructions = 0;

    QueryPerformanceCounter(&start);

    for (DWORD secIdx = 0; secIdx < codeSections->count; secIdx++) {
        section_info_t* section = &codeSections->sections[secIdx];

        disasm_decoder_ctx_t ctx;
        disasm_decode_status_t status = disasm_decoder_init(&ctx, section->data, section->size,
                                                             section->virtualAddress, DISASM_MODE_X64);
        if (status != DISASM_DECODE_OK) continue;

        while (disasm_decoder_remaining(&ctx) > 0) {
            disasm_decode_Fast(&ctx, &inst);
            total_instructions++;
        }
    }

    QueryPerformanceCounter(&end);
    time_ms = ((double)(end.QuadPart - start.QuadPart) * 1000.0) / freq.QuadPart;
    mips = (time_ms > 0) ? ((double)total_instructions / (time_ms / 1000.0) / 1000000.0) : 0;
    printf("       Instructions: %llu\n", total_instructions);
    printf("       Time:         %.2f ms\n", time_ms);
    printf("       Speed:        %.2f MIPS\n", mips);
    
    /* 测试1c: 批量解码 / Test 1c: Batch decode */
    printf("\n[1c] Batch Decode (disasm_decode_fast_batch):\n");
    total_instructions = 0;
    
    #define BATCH_SIZE 256
    disasm_inst_t batch_insts[BATCH_SIZE];
    
    QueryPerformanceCounter(&start);
    
    for (DWORD secIdx = 0; secIdx < codeSections->count; secIdx++) {
        section_info_t* section = &codeSections->sections[secIdx];
        disasm_decoder_ctx_t ctx;
        disasm_decode_status_t status = disasm_decoder_init(&ctx, section->data, section->size,
                                                             section->virtualAddress, DISASM_MODE_X64);
        if (status != DISASM_DECODE_OK) continue;
        
        while (disasm_decoder_remaining(&ctx) > 0) {
            disasm_u64 decoded_count = 0;
            disasm_decode_fast_batch(&ctx, batch_insts, BATCH_SIZE, &decoded_count);
            total_instructions += decoded_count;
        }
    }
    
    QueryPerformanceCounter(&end);
    time_ms = ((double)(end.QuadPart - start.QuadPart) * 1000.0) / freq.QuadPart;
    mips = (time_ms > 0) ? ((double)total_instructions / (time_ms / 1000.0) / 1000000.0) : 0;
    printf("       Instructions: %llu\n", total_instructions);
    printf("       Batch size:   %d\n", BATCH_SIZE);
    printf("       Time:         %.2f ms\n", time_ms);
    printf("       Speed:        %.2f MIPS\n", mips);
    
    /* 测试1d: 单解码速度测试（实际场景）/ Test 1d: Single decode speed test (real scenario) */
    printf("\n[1d] Single Decode Speed (Real Scenario):\n");
    printf("       Testing single instruction decode speed using actual code sections...\n");

    /* 先收集所有指令数据到缓存（模拟实际场景）/ Collect all instructions to cache first */
    typedef struct {
        BYTE bytes[16];
        int length;
        ULONG64 address;
    } cached_inst_t;

    cached_inst_t* inst_cache = NULL;
    size_t inst_cache_capacity = 100000;
    size_t inst_cache_count = 0;
    inst_cache = (cached_inst_t*)malloc(inst_cache_capacity * sizeof(cached_inst_t));

    if (inst_cache) {
        /* 第一遍：收集所有指令 / First pass: collect all instructions */
        for (DWORD secIdx = 0; secIdx < codeSections->count; secIdx++) {
            section_info_t* section = &codeSections->sections[secIdx];
            disasm_decoder_ctx_t ctx;
            disasm_decode_status_t status = disasm_decoder_init(&ctx, section->data, section->size,
                                                                 section->virtualAddress, DISASM_MODE_X64);
            if (status != DISASM_DECODE_OK) continue;

            inst.copyBytes = 1;  /* 启用字节复制 / Enable byte copying */
            while (disasm_decoder_remaining(&ctx) > 0) {
               // memset(&inst, 0, sizeof(disasm_inst_t));
                if (disasm_decode_Fast(&ctx, &inst) == DISASM_DECODE_OK) {
                    if (inst_cache_count >= inst_cache_capacity) {
                        inst_cache_capacity *= 2;
                        cached_inst_t* new_cache = (cached_inst_t*)realloc(inst_cache, inst_cache_capacity * sizeof(cached_inst_t));
                        if (!new_cache) break;
                        inst_cache = new_cache;
                    }
                    /* 保存指令数据 / Save instruction data */
                    int len = inst.length < 16 ? inst.length : 16;
                    memcpy(inst_cache[inst_cache_count].bytes, inst.bytes, len);
                    inst_cache[inst_cache_count].length = len;
                    inst_cache[inst_cache_count].address = inst.address;
                    inst_cache_count++;
                }
            }
        }

        printf("       Cached %zu instructions for testing\n", inst_cache_count);

        /* 第二遍：将指令字节连接成连续缓冲区，只初始化一次，连续解码 */
        /* 这样可以消除初始化开销，测试真实的连续解码速度 */
        
        /* 计算总字节数 / Calculate total bytes */
        size_t total_bytes = 0;
        for (size_t i = 0; i < inst_cache_count; i++) {
            total_bytes += inst_cache[i].length;
        }
        
        /* 分配连续缓冲区 / Allocate contiguous buffer */
        BYTE* concat_buffer = (BYTE*)malloc(total_bytes);
        if (!concat_buffer) {
            printf("       [ERROR] Failed to allocate concatenated buffer\n");
            free(inst_cache);
            return;
        }
        
        /* 将指令字节复制到连续缓冲区 / Copy instruction bytes to contiguous buffer */
        size_t offset = 0;
        for (size_t i = 0; i < inst_cache_count; i++) {
            memcpy(concat_buffer + offset, inst_cache[i].bytes, inst_cache[i].length);
            offset += inst_cache[i].length;
        }
        
        /* 测试解码速度：只初始化一次，连续解码所有指令 */
        int iterations = 10;
        double total_decode_time_ms = 0;
        ULONG64 total_decoded = 0;

        for (int iter = 0; iter < iterations; iter++) {
            disasm_decoder_ctx_t ctx;
            disasm_decode_status_t status = disasm_decoder_init(&ctx, concat_buffer, total_bytes, 0x1000, DISASM_MODE_X64);
            if (status != DISASM_DECODE_OK) continue;
            
            QueryPerformanceCounter(&start);

            while (disasm_decoder_remaining(&ctx) > 0) {
                disasm_inst_t test_inst;
                disasm_decode_Fast(&ctx, &test_inst);
                total_decoded++;
            }

            QueryPerformanceCounter(&end);
            total_decode_time_ms += ((double)(end.QuadPart - start.QuadPart) * 1000.0) / freq.QuadPart;
        }

        double avg_decode_time_ms = total_decode_time_ms / iterations;
        double avg_ns_per_inst = (avg_decode_time_ms * 1000000.0) / inst_cache_count;
        double mips_single = (avg_decode_time_ms > 0) ?
            ((double)(inst_cache_count * iterations) / (total_decode_time_ms / 1000.0) / 1000000.0) : 0;

        printf("       Total bytes:    %zu\n", total_bytes);
        printf("       Iterations:     %d\n", iterations);
        printf("       Avg Time:       %.2f ms\n", avg_decode_time_ms);
        printf("       Avg per inst:   %.2f ns\n", avg_ns_per_inst);
        printf("       Speed:          %.2f MIPS\n", mips_single);

        free(concat_buffer);
        free(inst_cache);
    } else {
        printf("       [ERROR] Failed to allocate instruction cache\n");
    }
}

/* 测试2: 解码+格式化性能测试 / Test 2: Decode + Format performance */
static void test_decode_format_performance(code_sections_t* codeSections, LARGE_INTEGER freq) {
    printf("\n[TEST 2] Decode + Format Performance Test\n");
    printf("============================================\n");
    
    disasm_inst_t inst;
    char disasm_line[256];
    ULONG64 total_instructions = 0;
    
    /* 预初始化格式化器上下文 / Pre-init formatter context */
    disasm_format_opts_t opts = disasm_format_opts_default();
    opts.showAddress = DISASM_FALSE;
    opts.showBytes = DISASM_FALSE;
    opts.showMnemonic = DISASM_TRUE;
    opts.showOperands = DISASM_TRUE;
    opts.uppercase = DISASM_FALSE;
    opts.hexPrefix = DISASM_FALSE;
    
    disasm_formatter_ctx_t fmt_ctx;
    
    /* 测试: 对比两种地址格式化方式 / Compare two address formatting methods */
    printf("\n[2x] Address Formatting Comparison:\n");
    
    /* 测试2a: 每次调用init / Test 2a: Call init each time */
    printf("\n[2a] Decode + Format (init each time):\n");
    LARGE_INTEGER start, end;
    QueryPerformanceCounter(&start);
    
    for (DWORD secIdx = 0; secIdx < codeSections->count; secIdx++) {
        section_info_t* section = &codeSections->sections[secIdx];
        disasm_decoder_ctx_t ctx;
        disasm_decode_status_t status = disasm_decoder_init(&ctx, section->data, section->size,
                                                             section->virtualAddress, DISASM_MODE_X64);
        if (status != DISASM_DECODE_OK) continue;
        disasm_formatter_init(&fmt_ctx, disasm_line, sizeof(disasm_line), &opts);
        while (disasm_decoder_remaining(&ctx) > 0) {
            if (disasm_decode_Fast(&ctx, &inst) == DISASM_DECODE_OK) {
                fmt_ctx.length = 0;
                disasm_format(&fmt_ctx, &inst);
                total_instructions++;
            }
        }
    }
    
    QueryPerformanceCounter(&end);
    double time_ms = ((double)(end.QuadPart - start.QuadPart) * 1000.0) / freq.QuadPart;
    double mips = (time_ms > 0) ? ((double)total_instructions / (time_ms / 1000.0) / 1000000.0) : 0;
    printf("       Instructions: %llu\n", total_instructions);
    printf("       Time:         %.2f ms\n", time_ms);
    printf("       Speed:        %.2f MIPS\n", mips);
    
    /* 测试2b: 只初始化一次，循环内重置 / Test 2b: Init once, reset in loop */
    printf("\n[2b] Decode + Format (init once, reset length):\n");
    total_instructions = 0;
    
    /* 循环外初始化一次 / Initialize once outside loop */
    disasm_formatter_init(&fmt_ctx, disasm_line, sizeof(disasm_line), &opts);
    
    QueryPerformanceCounter(&start);
    
    for (DWORD secIdx = 0; secIdx < codeSections->count; secIdx++) {
        section_info_t* section = &codeSections->sections[secIdx];
        disasm_decoder_ctx_t ctx;
        disasm_decode_status_t status = disasm_decoder_init(&ctx, section->data, section->size,
                                                             section->virtualAddress, DISASM_MODE_X64);
        if (status != DISASM_DECODE_OK) continue;
        
        while (disasm_decoder_remaining(&ctx) > 0) {
            if (disasm_decode_Fast(&ctx, &inst) == DISASM_DECODE_OK) {
                fmt_ctx.length = 0;  /* 只重置长度 / Only reset length */
                disasm_format(&fmt_ctx, &inst);
                total_instructions++;
            }
        }
    }
    
    QueryPerformanceCounter(&end);
    time_ms = ((double)(end.QuadPart - start.QuadPart) * 1000.0) / freq.QuadPart;
    mips = (time_ms > 0) ? ((double)total_instructions / (time_ms / 1000.0) / 1000000.0) : 0;
    printf("       Instructions: %llu\n", total_instructions);
    printf("       Time:         %.2f ms\n", time_ms);
    printf("       Speed:        %.2f MIPS\n", mips);
    
    /* 测试2c: 使用 InstCache 文本缓存 / Test 2c: Using InstCache */
    printf("\n[2c] Decode + Format (with InstCache):\n");
    
    /* 创建 InstCache / Create InstCache */
    inst_cache_t inst_cache;
    if (!inst_cache_init(&inst_cache)) {
        printf("[ERROR] Failed to init InstCache\n");
        return;
    }
    
    /* 循环外初始化一次 / Initialize once outside loop */
    disasm_formatter_init(&fmt_ctx, disasm_line, sizeof(disasm_line), &opts);
    fmt_ctx.instCache = &inst_cache;
    
    /* 第一次迭代: 预热缓存 / First iteration: warm up cache */
    printf("\n[Warming up cache...]\n");
    total_instructions = 0;
    QueryPerformanceCounter(&start);
    inst.copyBytes = TRUE;
    for (DWORD secIdx = 0; secIdx < codeSections->count; secIdx++) {
        section_info_t* section = &codeSections->sections[secIdx];
        disasm_decoder_ctx_t ctx;
        disasm_decode_status_t status = disasm_decoder_init(&ctx, section->data, section->size,
                                                             section->virtualAddress, DISASM_MODE_X64);
        if (status != DISASM_DECODE_OK) continue;
        
        while (disasm_decoder_remaining(&ctx) > 0) {
            inst.copyBytes = 1;
            if (disasm_decode_Fast(&ctx, &inst) == DISASM_DECODE_OK) {
                fmt_ctx.length = 0;
                disasm_format(&fmt_ctx, &inst);
                total_instructions++;
            }
        }
    }
    
    QueryPerformanceCounter(&end);
    time_ms = ((double)(end.QuadPart - start.QuadPart) * 1000.0) / freq.QuadPart;
    mips = (time_ms > 0) ? ((double)total_instructions / (time_ms / 1000.0) / 1000000.0) : 0;
    
    disasm_u32 hits, misses, nodes;
    inst_cache_get_stats(&inst_cache, &hits, &misses, &nodes);
    printf("       Warmup time:  %.2f ms (%.2f MIPS)\n", time_ms, mips);
    printf("       Cache nodes:  %u\n", nodes);
    
    /* 第二次迭代: 纯缓存查找 / Second iteration: pure cache lookup */
    printf("\n[Pure cache lookup (2nd pass)]\n");
    total_instructions = 0;
    disasm_u32 prev_hits = hits;
    QueryPerformanceCounter(&start);
    
    for (DWORD secIdx = 0; secIdx < codeSections->count; secIdx++) {
        section_info_t* section = &codeSections->sections[secIdx];
        disasm_decoder_ctx_t ctx;
        disasm_decode_status_t status = disasm_decoder_init(&ctx, section->data, section->size,
                                                             section->virtualAddress, DISASM_MODE_X64);
        if (status != DISASM_DECODE_OK) continue;
        
        while (disasm_decoder_remaining(&ctx) > 0) {
            inst.copyBytes = 1;
            if (disasm_decode_Fast(&ctx, &inst) == DISASM_DECODE_OK) {
                fmt_ctx.length = 0;
                disasm_format(&fmt_ctx, &inst);
                total_instructions++;
            }
        }
    }
    
    QueryPerformanceCounter(&end);
    time_ms = ((double)(end.QuadPart - start.QuadPart) * 1000.0) / freq.QuadPart;
    mips = (time_ms > 0) ? ((double)total_instructions / (time_ms / 1000.0) / 1000000.0) : 0;
    
    inst_cache_get_stats(&inst_cache, &hits, &misses, &nodes);
    disasm_u32 iter_hits = hits - prev_hits;
    double hit_rate = (iter_hits > 0) ? (double)iter_hits / total_instructions * 100.0 : 0;
    
    printf("       Instructions: %llu\n", total_instructions);
    printf("       Time:         %.2f ms\n", time_ms);
    printf("       Speed:        %.2f MIPS\n", mips);
    printf("       Cache hits:   %u\n", iter_hits);
    printf("       Hit rate:     %.2f%%\n", hit_rate);
    
    /* 销毁缓存 / Destroy cache */
    inst_cache_destroy(&inst_cache);
}

/* 测试3: 文件输出性能测试 / Test 3: File output performance */
static void test_file_output_performance(code_sections_t* codeSections, LARGE_INTEGER freq) {
    printf("\n[TEST 3] File Output Performance Test\n");
    printf("========================================\n");
    
    FILE* output = NULL;
    errno_t err = fopen_s(&output, "test_output_perf.txt", "w");
    if (err != 0 || !output) {
        printf("[ERROR] Failed to open output file\n");
        return;
    }
    
    disasm_inst_t inst;
    char disasm_line[512];
    ULONG64 total_instructions = 0;
    
    printf("\n[3a] Format + File Output (fprintf):\n");
    LARGE_INTEGER start, end;
    QueryPerformanceCounter(&start);
    
    for (DWORD secIdx = 0; secIdx < codeSections->count; secIdx++) {
        section_info_t* section = &codeSections->sections[secIdx];
        disasm_decoder_ctx_t ctx;
        disasm_decode_status_t status = disasm_decoder_init(&ctx, section->data, section->size,
                                                             section->virtualAddress, DISASM_MODE_X64);
        if (status != DISASM_DECODE_OK) continue;
        
        while (disasm_decoder_remaining(&ctx) > 0) {
            memset(&inst, 0, sizeof(disasm_inst_t));
            inst.copyBytes = 1;  /* 启用字节复制 / Enable byte copying */
            if (disasm_decode_Fast(&ctx, &inst) == DISASM_DECODE_OK) {
                format_instruction_ultrafast(disasm_line, sizeof(disasm_line), &inst, inst.address);
                fprintf(output, "%s", disasm_line);
                total_instructions++;
            }
        }
    }
    
    fflush(output);
    QueryPerformanceCounter(&end);
    
    double time_ms = ((double)(end.QuadPart - start.QuadPart) * 1000.0) / freq.QuadPart;
    double mips = (time_ms > 0) ? ((double)total_instructions / (time_ms / 1000.0) / 1000000.0) : 0;
    printf("       Instructions: %llu\n", total_instructions);
    printf("       Time:         %.2f ms\n", time_ms);
    printf("       Speed:        %.2f MIPS\n", mips);
    
    fclose(output);
    remove("test_output_perf.txt");
}

/* 测试4: 交叉引用性能测试 / Test 4: Cross-reference performance */
static void test_xref_performance(code_sections_t* codeSections, LARGE_INTEGER freq) {
    printf("\n[TEST 4] Cross-Reference Performance Test\n");
    printf("============================================\n");
    
    xref_table_t xref_table;
    xref_init(&xref_table);
    
    disasm_inst_t inst;
    ULONG64 total_instructions = 0;
    
    /* 测试4a: 仅收集交叉引用 / Test 4a: Collect xrefs only */
    printf("\n[4a] Collect Xrefs Only:\n");
    LARGE_INTEGER start, end;
    QueryPerformanceCounter(&start);
    
    for (DWORD secIdx = 0; secIdx < codeSections->count; secIdx++) {
        section_info_t* section = &codeSections->sections[secIdx];
        disasm_decoder_ctx_t ctx;
        disasm_decode_status_t status = disasm_decoder_init(&ctx, section->data, section->size,
                                                             section->virtualAddress, DISASM_MODE_X64);
        if (status != DISASM_DECODE_OK) continue;
        
        while (disasm_decoder_remaining(&ctx) > 0) {
            memset(&inst, 0, sizeof(disasm_inst_t));
            if (disasm_decode_Fast(&ctx, &inst) == DISASM_DECODE_OK) {
                xref_analyze_inst(&xref_table, &inst, inst.address);
                total_instructions++;
            }
        }
    }
    
    QueryPerformanceCounter(&end);
    double time_ms = ((double)(end.QuadPart - start.QuadPart) * 1000.0) / freq.QuadPart;
    double mips = (time_ms > 0) ? ((double)total_instructions / (time_ms / 1000.0) / 1000000.0) : 0;
    printf("       Instructions: %llu\n", total_instructions);
    printf("       Xref entries: %lu\n", xref_table.count);
    printf("       Time:         %.2f ms\n", time_ms);
    printf("       Speed:        %.2f MIPS\n", mips);
    
    /* 测试4b: 生成交叉引用报告 / Test 4b: Generate xref report */
    printf("\n[4b] Generate Xref Report:\n");
    FILE* output = NULL;
    errno_t err = fopen_s(&output, "test_xref_perf.txt", "w");
    if (err != 0 || !output) {
        printf("[ERROR] Failed to open output file\n");
        xref_cleanup(&xref_table);
        return;
    }
    
    QueryPerformanceCounter(&start);
    xref_generate_report(&xref_table, output);
    fflush(output);
    QueryPerformanceCounter(&end);
    
    time_ms = ((double)(end.QuadPart - start.QuadPart) * 1000.0) / freq.QuadPart;
    printf("       Report time:  %.2f ms\n", time_ms);
    
    fclose(output);
    remove("test_xref_perf.txt");
    xref_cleanup(&xref_table);
}

#define MAX_ERROR_RECORDS 64

typedef struct {
    ULONG64 address;
    BYTE bytes[15];
    BYTE length;
    DWORD funcIndex;
} decode_error_t;

static void test_pdata_decode_performance(const char* file_path, LARGE_INTEGER freq) {
    printf("\n[TEST 5] .pdata Function Decode Performance Test\n");
    printf("=================================================\n");
    
    HANDLE hFile = CreateFileA(file_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hFile == INVALID_HANDLE_VALUE) {
        printf("[ERROR] Cannot open file: %s\n", file_path);
        return;
    }
    
    DWORD fileSize = GetFileSize(hFile, NULL);
    if (fileSize == INVALID_FILE_SIZE) {
        CloseHandle(hFile);
        return;
    }
    
    BYTE* fileData = (BYTE*)malloc(fileSize);
    if (!fileData) {
        CloseHandle(hFile);
        return;
    }
    
    DWORD bytesRead;
    if (!ReadFile(hFile, fileData, fileSize, &bytesRead, NULL) || bytesRead != fileSize) {
        free(fileData);
        CloseHandle(hFile);
        return;
    }
    CloseHandle(hFile);
    
    PIMAGE_DOS_HEADER dosHeader = (PIMAGE_DOS_HEADER)fileData;
    if (dosHeader->e_magic != IMAGE_DOS_SIGNATURE) {
        printf("[ERROR] Invalid DOS signature\n");
        free(fileData);
        return;
    }
    
    PIMAGE_NT_HEADERS ntHeaders = (PIMAGE_NT_HEADERS)(fileData + dosHeader->e_lfanew);
    if (ntHeaders->Signature != IMAGE_NT_SIGNATURE) {
        printf("[ERROR] Invalid NT signature\n");
        free(fileData);
        return;
    }
    
    ULONG64 imageBase = ntHeaders->OptionalHeader.ImageBase;
    
    PIMAGE_SECTION_HEADER sections = IMAGE_FIRST_SECTION(ntHeaders);
    PIMAGE_SECTION_HEADER pdataSection = NULL;
    PIMAGE_SECTION_HEADER textSection = NULL;
    
    for (WORD i = 0; i < ntHeaders->FileHeader.NumberOfSections; i++) {
        char sectionName[9] = {0};
        memcpy(sectionName, sections[i].Name, 8);
        
        if (strcmp(sectionName, ".pdata") == 0) {
            pdataSection = &sections[i];
        }
        if (strcmp(sectionName, ".text") == 0) {
            textSection = &sections[i];
        }
    }
    
    if (!pdataSection) {
        printf("[ERROR] No .pdata section found\n");
        free(fileData);
        return;
    }
    
    if (!textSection) {
        printf("[ERROR] No .text section found\n");
        free(fileData);
        return;
    }
    
    DWORD pdataSize = pdataSection->Misc.VirtualSize;
    if (pdataSize == 0) pdataSize = pdataSection->SizeOfRawData;
    
    DWORD runtimeFuncCount = pdataSize / sizeof(RUNTIME_FUNCTION);
    RUNTIME_FUNCTION* runtimeFuncs = (RUNTIME_FUNCTION*)(fileData + pdataSection->PointerToRawData);
    
    printf("       .pdata entries: %d\n", runtimeFuncCount);
    printf("       .text size:     %u bytes\n", textSection->Misc.VirtualSize);
    
    BYTE* textData = fileData + textSection->PointerToRawData;
    DWORD textSize = textSection->Misc.VirtualSize;
    ULONG64 textVA = imageBase + textSection->VirtualAddress;
    
    decode_error_t errorRecords[MAX_ERROR_RECORDS];
    DWORD errorCount = 0;
    
    disasm_inst_t inst;
    ULONG64 total_instructions = 0;
    ULONG64 total_functions = 0;
    ULONG64 total_bytes = 0;
    ULONG64 total_Error = 0;
    LARGE_INTEGER start, end;
    
    printf("\n[5a] Decode by RUNTIME_FUNCTION (Pure Decode):\n");
    QueryPerformanceCounter(&start);
    
    for (DWORD i = 0; i < runtimeFuncCount; i++) {
        ULONG64 funcBegin = runtimeFuncs[i].BeginAddress;
        ULONG64 funcEnd = runtimeFuncs[i].EndAddress;
        
        if (funcEnd <= funcBegin) continue;
        
        DWORD funcSize = (DWORD)(funcEnd - funcBegin);
        if (funcSize == 0 || funcSize > 0x100000) continue;
        
        DWORD fileOffset = funcBegin - textSection->VirtualAddress;
        if (fileOffset + funcSize > textSize) continue;
        
        disasm_decoder_ctx_t ctx;
        disasm_decode_status_t status = disasm_decoder_init(&ctx, textData + fileOffset, funcSize,
                                                             imageBase + funcBegin, DISASM_MODE_X64);
        if (status != DISASM_DECODE_OK) continue;
        
        total_functions++;
        total_bytes += funcSize;
        
        while (disasm_decoder_remaining(&ctx) > 0) {
            ULONG64 instAddr = ctx.baseAddress + ctx.offset;
            const BYTE* instCode = ctx.buffer + ctx.offset;
            BYTE instLen = (BYTE)min(15, disasm_decoder_remaining(&ctx));
            
            status = disasm_decode_Fast(&ctx, &inst);
            if (status != DISASM_DECODE_OK)
            {
                total_Error++;
                if (errorCount < MAX_ERROR_RECORDS) {
                    errorRecords[errorCount].address = instAddr;
                    errorRecords[errorCount].length = instLen;
                    errorRecords[errorCount].funcIndex = i;
                    memcpy(errorRecords[errorCount].bytes, instCode, instLen);
                    errorCount++;
                }
            }
            total_instructions++;
        }
    }
    
    QueryPerformanceCounter(&end);
    double time_ms = ((double)(end.QuadPart - start.QuadPart) * 1000.0) / freq.QuadPart;
    double mips = (time_ms > 0) ? ((double)total_instructions / (time_ms / 1000.0) / 1000000.0) : 0;
    double mbps = (time_ms > 0) ? ((double)total_bytes / (time_ms / 1000.0) / 1024.0 / 1024.0) : 0;
    
    printf("       Functions:     %llu\n", total_functions);
    printf("       Instructions:  %llu\n", total_instructions);
    printf("       Errors:        %llu\n", total_Error);
    printf("       Total bytes:   %llu\n", total_bytes);
    printf("       Time:          %.2f ms\n", time_ms);
    printf("       Speed:         %.2f MIPS (%.2f MB/s)\n", mips, mbps);
    
    printf("\n[5b] Decode by RUNTIME_FUNCTION (Decode + Format):\n");
    ULONG64 total_errors_5b = 0;
    total_instructions = 0;
    total_functions = 0;
    total_bytes = 0;
    
    char disasm_line[256];
    disasm_format_opts_t opts = disasm_format_opts_default();
    opts.showAddress = DISASM_FALSE;
    opts.showBytes = DISASM_FALSE;
    opts.showMnemonic = DISASM_TRUE;
    opts.showOperands = DISASM_TRUE;
    opts.uppercase = DISASM_FALSE;
    
    disasm_formatter_ctx_t fmt_ctx;
    disasm_formatter_init(&fmt_ctx, disasm_line, sizeof(disasm_line), &opts);
    
    QueryPerformanceCounter(&start);
    
    for (DWORD i = 0; i < runtimeFuncCount; i++) {
        ULONG64 funcBegin = runtimeFuncs[i].BeginAddress;
        ULONG64 funcEnd = runtimeFuncs[i].EndAddress;
        
        if (funcEnd <= funcBegin) continue;
        
        DWORD funcSize = (DWORD)(funcEnd - funcBegin);
        if (funcSize == 0 || funcSize > 0x100000) continue;
        
        DWORD fileOffset = funcBegin - textSection->VirtualAddress;
        if (fileOffset + funcSize > textSize) continue;
        
        disasm_decoder_ctx_t ctx;
        disasm_decode_status_t status = disasm_decoder_init(&ctx, textData + fileOffset, funcSize,
                                                             imageBase + funcBegin, DISASM_MODE_X64);
        if (status != DISASM_DECODE_OK) continue;
        
        total_functions++;
        total_bytes += funcSize;
        
        while (disasm_decoder_remaining(&ctx) > 0) {
           // memset(&inst, 0, sizeof(disasm_inst_t));
            disasm_decode_status_t decode_status = disasm_decode_Fast(&ctx, &inst);
            if (decode_status == DISASM_DECODE_OK) {
                fmt_ctx.length = 0;
                disasm_format(&fmt_ctx, &inst);
                total_instructions++;
            } else {
                total_errors_5b++;
            }
        }
    }
    
    QueryPerformanceCounter(&end);
    time_ms = ((double)(end.QuadPart - start.QuadPart) * 1000.0) / freq.QuadPart;
    mips = (time_ms > 0) ? ((double)total_instructions / (time_ms / 1000.0) / 1000000.0) : 0;
    mbps = (time_ms > 0) ? ((double)total_bytes / (time_ms / 1000.0) / 1024.0 / 1024.0) : 0;
    
    printf("       Functions:     %llu\n", total_functions);
    printf("       Instructions:  %llu\n", total_instructions);
    printf("       Errors:        %llu\n", total_errors_5b);
    printf("       Total bytes:   %llu\n", total_bytes);
    printf("       Time:          %.2f ms\n", time_ms);
    printf("       Speed:         %.2f MIPS (%.2f MB/s)\n", mips, mbps);
    
    printf("\n[5c] Function Size Distribution:\n");
    ULONG64 size_buckets[8] = {0};
    #define BUCKET_64     0
    #define BUCKET_128    1
    #define BUCKET_256    2
    #define BUCKET_512    3
    #define BUCKET_1K     4
    #define BUCKET_2K     5
    #define BUCKET_4K     6
    #define BUCKET_LARGE  7
    
    for (DWORD i = 0; i < runtimeFuncCount; i++) {
        ULONG64 funcBegin = runtimeFuncs[i].BeginAddress;
        ULONG64 funcEnd = runtimeFuncs[i].EndAddress;
        
        if (funcEnd <= funcBegin) continue;
        
        DWORD funcSize = (DWORD)(funcEnd - funcBegin);
        
        if (funcSize <= 64) size_buckets[BUCKET_64]++;
        else if (funcSize <= 128) size_buckets[BUCKET_128]++;
        else if (funcSize <= 256) size_buckets[BUCKET_256]++;
        else if (funcSize <= 512) size_buckets[BUCKET_512]++;
        else if (funcSize <= 1024) size_buckets[BUCKET_1K]++;
        else if (funcSize <= 2048) size_buckets[BUCKET_2K]++;
        else if (funcSize <= 4096) size_buckets[BUCKET_4K]++;
        else size_buckets[BUCKET_LARGE]++;
    }
    
    printf("       <= 64 bytes:   %llu functions\n", size_buckets[BUCKET_64]);
    printf("       <= 128 bytes:  %llu functions\n", size_buckets[BUCKET_128]);
    printf("       <= 256 bytes:  %llu functions\n", size_buckets[BUCKET_256]);
    printf("       <= 512 bytes:  %llu functions\n", size_buckets[BUCKET_512]);
    printf("       <= 1KB:        %llu functions\n", size_buckets[BUCKET_1K]);
    printf("       <= 2KB:        %llu functions\n", size_buckets[BUCKET_2K]);
    printf("       <= 4KB:        %llu functions\n", size_buckets[BUCKET_4K]);
    printf("       > 4KB:         %llu functions\n", size_buckets[BUCKET_LARGE]);
    
    if (errorCount > 0) {
        printf("\n[5d] Decode Errors Detail:\n");
        printf("       Total errors recorded: %d\n", errorCount);
        for (DWORD i = 0; i < errorCount; i++) {
            printf("\n       Error #%d:\n", i + 1);
            printf("         Address:  0x%llX\n", errorRecords[i].address);
            printf("         Function: #%d (RVA: 0x%X)\n", 
                   errorRecords[i].funcIndex, 
                   runtimeFuncs[errorRecords[i].funcIndex].BeginAddress);
            printf("         Bytes:    ");
            for (BYTE j = 0; j < errorRecords[i].length && j < 15; j++) {
                printf("%02X ", errorRecords[i].bytes[j]);
            }
            printf("\n");
        }
    }
    
    free(fileData);
}

static void test_aesni_avx_instructions(void) {
    printf("\n[TEST 6] AES-NI and AVX Instruction Decode Test\n");
    printf("=================================================\n");
    
    struct {
        const char* desc;
        disasm_u8 code[15];
        disasm_u32 size;
    } tests[] = {
        /* AES-NI 指令 (66 0F 38 xx) */
        { "aesimc xmm0, xmm1", { 0x66, 0x0F, 0x38, 0xDB, 0xC1 }, 5 },
        { "aesenc xmm0, xmm1", { 0x66, 0x0F, 0x38, 0xDC, 0xC1 }, 5 },
        { "aesdec xmm0, xmm1", { 0x66, 0x0F, 0x38, 0xDD, 0xC1 }, 5 },
        { "aesenclast xmm0, xmm1", { 0x66, 0x0F, 0x38, 0xDE, 0xC1 }, 5 },
        { "aesdeclast xmm0, xmm1", { 0x66, 0x0F, 0x38, 0xDF, 0xC1 }, 5 },
        /* AES-NI 指令 (66 0F 3A xx) */
        { "aeskeygenassist xmm0, xmm1, 0x01", { 0x66, 0x0F, 0x3A, 0xDF, 0xC1, 0x01 }, 6 },
        /* PCLMULQDQ 指令 (66 0F 3A 44) */
        { "pclmulqdq xmm0, xmm1, 0x00", { 0x66, 0x0F, 0x3A, 0x44, 0xC1, 0x00 }, 6 },
        /* SSE2 pandn (66 0F DF) */
        { "pandn xmm0, xmm1", { 0x66, 0x0F, 0xDF, 0xC1 }, 4 },
        /* AVX 广播指令 (VEX.66.0F38) */
        { "vbroadcastss xmm0, [rax]", { 0xC4, 0xE2, 0x79, 0x18, 0x00 }, 5 },
        { "vbroadcastf128 ymm0, [rax]", { 0xC4, 0xE2, 0x7D, 0x19, 0x00 }, 5 },
        { "vpbroadcastb xmm0, xmm1", { 0xC4, 0xE2, 0x79, 0x78, 0xC1 }, 5 },
        { "vpbroadcastw xmm0, xmm1", { 0xC4, 0xE2, 0x79, 0x79, 0xC1 }, 5 },
        { "vpbroadcastd xmm0, xmm1", { 0xC4, 0xE2, 0x79, 0x58, 0xC1 }, 5 },
        { "vpbroadcastq xmm0, xmm1", { 0xC4, 0xE2, 0x79, 0x59, 0xC1 }, 5 },
        /* AVX AES 指令 */
        { "vaesenc xmm0, xmm1, xmm2", { 0xC4, 0xE2, 0x71, 0xDC, 0xC2 }, 5 },
        { "vaesdec xmm0, xmm1, xmm2", { 0xC4, 0xE2, 0x71, 0xDD, 0xC2 }, 5 },
        /* AVX PCLMULQDQ */
        { "vpclmulqdq xmm0, xmm1, xmm2, 0x00", { 0xC4, 0xE3, 0x71, 0x44, 0xC2, 0x00 }, 6 },
    };
    
    int total = sizeof(tests) / sizeof(tests[0]);
    int passed = 0;
    int failed = 0;
    
    printf("\nTesting AES-NI and AVX instruction decoding:\n\n");
    
    for (int i = 0; i < total; i++) {
        char buffer[256];
        int len = disasm_quick_decode_format(
            tests[i].code,
            tests[i].size,
            DISASM_MODE_X64,
            buffer,
            sizeof(buffer)
        );
        
        if (len > 0) {
            printf("  [PASS] %-35s -> %s\n", tests[i].desc, buffer);
            passed++;
        } else {
            disasm_inst_t inst;
            memset(&inst, 0, sizeof(inst));
            inst.copyBytes = 1;
            disasm_status_t status = disasm_quick_decode(
                tests[i].code, tests[i].size, DISASM_MODE_X64, &inst);
            printf("  [FAIL] %-35s -> FAILED (status=%d, len=%d)\n",
                   tests[i].desc, (int)status, (int)inst.length);
            printf("         Bytes: ");
            for (disasm_u32 j = 0; j < tests[i].size && j < 15; j++) {
                printf("%02X ", tests[i].code[j]);
            }
            printf("\n");
            failed++;
        }
    }
    
    printf("\n[6] Test Summary:\n");
    printf("    Total:  %d\n", total);
    printf("    Passed: %d\n", passed);
    printf("    Failed: %d\n", failed);
}
