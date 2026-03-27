/*++

Module Name:

    SymbolParserKernel.h - 内核模式符号解析器头文件

Abstract:

    提供内核模式下 PE 导出表解析功能
    不依赖 DbgHelp，仅使用内核 API

Environment:

    Kernel-mode Driver Framework

--*/

#pragma once

#include <ntddk.h>
#include <wdf.h>

#ifdef __cplusplus
extern "C" {
#endif

/*++

类型定义 / Type Definitions

--*/

/* 导出函数信息结构 */
typedef struct _EXPORT_INFO {
    CHAR Name[256];
    ULONG Ordinal;
    ULONG64 Address;
    ULONG64 Rva;
} EXPORT_INFO, *PEXPORT_INFO;

/* 模块导出表解析器句柄 */
typedef struct _EXPORT_PARSER* PEXPORT_PARSER;

/* 符号解析器上下文 */
typedef struct _SYMBOL_RESOLVER {
    LIST_ENTRY ModuleList;
    KSPIN_LOCK Lock;
    BOOLEAN Initialized;
} SYMBOL_RESOLVER, *PSYMBOL_RESOLVER;

/* 模块信息节点 */
typedef struct _MODULE_NODE {
    LIST_ENTRY ListEntry;
    WCHAR ModulePath[MAX_PATH];
    CHAR ModuleName[256];
    ULONG64 BaseAddress;
    ULONG ModuleSize;
    PEXPORT_PARSER ExportParser;
} MODULE_NODE, *PMODULE_NODE;

/*++

函数声明 / Function Declarations

--*/

/*
 * 初始化符号解析器
 */
NTSTATUS
SymbolResolverInit(
    _Out_ PSYMBOL_RESOLVER Resolver
);

/*
 * 清理符号解析器
 */
VOID
SymbolResolverCleanup(
    _In_ PSYMBOL_RESOLVER Resolver
);

/*
 * 加载模块导出表
 */
NTSTATUS
SymbolResolverLoadModule(
    _In_ PSYMBOL_RESOLVER Resolver,
    _In_ PCWSTR ModulePath,
    _In_ ULONG64 BaseAddress,
    _In_ ULONG ModuleSize
);

/*
 * 卸载模块
 */
VOID
SymbolResolverUnloadModule(
    _In_ PSYMBOL_RESOLVER Resolver,
    _In_ ULONG64 BaseAddress
);

/*
 * 根据地址查找符号
 */
NTSTATUS
SymbolResolverFindByAddress(
    _In_ PSYMBOL_RESOLVER Resolver,
    _In_ ULONG64 Address,
    _Out_ PEXPORT_INFO ExportInfo,
    _Out_opt_ PULONG64 Displacement
);

/*
 * 根据名称查找符号
 */
NTSTATUS
SymbolResolverFindByName(
    _In_ PSYMBOL_RESOLVER Resolver,
    _In_ PCCHAR SymbolName,
    _Out_ PEXPORT_INFO ExportInfo
);

/*
 * 枚举模块的所有导出函数
 */
typedef BOOLEAN (*PEXPORT_ENUM_CALLBACK)(
    _In_ PEXPORT_INFO ExportInfo,
    _In_opt_ PVOID Context
);

NTSTATUS
SymbolResolverEnumExports(
    _In_ PSYMBOL_RESOLVER Resolver,
    _In_ ULONG64 BaseAddress,
    _In_ PEXPORT_ENUM_CALLBACK Callback,
    _In_opt_ PVOID Context
);

/*
 * 导出表解析器函数
 */
PEXPORT_PARSER
ExportParserCreate(
    _In_ PVOID MappedBase,
    _In_ ULONG64 ImageBase
);

VOID
ExportParserDestroy(
    _In_ PEXPORT_PARSER Parser
);

ULONG
ExportParserGetCount(
    _In_ PEXPORT_PARSER Parser
);

NTSTATUS
ExportParserFindByAddress(
    _In_ PEXPORT_PARSER Parser,
    _In_ ULONG64 Address,
    _Out_ PEXPORT_INFO ExportInfo,
    _Out_opt_ PULONG64 Displacement
);

NTSTATUS
ExportParserFindByName(
    _In_ PEXPORT_PARSER Parser,
    _In_ PCCHAR SymbolName,
    _Out_ PEXPORT_INFO ExportInfo
);

NTSTATUS
ExportParserEnumExports(
    _In_ PEXPORT_PARSER Parser,
    _In_ PEXPORT_ENUM_CALLBACK Callback,
    _In_opt_ PVOID Context
);

/*
 * 辅助函数：从内核模块加载导出表
 */
NTSTATUS
ExportParserLoadFromKernelModule(
    _In_ PDRIVER_OBJECT DriverObject,
    _Out_ PEXPORT_PARSER* Parser
);

#ifdef __cplusplus
}
#endif
