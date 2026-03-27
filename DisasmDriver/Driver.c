/*++

Module Name:

    driver.c

Abstract:

    This file contains the driver entry points and callbacks.

Environment:

    Kernel-mode Driver Framework

--*/

#include "driver.h"
#include "driver.tmh"

#ifdef ALLOC_PRAGMA
#pragma alloc_text (INIT, DriverEntry)
#pragma alloc_text (PAGE, DisasmDriverEvtDeviceAdd)
#pragma alloc_text (PAGE, DisasmDriverEvtDriverContextCleanup)
#endif




#include <intrin.h>
#include <ntstrsafe.h>
#include "DisasmTypes.h"

// 调试宏定义
#ifdef DISASM_MEMORY_KERNEL_MODE
    #pragma message("DisasmTypes.h: Kernel mode memory management")
#else
    #pragma message("DisasmTypes.h: User mode memory management")
#endif

#include "DisasmEngine.h"
#include "XRef.h"

/* 反编译测试函数 - 反汇编 KiSystemCall64 */
VOID DisasmTestFunction()
{
    // 读取 MSR C0000082 (LSTAR)，获取 KiSystemCall64 的地址
    ULONG64 kisystemcall64 = __readmsr(0xC0000082);
    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL, "DisasmTest: KiSystemCall64 address: 0x%llX\n", kisystemcall64);
    TraceEvents(TRACE_LEVEL_INFORMATION, TRACE_DRIVER, "DisasmTest: KiSystemCall64 address: 0x%llX", kisystemcall64);
    
    // 检查地址是否有效
    if (kisystemcall64 == 0 || kisystemcall64 <= MmUserProbeAddress) {
        DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL, "DisasmTest: Invalid KiSystemCall64 address\n");
        TraceEvents(TRACE_LEVEL_ERROR, TRACE_DRIVER, "DisasmTest: Invalid KiSystemCall64 address");
        return;
    }
    
    // 将物理地址映射到虚拟地址空间进行读取
    // 注意：在内核模式下，我们可以直接读取内核地址空间
    disasm_u8* code_ptr = (disasm_u8*)kisystemcall64;
    
    disasm_engine_opts_t opts = disasm_engine_opts_default();
    opts.mode = DISASM_MODE_X64; // 设置为 64 位模式
    opts.showAddress = DISASM_FALSE; // 不显示地址，我们自己格式化
    opts.showBytes = DISASM_FALSE;   // 不显示字节，我们自己格式化
    disasm_engine_t engine = disasm_engine_create(&opts);
    
    if (engine) {
        disasm_inst_t inst;
        disasm_u64 address = kisystemcall64;
        disasm_u64 offset = 0;
        const disasm_u64 max_size = 0x400; // 恢复1024字节
        disasm_u64 inst_count = 0;
        xref_table_t xref_table;
        
        // 定义存储结构来保存所有指令信息
        typedef struct {
            disasm_u64 addr;
            disasm_u8 bytes[15];
            disasm_u8 length;
            char disasm[256];
        } inst_record_t;
        
        #define MAX_RECORDS 256
        
        // 从非分页内存分配记录数组
        inst_record_t* records = (inst_record_t*)ExAllocatePool2(POOL_FLAG_NON_PAGED, 
                                                                  sizeof(inst_record_t) * MAX_RECORDS, 
                                                                  'msaD');
        if (records == NULL) {
            DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL, "DisasmTest: Failed to allocate memory for records\n");
            disasm_engine_destroy(engine);
            return;
        }
        
        disasm_u64 record_count = 0;
        
        // 清零记录数组
        memset(records, 0, sizeof(inst_record_t) * MAX_RECORDS);
        
        // 初始化交叉引用表
        xref_init(&xref_table);
        if (xref_table.entries == NULL) {
            DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL, "DisasmTest: Failed to init XRef table\n");
            ExFreePool(records);
            disasm_engine_destroy(engine);
            return;
        }
        
        TraceEvents(TRACE_LEVEL_INFORMATION, TRACE_DRIVER, "DisasmTest: Starting disassembly of KiSystemCall64");
        
        // 第一遍：只解码所有指令，分析XRef并记录
        __try {
            offset = 0;
            while (offset < max_size && record_count < MAX_RECORDS) {
                // 只解码，不格式化
                disasm_status_t status = disasm_disassemble(
                    engine,
                    code_ptr + offset,
                    (disasm_u32)(max_size - offset),
                    address + offset,
                    &inst
                );
                
                if (status == DISASM_STATUS_SUCCESS) {
                    // 保存指令记录
                    records[record_count].addr = address + offset;
                    records[record_count].length = inst.length;
                    memcpy(records[record_count].bytes, inst.bytes, inst.length);
                    record_count++;
                    
                    // 使用 xref_analyze_inst 分析跳转指令（使用 inst->attributes）
                    xref_analyze_inst(&xref_table, &inst, address + offset);
                    
                    offset += inst.length;
                } else {
                    break;
                }
            }
        }
        __except(EXCEPTION_EXECUTE_HANDLER) {
            DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL, "DisasmTest: First pass memory access violation at offset 0x%llX\n", offset);
        }
        

        
        // 第二遍：格式化并打印所有指令
        for (disasm_u64 i = 0; i < record_count; i++) {
            disasm_u8 buffer[256];
            char bytes_str[128] = {0};
            
            // 格式化机器码为十六进制字符串
            for (disasm_u8 j = 0; j < records[i].length && j < 15; j++) {
                char byte_buf[4];
                RtlStringCchPrintfA(byte_buf, sizeof(byte_buf), "%02X ", records[i].bytes[j]);
                RtlStringCchCatA(bytes_str, sizeof(bytes_str), byte_buf);
            }
            
            // 检查当前地址是否是跳转目标
            char xref_from[256] = {0};
            if (xref_is_target(&xref_table, records[i].addr)) {
                DWORD ref_count = 0;
                DWORD type_mask = 0;
                xref_get_target_info_fast(&xref_table, records[i].addr, &ref_count, &type_mask);
                
                // 生成"FROM"信息行
                RtlStringCchPrintfA(xref_from, sizeof(xref_from), "; FROM: ");
                
                // 添加所有源地址
                int first = 1;
                for (DWORD j = 0; j < xref_table.count && strlen(xref_from) < 200; j++) {
                    if (xref_table.entries[j].to == records[i].addr) {
                        char addr_buf[24];
                        if (!first) {
                            RtlStringCchCatA(xref_from, sizeof(xref_from), ", ");
                        }
                        RtlStringCchPrintfA(addr_buf, sizeof(addr_buf), "%016llX", xref_table.entries[j].from);
                        RtlStringCchCatA(xref_from, sizeof(xref_from), addr_buf);
                        first = 0;
                    }
                }
            }
            
            // 重新解码并格式化这条指令
            disasm_status_t status = disasm_disassemble(
                engine,
                code_ptr + (records[i].addr - address),
                (disasm_u32)(max_size - (records[i].addr - address)),
                records[i].addr,
                &inst
            );
            
            if (status == DISASM_STATUS_SUCCESS) {
                disasm_format_instruction(engine, &inst, buffer, sizeof(buffer));
            } else {
                buffer[0] = '?';
                buffer[1] = '\0';
            }
            
            // 如果是跳转目标，先打印"FROM"信息行
            if (xref_from[0]) {
                DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL, "%s\n", xref_from);
            }
            
            // 输出：加空格缩进的反汇编行（突出交叉信息）
            DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL, "                    %016llX  %-48s  %s\n", 
                records[i].addr, bytes_str, buffer);
        }
        
        inst_count = record_count;
        
        // 清理交叉引用表
        xref_cleanup(&xref_table);
        
        // 释放记录数组内存
        if (records != NULL) {
            ExFreePool(records);
        }
        
        disasm_engine_destroy(engine);
        DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL, "DisasmTest: Disassembled %llu instructions (%llu bytes) from KiSystemCall64\n", inst_count, offset);
        TraceEvents(TRACE_LEVEL_INFORMATION, TRACE_DRIVER, "DisasmTest: Disassembled %llu instructions (%llu bytes) from KiSystemCall64", inst_count, offset);
    } else {
        DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL, "DisasmTest: Failed to create disasm engine\n");
        TraceEvents(TRACE_LEVEL_ERROR, TRACE_DRIVER, "DisasmTest: Failed to create disasm engine");
    }
}


















NTSTATUS
DriverEntry(
    _In_ PDRIVER_OBJECT  DriverObject,
    _In_ PUNICODE_STRING RegistryPath
    )
/*++

Routine Description:
    DriverEntry initializes the driver and is the first routine called by the
    system after the driver is loaded. DriverEntry specifies the other entry
    points in the function driver, such as EvtDevice and DriverUnload.

Parameters Description:

    DriverObject - represents the instance of the function driver that is loaded
    into memory. DriverEntry must initialize members of DriverObject before it
    returns to the caller. DriverObject is allocated by the system before the
    driver is loaded, and it is released by the system after the system unloads
    the function driver from memory.

    RegistryPath - represents the driver specific path in the Registry.
    The function driver can use the path to store driver related data between
    reboots. The path does not store hardware instance specific data.

Return Value:

    STATUS_SUCCESS if successful,
    STATUS_UNSUCCESSFUL otherwise.

--*/
{
    WDF_DRIVER_CONFIG config;
    NTSTATUS status;
    WDF_OBJECT_ATTRIBUTES attributes;

    //
    // Initialize WPP Tracing
    //
    WPP_INIT_TRACING(DriverObject, RegistryPath);

    TraceEvents(TRACE_LEVEL_INFORMATION, TRACE_DRIVER, "%!FUNC! Entry");

    // 调用反编译测试函数
    DisasmTestFunction();

    //
    // Register a cleanup callback so that we can call WPP_CLEANUP when
    // the framework driver object is deleted during driver unload.
    //
    WDF_OBJECT_ATTRIBUTES_INIT(&attributes);
    attributes.EvtCleanupCallback = DisasmDriverEvtDriverContextCleanup;

    WDF_DRIVER_CONFIG_INIT(&config,
                           DisasmDriverEvtDeviceAdd
                           );

    status = WdfDriverCreate(DriverObject,
                             RegistryPath,
                             &attributes,
                             &config,
                             WDF_NO_HANDLE
                             );

    if (!NT_SUCCESS(status)) {
        TraceEvents(TRACE_LEVEL_ERROR, TRACE_DRIVER, "WdfDriverCreate failed %!STATUS!", status);
        WPP_CLEANUP(DriverObject);
        return status;
    }

    TraceEvents(TRACE_LEVEL_INFORMATION, TRACE_DRIVER, "%!FUNC! Exit");

    return status;
}

NTSTATUS
DisasmDriverEvtDeviceAdd(
    _In_    WDFDRIVER       Driver,
    _Inout_ PWDFDEVICE_INIT DeviceInit
    )
/*++
Routine Description:

    EvtDeviceAdd is called by the framework in response to AddDevice
    call from the PnP manager. We create and initialize a device object to
    represent a new instance of the device.

Arguments:

    Driver - Handle to a framework driver object created in DriverEntry

    DeviceInit - Pointer to a framework-allocated WDFDEVICE_INIT structure.

Return Value:

    NTSTATUS

--*/
{
    NTSTATUS status;

    UNREFERENCED_PARAMETER(Driver);

    PAGED_CODE();

    TraceEvents(TRACE_LEVEL_INFORMATION, TRACE_DRIVER, "%!FUNC! Entry");

    status = DisasmDriverCreateDevice(DeviceInit);

    TraceEvents(TRACE_LEVEL_INFORMATION, TRACE_DRIVER, "%!FUNC! Exit");

    return status;
}

VOID
DisasmDriverEvtDriverContextCleanup(
    _In_ WDFOBJECT DriverObject
    )
/*++
Routine Description:

    Free all the resources allocated in DriverEntry.

Arguments:

    DriverObject - handle to a WDF Driver object.

Return Value:

    VOID.

--*/
{
    UNREFERENCED_PARAMETER(DriverObject);

    PAGED_CODE();

    TraceEvents(TRACE_LEVEL_INFORMATION, TRACE_DRIVER, "%!FUNC! Entry");

    //
    // Stop WPP Tracing
    //
    WPP_CLEANUP(WdfDriverWdmGetDriverObject((WDFDRIVER)DriverObject));
}
