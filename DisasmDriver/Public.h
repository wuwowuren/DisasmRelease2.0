/*++

Module Name:

    public.h

Abstract:

    This module contains the common declarations shared by driver
    and user applications.

Environment:

    user and kernel

--*/

//
// Define an Interface Guid so that apps can find the device and talk to it.
//

DEFINE_GUID (GUID_DEVINTERFACE_DisasmDriver,
    0x28506f58,0x552a,0x4dff,0x8b,0xc5,0x6c,0x30,0x02,0x2a,0xbd,0x82);
// {28506f58-552a-4dff-8bc5-6c30022abd82}
