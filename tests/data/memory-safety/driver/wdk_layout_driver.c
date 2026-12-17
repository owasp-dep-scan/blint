/* A native Windows driver whose IRP and IO_STACK_LOCATION declarations
 * follow the WDK wdm.h layout, written for the blint memory-safety tests
 * (MIT). In wdm.h the DeviceIoControl members after the first carry
 * POINTER_ALIGNMENT, which is DECLSPEC_ALIGN(8) on _WIN64 and empty on
 * x86, and the x86 IO_STACK_LOCATION is packed to four bytes, so
 * Parameters starts at 0x08 on x64 and at 0x04 on x86. The static
 * assertions pin the offsets the compiler lays out. */
typedef unsigned char UCHAR;
typedef unsigned int ULONG;
typedef long NTSTATUS;
typedef void *PVOID;

#if defined(_WIN64)
#define POINTER_ALIGNMENT __declspec(align(8))
#else
#define POINTER_ALIGNMENT
#pragma pack(push, 4)
#endif
typedef struct _IO_STACK_LOCATION {
    UCHAR MajorFunction;
    UCHAR MinorFunction;
    UCHAR Flags;
    UCHAR Control;
    union {
        struct {
            ULONG OutputBufferLength;
            ULONG POINTER_ALIGNMENT InputBufferLength;
            ULONG POINTER_ALIGNMENT IoControlCode;
            PVOID Type3InputBuffer;
        } DeviceIoControl;
        struct {
            PVOID Argument1, Argument2, Argument3, Argument4;
        } Others;
    } Parameters;
    PVOID DeviceObject;
    PVOID FileObject;
    PVOID CompletionRoutine;
    PVOID Context;
} IO_STACK_LOCATION;
#if !defined(_WIN64)
#pragma pack(pop)
#endif

#if defined(_WIN64)
_Static_assert(__builtin_offsetof(IO_STACK_LOCATION, Parameters.DeviceIoControl.OutputBufferLength) == 0x08, "");
_Static_assert(__builtin_offsetof(IO_STACK_LOCATION, Parameters.DeviceIoControl.InputBufferLength) == 0x10, "");
_Static_assert(__builtin_offsetof(IO_STACK_LOCATION, Parameters.DeviceIoControl.IoControlCode) == 0x18, "");
_Static_assert(__builtin_offsetof(IO_STACK_LOCATION, Parameters.DeviceIoControl.Type3InputBuffer) == 0x20, "");
_Static_assert(sizeof(IO_STACK_LOCATION) == 0x48, "");
#define IRP_SYSTEM_BUFFER 0x18
#define IRP_USER_BUFFER 0x70
#define IRP_STACK_LOCATION 0xB8
#else
_Static_assert(__builtin_offsetof(IO_STACK_LOCATION, Parameters.DeviceIoControl.OutputBufferLength) == 0x04, "");
_Static_assert(__builtin_offsetof(IO_STACK_LOCATION, Parameters.DeviceIoControl.InputBufferLength) == 0x08, "");
_Static_assert(__builtin_offsetof(IO_STACK_LOCATION, Parameters.DeviceIoControl.IoControlCode) == 0x0C, "");
_Static_assert(__builtin_offsetof(IO_STACK_LOCATION, Parameters.DeviceIoControl.Type3InputBuffer) == 0x10, "");
_Static_assert(sizeof(IO_STACK_LOCATION) == 0x24, "");
#define IRP_SYSTEM_BUFFER 0x0C
#define IRP_USER_BUFFER 0x3C
#define IRP_STACK_LOCATION 0x60
#endif

typedef struct _IRP {
    UCHAR pad0[IRP_SYSTEM_BUFFER];
    PVOID SystemBuffer;
    UCHAR pad1[IRP_USER_BUFFER - IRP_SYSTEM_BUFFER - sizeof(PVOID)];
    PVOID UserBuffer;
    UCHAR pad2[IRP_STACK_LOCATION - IRP_USER_BUFFER - sizeof(PVOID)];
    IO_STACK_LOCATION *CurrentStackLocation;
} IRP;
_Static_assert(__builtin_offsetof(IRP, CurrentStackLocation) == IRP_STACK_LOCATION, "");


volatile ULONG g_out_length;
volatile ULONG g_in_length;
volatile ULONG g_code;
volatile UCHAR g_type3_byte;

__declspec(noinline) NTSTATUS DispatchDeviceControl(PVOID device, IRP *irp)
{
    IO_STACK_LOCATION *stack = irp->CurrentStackLocation;
    (void)device;
    g_out_length = stack->Parameters.DeviceIoControl.OutputBufferLength;
    g_in_length = stack->Parameters.DeviceIoControl.InputBufferLength;
    g_code = stack->Parameters.DeviceIoControl.IoControlCode;
    if (g_code != 0x222003) {
        return 0;
    }
    g_type3_byte = *(volatile UCHAR *)stack->Parameters.DeviceIoControl.Type3InputBuffer;
    return 1;
}

NTSTATUS DriverEntry(PVOID driver_object, PVOID registry_path)
{
    /* MajorFunction is at 0x70 on x64 and 0x38 on x86;
     * IRP_MJ_DEVICE_CONTROL is 0x0E. */
    PVOID *major = (PVOID *)((UCHAR *)driver_object + (sizeof(PVOID) == 8 ? 0x70 : 0x38));
    (void)registry_path;
    major[0x0E] = (PVOID)DispatchDeviceControl;
    return 0;
}
