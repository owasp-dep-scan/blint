/* A minimal native Windows driver with an IOCTL dispatch routine, written
 * and licensed by the blint memory-safety corpus (MIT). It has no CRT:
 * DriverEntry installs DispatchDeviceControl in DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL]
 * and the dispatch routine reads the IRP's buffered input through a local
 * copy helper that does not bound the length to its 16-byte buffer. The
 * structure layouts follow the Windows x64/ARM64 WDK headers; the offsets
 * are the ones the memory-safety corpus's driver model cites.
 */
typedef unsigned char UCHAR;
typedef unsigned short USHORT;
typedef unsigned int ULONG;
typedef long NTSTATUS;
typedef void *PVOID;

typedef struct _IO_STACK_LOCATION {
    UCHAR pad0[8];
    ULONG OutputBufferLength;   /* 0x08 */
    ULONG InputBufferLength;    /* 0x0C */
    ULONG IoControlCode;        /* 0x10 */
    UCHAR pad1[4];
    PVOID Type3InputBuffer;     /* 0x18 */
} IO_STACK_LOCATION;

typedef struct _IRP {
    UCHAR pad0[0x18];
    PVOID SystemBuffer;         /* AssociatedIrp.SystemBuffer at 0x18 */
    UCHAR pad1[0x70 - 0x20];
    PVOID UserBuffer;           /* 0x70 */
    UCHAR pad2[0xB8 - 0x78];
    IO_STACK_LOCATION *CurrentStackLocation; /* 0xB8 */
} IRP;

typedef struct _DRIVER_OBJECT {
    UCHAR pad[0xE0];
    PVOID DeviceControl;        /* MajorFunction[IRP_MJ_DEVICE_CONTROL], 0x70 + 0x0E*8 */
} DRIVER_OBJECT;

__declspec(noinline)
static void copy_bytes(char *dst, const char *src, ULONG len)
{
    ULONG i;
    for (i = 0; i < len; i++) {
        dst[i] = src[i];
    }
}

__declspec(noinline)
static NTSTATUS DispatchDeviceControl(PVOID device, IRP *irp)
{
    char buf[16];
    IO_STACK_LOCATION *stack = irp->CurrentStackLocation;
    ULONG len = stack->InputBufferLength;
    (void)device;
    if (stack->IoControlCode != 0x222004) {
        return 0;
    }
    copy_bytes(buf, (const char *)irp->SystemBuffer, len);
    /* A pointer read straight from the buffered input, followed without
     * a check against a known object. */
    {
        char *const *from_input = (char *const *)irp->SystemBuffer;
        if (from_input != 0) {
            return (NTSTATUS)from_input[0][0];
        }
    }
    return (NTSTATUS)buf[0];
}

NTSTATUS DriverEntry(PVOID driver_object, PVOID registry_path)
{
    DRIVER_OBJECT *driver = (DRIVER_OBJECT *)driver_object;
    (void)registry_path;
    driver->DeviceControl = (PVOID)DispatchDeviceControl;
    return 0;
}
