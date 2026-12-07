/*
 * PathFlux WFP driver, registration-only milestone.
 * NO redirect, no persistent objects. Read-only privileged capability query.
 * Reject filter attachment until trusted flow admission is implemented.
 */
#define NDIS_SUPPORT_NDIS6 1
#define NDIS630 1
#pragma warning(push)
#pragma warning(disable: 4201 4324) /* WDK anonymous unions/alignment only */
#include <ntddk.h>
#include <ndis.h>
#include <fwpsk.h>
#include <wdmsec.h>
#pragma warning(pop)
#define PATHFLUX_WDK 1
#include "../redirect_context.h"
#include "../control_protocol.h"

static PDEVICE_OBJECT g_device;
static UINT32 g_v4_id;
static UINT32 g_v6_id;
static BOOLEAN g_v4_registered;
static BOOLEAN g_v6_registered;
static BOOLEAN g_link_created;
static UNICODE_STRING g_link = RTL_CONSTANT_STRING(L"\\DosDevices\\PathFluxWfpLab");
static const GUID g_device_class =
    {0x4630b878, 0x5ba2, 0x49b8, {0x90,0x3f,0x3d,0xc0,0x18,0x26,0x52,0xc4}};

/* Distinct private runtime callout identities. These are NOT WFP layer GUIDs. */
static const GUID g_callout_v4 =
    {0x70c28f3b, 0x4f36, 0x4ee1, {0xa8,0x33,0x54,0x0d,0xc3,0x49,0x42,0x91}};
static const GUID g_callout_v6 =
    {0x70c28f3c, 0x4f36, 0x4ee1, {0xa8,0x33,0x54,0x0d,0xc3,0x49,0x42,0x91}};

DRIVER_INITIALIZE DriverEntry;
static DRIVER_UNLOAD PfUnload;
static DRIVER_DISPATCH PfUnsupported;
static DRIVER_DISPATCH PfOpenClose;
static DRIVER_DISPATCH PfDeviceControl;
/* FWPS_CALLOUT_*_FN1 are pointer typedefs, not function declarations.
 * The definitions below precede PfRegister, which type-checks assignment. */

static void NTAPI PfClassify(
    const FWPS_INCOMING_VALUES0* values,
    const FWPS_INCOMING_METADATA_VALUES0* metadata,
    void* layerData,
    const void* classifyContext,
    const FWPS_FILTER1* filter,
    UINT64 flowContext,
    FWPS_CLASSIFY_OUT0* result)
{
    UNREFERENCED_PARAMETER(values);
    UNREFERENCED_PARAMETER(metadata);
    UNREFERENCED_PARAMETER(layerData);
    UNREFERENCED_PARAMETER(classifyContext);
    UNREFERENCED_PARAMETER(filter);
    UNREFERENCED_PARAMETER(flowContext);

    /* Registration smoke only. Never permit over another filter's decision. */
    if ((result->rights & FWPS_RIGHT_ACTION_WRITE) != 0)
        result->actionType = FWP_ACTION_CONTINUE;
}

static NTSTATUS NTAPI PfNotify(
    FWPS_CALLOUT_NOTIFY_TYPE type,
    const GUID* filterKey,
    FWPS_FILTER1* filter)
{
    UNREFERENCED_PARAMETER(filterKey);
    UNREFERENCED_PARAMETER(filter);
    /* There is no trustworthy relay/claim channel yet. Do not activate capture. */
    if (type == FWPS_CALLOUT_NOTIFY_ADD_FILTER)
        return STATUS_NOT_SUPPORTED;
    return STATUS_SUCCESS;
}

static NTSTATUS PfRegister(const GUID* key, UINT32* id)
{
    FWPS_CALLOUT1 callout = {0};
    callout.calloutKey = *key;
    callout.classifyFn = PfClassify;
    callout.notifyFn = PfNotify;
    /* No flowDeleteFn: no flow association, injection or allocated flow state. */
    return FwpsCalloutRegister1(g_device, &callout, id);
}

static VOID PfReleaseCallouts(VOID)
{
    NTSTATUS status;
    /* No filter attachments or flow contexts are allowed by this milestone. */
    if (g_v6_registered)
    {
        status = FwpsCalloutUnregisterById0(g_v6_id);
        NT_ASSERT(NT_SUCCESS(status));
        UNREFERENCED_PARAMETER(status);
        g_v6_registered = FALSE;
    }
    if (g_v4_registered)
    {
        status = FwpsCalloutUnregisterById0(g_v4_id);
        NT_ASSERT(NT_SUCCESS(status));
        UNREFERENCED_PARAMETER(status);
        g_v4_registered = FALSE;
    }
}

static NTSTATUS PfUnsupported(PDEVICE_OBJECT device, PIRP irp)
{
    UNREFERENCED_PARAMETER(device);
    irp->IoStatus.Status = STATUS_INVALID_DEVICE_REQUEST;
    irp->IoStatus.Information = 0;
    IoCompleteRequest(irp, IO_NO_INCREMENT);
    return STATUS_INVALID_DEVICE_REQUEST;
}

static NTSTATUS PfComplete(PIRP irp, NTSTATUS status, ULONG_PTR size)
{
    irp->IoStatus.Status = status;
    irp->IoStatus.Information = size;
    IoCompleteRequest(irp, IO_NO_INCREMENT);
    return status;
}

static NTSTATUS PfOpenClose(PDEVICE_OBJECT device, PIRP irp)
{
    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(irp);
    UNREFERENCED_PARAMETER(device);
    if (stack->MajorFunction == IRP_MJ_CREATE && stack->FileObject->FileName.Length != 0)
        return PfComplete(irp, STATUS_OBJECT_NAME_NOT_FOUND, 0);
    return PfComplete(irp, STATUS_SUCCESS, 0);
}

static NTSTATUS PfDeviceControl(PDEVICE_OBJECT device, PIRP irp)
{
    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(irp);
    PATHFLUX_CONTROL_INFO_V1* info;
    UNREFERENCED_PARAMETER(device);
    if (stack->Parameters.DeviceIoControl.IoControlCode != PATHFLUX_IOCTL_QUERY_INFO)
        return PfComplete(irp, STATUS_INVALID_DEVICE_REQUEST, 0);
    if (stack->Parameters.DeviceIoControl.InputBufferLength != 0 ||
        stack->Parameters.DeviceIoControl.OutputBufferLength < sizeof(PATHFLUX_CONTROL_INFO_V1) ||
        irp->AssociatedIrp.SystemBuffer == NULL)
        return PfComplete(irp, STATUS_INVALID_BUFFER_SIZE, 0);

    info = (PATHFLUX_CONTROL_INFO_V1*)irp->AssociatedIrp.SystemBuffer;
    RtlZeroMemory(info, sizeof(*info));
    info->magic[0] = 'P'; info->magic[1] = 'F'; info->magic[2] = 'C'; info->magic[3] = '1';
    info->version_le[0] = 1;
    info->size_le[0] = PATHFLUX_CONTROL_INFO_V1_SIZE;
    info->capabilities_le[0] = PATHFLUX_CAP_QUERY_ONLY;
    /* No redirect/claim capability can be reported by this build. */
    return PfComplete(irp, STATUS_SUCCESS, sizeof(*info));
}

static VOID PfUnload(PDRIVER_OBJECT driver)
{
    UNREFERENCED_PARAMETER(driver);
    if (g_link_created)
    {
        IoDeleteSymbolicLink(&g_link);
        g_link_created = FALSE;
    }
    PfReleaseCallouts();
    if (g_device != NULL)
    {
        IoDeleteDevice(g_device);
        g_device = NULL;
    }
}

NTSTATUS DriverEntry(PDRIVER_OBJECT driver, PUNICODE_STRING registryPath)
{
    NTSTATUS status;
    ULONG i;
    UNICODE_STRING name = RTL_CONSTANT_STRING(L"\\Device\\PathFluxWfpLab");
    UNICODE_STRING sddl = RTL_CONSTANT_STRING(L"D:P(A;;GA;;;SY)(A;;GR;;;BA)");
    UNREFERENCED_PARAMETER(registryPath);

    for (i = 0; i <= IRP_MJ_MAXIMUM_FUNCTION; ++i)
        driver->MajorFunction[i] = PfUnsupported;
    driver->MajorFunction[IRP_MJ_CREATE] = PfOpenClose;
    driver->MajorFunction[IRP_MJ_CLEANUP] = PfOpenClose;
    driver->MajorFunction[IRP_MJ_CLOSE] = PfOpenClose;
    driver->MajorFunction[IRP_MJ_DEVICE_CONTROL] = PfDeviceControl;
    driver->DriverUnload = PfUnload;

    /* System full access, elevated Administrators read access, no Everyone/Users.
       FILE_DEVICE_SECURE_OPEN applies ACL to subordinate paths as well. */
    status = IoCreateDeviceSecure(driver, 0, &name, FILE_DEVICE_NETWORK,
                            FILE_DEVICE_SECURE_OPEN, FALSE, &sddl, &g_device_class, &g_device);
    if (!NT_SUCCESS(status))
        return status;

    status = PfRegister(&g_callout_v4, &g_v4_id);
    if (!NT_SUCCESS(status))
        goto fail;
    g_v4_registered = TRUE;

    status = PfRegister(&g_callout_v6, &g_v6_id);
    if (!NT_SUCCESS(status))
        goto fail;
    g_v6_registered = TRUE;

    status = IoCreateSymbolicLink(&g_link, &name);
    if (!NT_SUCCESS(status))
        goto fail;
    g_link_created = TRUE;
    g_device->Flags &= ~DO_DEVICE_INITIALIZING;
    return STATUS_SUCCESS;

fail:
    PfUnload(driver);
    return status;
}
