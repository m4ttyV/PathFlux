/*
 * PathFlux WFP driver, registration-only milestone.
 * NO redirect, no persistent objects, no user-accessible device interface.
 * Reject filter attachment until trusted flow admission is implemented.
 */
#include <ntddk.h>
#include <fwpsk.h>
#include "../redirect_context.h"

static PDEVICE_OBJECT g_device;
static UINT32 g_v4_id;
static UINT32 g_v6_id;
static BOOLEAN g_v4_registered;
static BOOLEAN g_v6_registered;

/* Distinct private runtime callout identities. These are NOT WFP layer GUIDs. */
static const GUID g_callout_v4 =
    {0x70c28f3b, 0x4f36, 0x4ee1, {0xa8,0x33,0x54,0x0d,0xc3,0x49,0x42,0x91}};
static const GUID g_callout_v6 =
    {0x70c28f3c, 0x4f36, 0x4ee1, {0xa8,0x33,0x54,0x0d,0xc3,0x49,0x42,0x91}};

DRIVER_INITIALIZE DriverEntry;
static DRIVER_UNLOAD PfUnload;
static DRIVER_DISPATCH PfUnsupported;
static FWPS_CALLOUT_CLASSIFY_FN1 PfClassify;
static FWPS_CALLOUT_NOTIFY_FN1 PfNotify;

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

static VOID PfUnload(PDRIVER_OBJECT driver)
{
    UNREFERENCED_PARAMETER(driver);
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
    UNREFERENCED_PARAMETER(registryPath);

    for (i = 0; i <= IRP_MJ_MAXIMUM_FUNCTION; ++i)
        driver->MajorFunction[i] = PfUnsupported;
    driver->DriverUnload = PfUnload;

    /* Unnamed device; no symbolic link, IOCTL, or user-mode endpoint. */
    status = IoCreateDevice(driver, 0, NULL, FILE_DEVICE_NETWORK,
                            FILE_DEVICE_SECURE_OPEN, FALSE, &g_device);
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

    g_device->Flags &= ~DO_DEVICE_INITIALIZING;
    return STATUS_SUCCESS;

fail:
    PfUnload(driver);
    return status;
}
