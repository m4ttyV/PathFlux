/* Explicit project-owned flag; MSVC reserves _KERNEL_MODE. */
#if defined(PATHFLUX_WDK)
#include <ntddk.h>
#endif
#include "flow_ledger.h"

static void PfZero(void* target, unsigned int size)
{
    unsigned char* p = (unsigned char*)target;
    while (size-- != 0) *p++ = 0;
}

static int PfEqual(const unsigned char* a, const unsigned char* b, unsigned int size)
{
    unsigned int diff = 0;
    while (size-- != 0) diff |= (unsigned int)(*a++ ^ *b++);
    return diff == 0;
}

static int PfNonzero(const unsigned char* p, unsigned int size)
{
    unsigned int bits = 0;
    while (size-- != 0) bits |= *p++;
    return bits != 0;
}

static int PfValidContext(const PATHFLUX_REDIRECT_CONTEXT_V1* c)
{
    unsigned int i;
    unsigned long pid;
    if (c == 0 || c->magic[0] != 'P' || c->magic[1] != 'F' ||
        c->magic[2] != 'X' || c->magic[3] != '1' ||
        c->version_le[0] != 1 || c->version_le[1] != 0 ||
        c->size_le[0] != PATHFLUX_REDIRECT_CONTEXT_V1_SIZE || c->size_le[1] != 0 ||
        c->protocol != 6 || !PfNonzero(c->port_be, 2) ||
        !PfNonzero(c->epoch, 16) || !PfNonzero(c->rule_id, 16) ||
        !PfNonzero(c->flow_token, 16)) return 0;
    pid = (unsigned long)c->process_id_le[0] | ((unsigned long)c->process_id_le[1] << 8) |
        ((unsigned long)c->process_id_le[2] << 16) | ((unsigned long)c->process_id_le[3] << 24);
    if (pid <= 4) return 0;
    if (c->family == 4)
    {
        if (c->address[0] == 0 || c->address[0] >= 224) return 0;
        for (i = 4; i < 16; ++i) if (c->address[i] != 0) return 0;
        return 1;
    }
    if (c->family != 6 || !PfNonzero(c->address, 16) || c->address[0] == 255) return 0;
    /* IPv6 link-local, site-local and mapped forms are unsupported in v1. */
    if (c->address[0] == 254 && (c->address[1] & 192) >= 128) return 0;
    if (!PfNonzero(c->address, 10) && c->address[10] == 255 && c->address[11] == 255) return 0;
    return 1;
}

static int PfValidBinding(const PF_FLOW_BINDING* b)
{
    return b != 0 && PfNonzero(b->process_instance, 16) && PfNonzero(b->connection_instance, 16);
}

static PF_LEDGER_RESULT PfAdvance(PF_FLOW_LEDGER* ledger, PF_TICK now)
{
    unsigned int i;
    if (ledger == 0 || !ledger->active || now < ledger->last_tick) return PF_LEDGER_STALE;
    ledger->last_tick = now;
    for (i = 0; i < PF_LEDGER_CAPACITY; ++i)
        if (ledger->slots[i].state != 0 && now >= ledger->slots[i].expires)
            PfZero(&ledger->slots[i], (unsigned int)sizeof(PF_FLOW_SLOT));
    return PF_LEDGER_OK;
}

void PfLedgerStop(PF_FLOW_LEDGER* ledger)
{
    if (ledger != 0) PfZero(ledger, (unsigned int)sizeof(*ledger));
}

PF_LEDGER_RESULT PfLedgerStart(PF_FLOW_LEDGER* ledger, const unsigned char epoch[16], PF_TICK now)
{
    unsigned int i;
    unsigned char copy[16];
    if (ledger == 0 || epoch == 0 || !PfNonzero(epoch, 16)) return PF_LEDGER_INVALID;
    /* Permit callers to supply bytes that alias the ledger, without losing them. */
    for (i = 0; i < 16; ++i) copy[i] = epoch[i];
    PfLedgerStop(ledger);
    for (i = 0; i < 16; ++i) ledger->epoch[i] = copy[i];
    ledger->last_tick = now;
    ledger->active = 1;
    return PF_LEDGER_OK;
}

PF_LEDGER_RESULT PfLedgerIssue(PF_FLOW_LEDGER* ledger, const PATHFLUX_REDIRECT_CONTEXT_V1* context,
    const PF_FLOW_BINDING* binding, PF_TICK now, PF_TICK ttl_ms)
{
    unsigned int i;
    PF_FLOW_SLOT* free_slot = 0;
    PF_LEDGER_RESULT result;
    if (!PfValidContext(context) || !PfValidBinding(binding) || ttl_ms == 0 ||
        ttl_ms > PF_LEDGER_MAX_TTL_MS || now > ((PF_TICK)-1) - ttl_ms) return PF_LEDGER_INVALID;
    result = PfAdvance(ledger, now);
    if (result != PF_LEDGER_OK) return result;
    if (!PfEqual(context->epoch, ledger->epoch, 16)) return PF_LEDGER_STALE;
    for (i = 0; i < PF_LEDGER_CAPACITY; ++i)
    {
        PF_FLOW_SLOT* slot = &ledger->slots[i];
        if (slot->state == 0) { if (free_slot == 0) free_slot = slot; continue; }
        /* A connection instance must not acquire multiple outstanding claims. */
        if (PfEqual(slot->context.flow_token, context->flow_token, 16) ||
            PfEqual(slot->binding.connection_instance, binding->connection_instance, 16))
            return PF_LEDGER_DUPLICATE;
    }
    if (free_slot == 0) return PF_LEDGER_FULL;
    free_slot->context = *context;
    free_slot->binding = *binding;
    free_slot->expires = now + ttl_ms;
    free_slot->state = 1;
    return PF_LEDGER_OK;
}

PF_LEDGER_RESULT PfLedgerConsume(PF_FLOW_LEDGER* ledger, const PATHFLUX_REDIRECT_CONTEXT_V1* context,
    const PF_FLOW_BINDING* binding, PF_TICK now)
{
    unsigned int i;
    PF_LEDGER_RESULT result;
    if (!PfValidContext(context) || !PfValidBinding(binding)) return PF_LEDGER_INVALID;
    result = PfAdvance(ledger, now);
    if (result != PF_LEDGER_OK) return result;
    if (!PfEqual(context->epoch, ledger->epoch, 16)) return PF_LEDGER_STALE;
    for (i = 0; i < PF_LEDGER_CAPACITY; ++i)
    {
        PF_FLOW_SLOT* slot = &ledger->slots[i];
        if (slot->state == 0 || !PfEqual(slot->context.flow_token, context->flow_token, 16)) continue;
        if (slot->state != 1) return PF_LEDGER_CONSUMED;
        if (!PfEqual((const unsigned char*)&slot->context, (const unsigned char*)context,
                PATHFLUX_REDIRECT_CONTEXT_V1_SIZE) ||
            !PfEqual(slot->binding.process_instance, binding->process_instance, 16) ||
            !PfEqual(slot->binding.connection_instance, binding->connection_instance, 16))
            return PF_LEDGER_MISMATCH;
        slot->state = 2;
        return PF_LEDGER_OK;
    }
    return PF_LEDGER_NOT_FOUND;
}

PF_LEDGER_RESULT PfLedgerRevoke(PF_FLOW_LEDGER* ledger, const unsigned char token[16], PF_TICK now)
{
    unsigned int i;
    PF_LEDGER_RESULT result;
    if (token == 0 || !PfNonzero(token, 16)) return PF_LEDGER_INVALID;
    result = PfAdvance(ledger, now);
    if (result != PF_LEDGER_OK) return result;
    for (i = 0; i < PF_LEDGER_CAPACITY; ++i)
    {
        PF_FLOW_SLOT* slot = &ledger->slots[i];
        if (slot->state == 0 || !PfEqual(slot->context.flow_token, token, 16)) continue;
        if (slot->state != 1) return PF_LEDGER_CONSUMED;
        slot->state = 2;
        return PF_LEDGER_OK;
    }
    return PF_LEDGER_NOT_FOUND;
}
