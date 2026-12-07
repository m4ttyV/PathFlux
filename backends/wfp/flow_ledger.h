#ifndef PATHFLUX_FLOW_LEDGER_H
#define PATHFLUX_FLOW_LEDGER_H
/*
 * Native, bounded claim bookkeeping for future WFP integration.
 * NOT a source of authenticated process/connection identities.
 * All operations require one caller-owned lock. No IOCTL or classify caller yet.
 */
#if defined(PATHFLUX_WDK)
typedef UINT64 PF_TICK;
#else
#include <stdint.h>
typedef uint64_t PF_TICK;
#endif
#include "redirect_context.h"

#define PF_LEDGER_CAPACITY 64
#define PF_LEDGER_MAX_TTL_MS 10000

typedef enum PF_LEDGER_RESULT {
    PF_LEDGER_OK = 0,
    PF_LEDGER_INVALID,
    PF_LEDGER_STALE,
    PF_LEDGER_DUPLICATE,
    PF_LEDGER_FULL,
    PF_LEDGER_NOT_FOUND,
    PF_LEDGER_MISMATCH,
    PF_LEDGER_CONSUMED
} PF_LEDGER_RESULT;

typedef struct PF_FLOW_BINDING {
    /* Opaque identifiers from a future trusted kernel adapter, not PID,
       user-provided socket handles, tuple hashes, or user-controlled bytes. */
    unsigned char process_instance[16];
    unsigned char connection_instance[16];
} PF_FLOW_BINDING;

typedef struct PF_FLOW_SLOT {
    PATHFLUX_REDIRECT_CONTEXT_V1 context;
    PF_FLOW_BINDING binding;
    PF_TICK expires;
    unsigned char state; /* 0 empty, 1 pending, 2 consumed/revoked tombstone */
} PF_FLOW_SLOT;

typedef struct PF_FLOW_LEDGER {
    unsigned char epoch[16];
    PF_TICK last_tick;
    unsigned char active;
    PF_FLOW_SLOT slots[PF_LEDGER_CAPACITY];
} PF_FLOW_LEDGER;

/* Initialize a fresh epoch. Caller must choose a new unpredictable epoch,
   and must never reuse a flow token within that epoch (even after expiry). */
PF_LEDGER_RESULT PfLedgerStart(PF_FLOW_LEDGER* ledger, const unsigned char epoch[16], PF_TICK now);
void PfLedgerStop(PF_FLOW_LEDGER* ledger);
PF_LEDGER_RESULT PfLedgerIssue(PF_FLOW_LEDGER* ledger, const PATHFLUX_REDIRECT_CONTEXT_V1* context,
    const PF_FLOW_BINDING* binding, PF_TICK now, PF_TICK ttl_ms);
PF_LEDGER_RESULT PfLedgerConsume(PF_FLOW_LEDGER* ledger, const PATHFLUX_REDIRECT_CONTEXT_V1* context,
    const PF_FLOW_BINDING* binding, PF_TICK now);
PF_LEDGER_RESULT PfLedgerRevoke(PF_FLOW_LEDGER* ledger, const unsigned char token[16], PF_TICK now);
#endif
