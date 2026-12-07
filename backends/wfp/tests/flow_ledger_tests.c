#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "../flow_ledger.h"

static PF_FLOW_LEDGER ledger;
static const unsigned char epoch[16] = {1};
static const unsigned char next_epoch[16] = {2};

static PATHFLUX_REDIRECT_CONTEXT_V1 Context(unsigned char token)
{
    PATHFLUX_REDIRECT_CONTEXT_V1 c = {0};
    memcpy(c.magic, "PFX1", 4);
    c.version_le[0] = 1; c.size_le[0] = 80;
    memcpy(c.epoch, epoch, 16);
    c.rule_id[0] = 3; c.flow_token[0] = token;
    c.process_id_le[0] = 5; c.family = 4; c.protocol = 6;
    c.port_be[0] = 1; c.port_be[1] = 187;
    c.address[0] = 192; c.address[2] = 2; c.address[3] = 42;
    return c;
}

static PF_FLOW_BINDING Binding(unsigned char connection)
{
    PF_FLOW_BINDING b = {{4}, {0}};
    b.connection_instance[0] = connection;
    return b;
}

static void ReplayAndBinding(void)
{
    PATHFLUX_REDIRECT_CONTEXT_V1 c = Context(1), other = c;
    PF_FLOW_BINDING b = Binding(1), wrong = b;
    assert(PfLedgerStart(&ledger, epoch, 100) == PF_LEDGER_OK);
    assert(PfLedgerIssue(&ledger, &c, &b, 100, 1000) == PF_LEDGER_OK);
    assert(PfLedgerIssue(&ledger, &c, &b, 101, 1000) == PF_LEDGER_DUPLICATE);
    wrong.process_instance[0] = 9;
    assert(PfLedgerConsume(&ledger, &c, &wrong, 102) == PF_LEDGER_MISMATCH);
    wrong = Binding(2);
    assert(PfLedgerConsume(&ledger, &c, &wrong, 102) == PF_LEDGER_MISMATCH);
    other.port_be[1] ^= 1;
    assert(PfLedgerConsume(&ledger, &other, &b, 103) == PF_LEDGER_MISMATCH);
    other = c; other.rule_id[0] ^= 1;
    assert(PfLedgerConsume(&ledger, &other, &b, 103) == PF_LEDGER_MISMATCH);
    assert(PfLedgerConsume(&ledger, &c, &b, 104) == PF_LEDGER_OK);
    assert(PfLedgerConsume(&ledger, &c, &b, 104) == PF_LEDGER_CONSUMED);
    assert(PfLedgerIssue(&ledger, &c, &b, 104, 1000) == PF_LEDGER_DUPLICATE);
    other = Context(2);
    assert(PfLedgerIssue(&ledger, &other, &b, 104, 1000) == PF_LEDGER_DUPLICATE);
    PfLedgerStop(&ledger);
    assert(PfLedgerConsume(&ledger, &c, &b, 105) == PF_LEDGER_STALE);
}

static void ExpireRevokeAndEpoch(void)
{
    PATHFLUX_REDIRECT_CONTEXT_V1 c = Context(1);
    PF_FLOW_BINDING b = Binding(1);
    assert(PfLedgerStart(&ledger, epoch, 100) == PF_LEDGER_OK);
    assert(PfLedgerIssue(&ledger, &c, &b, 100, 20) == PF_LEDGER_OK);
    assert(PfLedgerConsume(&ledger, &c, &b, 99) == PF_LEDGER_STALE);
    assert(PfLedgerConsume(&ledger, &c, &b, 120) == PF_LEDGER_NOT_FOUND);
    c = Context(2);
    assert(PfLedgerIssue(&ledger, &c, &b, 120, 20) == PF_LEDGER_OK);
    assert(PfLedgerRevoke(&ledger, c.flow_token, 121) == PF_LEDGER_OK);
    assert(PfLedgerConsume(&ledger, &c, &b, 122) == PF_LEDGER_CONSUMED);
    assert(PfLedgerStart(&ledger, next_epoch, 123) == PF_LEDGER_OK);
    assert(PfLedgerIssue(&ledger, &c, &b, 124, 20) == PF_LEDGER_STALE);
    assert(PfLedgerConsume(&ledger, &c, &b, 124) == PF_LEDGER_STALE);
    memcpy(c.epoch, next_epoch, 16);
    assert(PfLedgerConsume(&ledger, &c, &b, 124) == PF_LEDGER_NOT_FOUND);
}

static void CapacityAndNoEviction(void)
{
    unsigned int i;
    PATHFLUX_REDIRECT_CONTEXT_V1 c;
    PF_FLOW_BINDING b;
    assert(PfLedgerStart(&ledger, epoch, 0) == PF_LEDGER_OK);
    for (i = 1; i <= PF_LEDGER_CAPACITY; ++i)
    {
        c = Context((unsigned char)i); b = Binding((unsigned char)i);
        assert(PfLedgerIssue(&ledger, &c, &b, 0, 100) == PF_LEDGER_OK);
    }
    c = Context(65); b = Binding(65);
    assert(PfLedgerIssue(&ledger, &c, &b, 0, 100) == PF_LEDGER_FULL);
    c = Context(1); b = Binding(1);
    assert(PfLedgerConsume(&ledger, &c, &b, 1) == PF_LEDGER_OK);
    c = Context(65); b = Binding(65);
    assert(PfLedgerIssue(&ledger, &c, &b, 1, 100) == PF_LEDGER_FULL);
    assert(PfLedgerIssue(&ledger, &c, &b, 100, 100) == PF_LEDGER_OK);
    assert(PfLedgerConsume(&ledger, &c, &b, 101) == PF_LEDGER_OK);
}

static void InvalidAndOverflow(void)
{
    PATHFLUX_REDIRECT_CONTEXT_V1 c = Context(1);
    PF_FLOW_BINDING b = Binding(1);
    assert(PfLedgerStart(&ledger, epoch, 0) == PF_LEDGER_OK);
    assert(PfLedgerIssue(&ledger, &c, &b, 0, 0) == PF_LEDGER_INVALID);
    assert(PfLedgerIssue(&ledger, &c, &b, 0, 10001) == PF_LEDGER_INVALID);
    assert(PfLedgerIssue(&ledger, &c, &b, (PF_TICK)-1, 1) == PF_LEDGER_INVALID);
    c.address[4] = 1;
    assert(PfLedgerIssue(&ledger, &c, &b, 0, 1) == PF_LEDGER_INVALID);
    c = Context(1); c.protocol = 17;
    assert(PfLedgerIssue(&ledger, &c, &b, 0, 1) == PF_LEDGER_INVALID);
    c = Context(1); c.flow_token[0] = 0;
    assert(PfLedgerIssue(&ledger, &c, &b, 0, 1) == PF_LEDGER_INVALID);
    c = Context(1); c.family = 6; memset(c.address, 0, 16);
    c.address[0] = 0xfe; c.address[1] = 0x80;
    assert(PfLedgerIssue(&ledger, &c, &b, 0, 1) == PF_LEDGER_INVALID);
    c.address[0] = 0x20; c.address[1] = 1;
    assert(PfLedgerIssue(&ledger, &c, &b, 0, 1) == PF_LEDGER_OK);
    assert(PfLedgerConsume(&ledger, &c, &b, 0) == PF_LEDGER_OK);
}

int main(void)
{
    ReplayAndBinding(); ExpireRevokeAndEpoch(); CapacityAndNoEviction(); InvalidAndOverflow();
    puts("PASS: native flow ledger replay, binding, expiry, epoch, capacity, malformed input");
    return 0;
}
