using System.Net;
using PathFlux.Application;
using PathFlux.Domain;

namespace PathFlux.Engine;

/// <summary>Offline admission contract. No implementation can authorize flows in production yet.</summary>
internal sealed record WfpFlowClaim(Guid Epoch, Guid RuleId, Guid FlowToken, uint ProcessId,
    string AppId, IPEndPoint Destination);
internal sealed record WfpAdmittedFlow(Guid ProfileId, IPEndPoint Destination);

internal static class WfpFlowAdmission
{
    // The future protected driver channel must atomically consume a one-time claim
    // bound to the actual accepted socket/endpoint and process instance. A caller-
    // supplied context or a syntactically valid WFP redirect record is NOT proof.
    // This offline function only compares an independently authenticated claim.
    internal static WfpAdmittedFlow Validate(WfpRedirectContext context, WfpFlowClaim? verifiedClaim,
        Guid currentEpoch, SelectiveTcpPlan activePlan)
    {
        if (!activePlan.IsValid || currentEpoch == Guid.Empty || context.Epoch != currentEpoch ||
            verifiedClaim is not { } claim || claim.Epoch != currentEpoch ||
            claim.RuleId != context.RuleId || claim.FlowToken != context.FlowToken ||
            claim.ProcessId != context.ProcessId || !claim.Destination.Equals(context.Destination))
            throw new IOException("RedirectClaimRejected");

        var matches = activePlan.Entries.Where(e => e.RuleId == claim.RuleId).ToArray();
        if (matches.Length != 1 || matches[0].Action != RouteAction.Proxy ||
            matches[0].ProfileId is not { } profile || profile == Guid.Empty ||
            string.IsNullOrEmpty(claim.AppId) || !string.Equals(matches[0].AppId, claim.AppId, StringComparison.Ordinal))
            throw new IOException("RedirectPolicyRejected");
        // Only the active trusted policy supplies a profile, never bytes from the context.
        var address = context.Destination.Address;
        return new(profile, new IPEndPoint(new IPAddress(address.GetAddressBytes()), context.Destination.Port));
    }
}
