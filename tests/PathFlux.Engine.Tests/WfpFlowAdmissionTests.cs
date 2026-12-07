using System.Buffers.Binary;
using System.Net;
using PathFlux.Application;
using PathFlux.Domain;
using Xunit;

namespace PathFlux.Engine.Tests;

public sealed class WfpFlowAdmissionTests
{
    private static readonly Guid Epoch = Guid.Parse("11111111-2222-3333-4444-555555555555");
    private static readonly Guid Rule = Guid.Parse("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee");
    private static readonly Guid Token = Guid.Parse("12345678-9abc-def0-1234-56789abcdef0");
    private static readonly Guid Profile = Guid.Parse("01234567-89ab-cdef-0123-456789abcdef");

    private static byte[] Wire(string address = "192.0.2.42")
    {
        var bytes = new byte[80];
        "PFX1"u8.CopyTo(bytes);
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(4), 1);
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(6), 80);
        Epoch.TryWriteBytes(bytes.AsSpan(8, 16));
        Rule.TryWriteBytes(bytes.AsSpan(24, 16));
        Token.TryWriteBytes(bytes.AsSpan(40, 16));
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(56), 1234);
        var ip = IPAddress.Parse(address).GetAddressBytes();
        bytes[60] = ip.Length == 4 ? (byte)4 : (byte)6;
        bytes[61] = 6;
        BinaryPrimitives.WriteUInt16BigEndian(bytes.AsSpan(62), 8443);
        ip.CopyTo(bytes, 64);
        return bytes;
    }

    private static WfpFlowClaim Claim(WfpRedirectContext c)
        => new(c.Epoch, c.RuleId, c.FlowToken, c.ProcessId, "APP-A", new(c.Destination.Address, c.Destination.Port));
    private static SelectiveTcpPlan Plan(RouteAction action = RouteAction.Proxy)
        => new([new("APP-A", Rule, action, action == RouteAction.Proxy ? Profile : null)], []);

    [Theory]
    [InlineData("192.0.2.42")]
    [InlineData("2001:db8::42")]
    public void ParseAndAdmitOnlyUnderMatchingClaimAndPolicy(string address)
    {
        var c = WfpRedirectContext.Parse(Wire(address));
        Assert.Equal(Epoch, c.Epoch); Assert.Equal(Rule, c.RuleId); Assert.Equal(Token, c.FlowToken);
        Assert.Equal(1234u, c.ProcessId); Assert.Equal(new IPEndPoint(IPAddress.Parse(address), 8443), c.Destination);
        var admitted = WfpFlowAdmission.Validate(c, Claim(c), Epoch, Plan());
        Assert.Equal(Profile, admitted.ProfileId); Assert.Equal(c.Destination, admitted.Destination);
        Assert.NotSame(c.Destination, admitted.Destination);
    }

    [Theory]
    [InlineData(0, 0)] [InlineData(4, 2)] [InlineData(6, 79)]
    [InlineData(60, 2)] [InlineData(61, 17)] [InlineData(68, 1)]
    public void MalformedContextRejected(int offset, byte value)
    {
        var bytes = Wire(); bytes[offset] = value;
        Assert.Throws<IOException>(() => WfpRedirectContext.Parse(bytes));
    }

    [Fact]
    public void RejectsTruncatedExtraAndZeroPort()
    {
        var bytes = Wire();
        Assert.Throws<IOException>(() => WfpRedirectContext.Parse(bytes[..79]));
        Assert.Throws<IOException>(() => WfpRedirectContext.Parse([.. bytes, 0]));
        bytes[62] = bytes[63] = 0;
        Assert.Throws<IOException>(() => WfpRedirectContext.Parse(bytes));
    }

    [Theory]
    [InlineData("0.0.0.0")] [InlineData("224.0.0.1")] [InlineData("255.255.255.255")]
    [InlineData("::")] [InlineData("ff02::1")] [InlineData("fe80::1")] [InlineData("::ffff:192.0.2.1")]
    public void RejectsUnsupportedDestinations(string address)
        => Assert.Throws<IOException>(() => WfpRedirectContext.Parse(Wire(address)));

    [Fact]
    public void SyntacticallyValidContextAloneDoesNotAuthorizeAnything()
    {
        var c = WfpRedirectContext.Parse(Wire());
        Assert.Throws<IOException>(() => WfpFlowAdmission.Validate(c, null, Epoch, Plan()));
        Assert.Throws<IOException>(() => WfpFlowAdmission.Validate(c, Claim(c), Guid.NewGuid(), Plan()));
        Assert.Throws<IOException>(() => WfpFlowAdmission.Validate(c, Claim(c) with { AppId = "APP-B" }, Epoch, Plan()));
        Assert.Throws<IOException>(() => WfpFlowAdmission.Validate(c, Claim(c) with { ProcessId = 4321 }, Epoch, Plan()));
        Assert.Throws<IOException>(() => WfpFlowAdmission.Validate(c, Claim(c) with { FlowToken = Guid.NewGuid() }, Epoch, Plan()));
        Assert.Throws<IOException>(() => WfpFlowAdmission.Validate(c, Claim(c) with { Destination = new(IPAddress.Loopback, 8443) }, Epoch, Plan()));
        Assert.Throws<IOException>(() => WfpFlowAdmission.Validate(c, Claim(c), Epoch, Plan(RouteAction.Block)));
        Assert.Throws<IOException>(() => WfpFlowAdmission.Validate(c, Claim(c), Epoch, new([], [])));
    }
}
