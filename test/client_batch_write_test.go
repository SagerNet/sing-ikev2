package test

import (
	"context"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	ikev2 "github.com/sagernet/sing-ikev2"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
)

func newTestOutboundPacketBuffers(options ikev2.ClientOptions, packets [][]byte) []*buf.Buffer {
	frontHeadroom, rearHeadroom := options.DataPacketHeadroom()
	return common.Map(packets, func(packet []byte) *buf.Buffer {
		buffer := buf.NewSize(frontHeadroom + len(packet) + rearHeadroom)
		buffer.Advance(frontHeadroom)
		common.Must1(buffer.Write(packet))
		return buffer
	})
}

func TestClientBatchWriteSkipsRejectedPackets(t *testing.T) {
	t.Parallel()
	environment := startClientLifecycleEnvironment(t, clientLifecycleOptions{})
	client := environment.client
	outsideAddress := netip.MustParseAddr("10.150.0.3")
	mtu := int(environment.configuration.MTU)
	for batchIndex, write := range []func(packets [][]byte) ([]ikev2.RejectedPacket, error){
		client.WriteDataPackets,
		func(packets [][]byte) ([]ikev2.RejectedPacket, error) {
			return client.WriteDataPacketBuffers(newTestOutboundPacketBuffers(environment.options, packets))
		},
	} {
		sequence := uint16(batchIndex * 2)
		requests := [][]byte{
			buildICMPEchoRequest(t, environment.clientAddress, environment.serverAddress, 0x5b00, sequence+1, []byte("sing-ikev2-batch-first")),
			buildICMPEchoRequest(t, environment.clientAddress, environment.serverAddress, 0x5b00, sequence+2, []byte("sing-ikev2-batch-second")),
		}
		outsideRequest := buildICMPEchoRequest(t, environment.clientAddress, outsideAddress, 0x5b00, sequence+1, []byte("sing-ikev2-batch-outside"))
		oversizedRequest := buildICMPEchoRequest(t, environment.clientAddress, environment.serverAddress, 0x5b00, sequence+1, make([]byte, mtu-27))
		rejected, err := write([][]byte{
			requests[0],
			outsideRequest,
			oversizedRequest,
			requests[1],
		})
		if err != nil {
			t.Fatalf("write batch %d: %v", batchIndex, err)
		}
		assertRejectedPackets(t, rejected, []expectedRejectedPacket{
			{reason: ikev2.PacketRejectNoRoute, packet: outsideRequest},
			{reason: ikev2.PacketRejectTooBig, packet: oversizedRequest, mtu: environment.configuration.MTU},
		})
		for len(requests) != 0 {
			readContext, cancelRead := context.WithTimeout(environment.ctx, 15*time.Second)
			reply, readError := readClientDataPacket(readContext, client)
			cancelRead()
			if readError != nil {
				t.Fatalf("read echo reply of batch %d: %v", batchIndex, readError)
			}
			requestIndex := slices.IndexFunc(requests, func(request []byte) bool {
				return validateICMPEchoReply(request, reply) == nil
			})
			if requestIndex < 0 {
				t.Fatalf("unexpected echo reply in batch %d", batchIndex)
			}
			requests = slices.Delete(requests, requestIndex, requestIndex+1)
		}
	}
}

func TestClientConcurrentBatchWrites(t *testing.T) {
	t.Parallel()
	const (
		writerCount = 4
		batchSize   = 100
	)
	clientAddress := netip.MustParseAddr("10.156.0.2")
	serverAddress := netip.MustParseAddr("10.156.0.1")
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancel)
	loopback := listenLoopbackServer(t, true)
	server, err := ikev2.NewServer(ikev2.ServerOptions{
		Logger:           newTestLogger(t, "server"),
		Context:          ctx,
		LocalID:          "server.test",
		Authentication:   ikev2.ServerAuthenticationOptions{PresharedKey: []byte(tcpEncapsulationPSK)},
		AddressPools:     []netip.Prefix{netip.PrefixFrom(clientAddress, 32)},
		Routes:           []netip.Prefix{netip.PrefixFrom(serverAddress, 32)},
		NewOutboundQueue: newTestOutboundQueue,
	})
	if err != nil {
		t.Fatalf("create IKEv2 server: %v", err)
	}
	t.Cleanup(func() { _ = server.Close() })
	err = server.Start(loopback.transport)
	if err != nil {
		t.Fatalf("start IKEv2 server: %v", err)
	}
	configurations := make(chan ikev2.TunnelConfiguration, 1)
	clientOptions := ikev2.ClientOptions{
		Logger:    newTestLogger(t, "client"),
		Context:   ctx,
		Server:    M.SocksaddrFrom(loopback.address.Addr, loopback.tcpPort),
		Transport: ikev2.TransportTCP,
		LocalID:   "client.test",
		RemoteID:  "server.test",
		Authentication: ikev2.ClientAuthenticationOptions{
			PresharedKey: []byte(tcpEncapsulationPSK),
		},
		OnTunnelConfiguration: recordTunnelConfigurations(configurations),
	}
	client, err := ikev2.NewClient(clientOptions)
	if err != nil {
		t.Fatalf("create IKEv2 client: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })
	err = client.Start()
	if err != nil {
		t.Fatalf("start IKEv2 client: %v", err)
	}
	waitForTunnelConfiguration(t, client, configurations, 10*time.Second)
	batches := make([][][]byte, writerCount)
	pendingRequests := make(map[[2]uint16]bool, writerCount*batchSize)
	for writerIndex := range batches {
		identifier := uint16(0x5c00 + writerIndex)
		for sequence := uint16(1); sequence <= batchSize; sequence++ {
			batches[writerIndex] = append(batches[writerIndex], buildICMPEchoRequest(t, clientAddress, serverAddress, identifier, sequence, []byte("sing-ikev2-concurrent-batch")))
			pendingRequests[[2]uint16{identifier, sequence}] = true
		}
	}
	writeStart := make(chan struct{})
	var wg sync.WaitGroup
	for _, batch := range batches {
		wg.Go(func() {
			<-writeStart
			rejected, writeError := client.WriteDataPacketBuffers(newTestOutboundPacketBuffers(clientOptions, batch))
			if writeError != nil {
				t.Errorf("write concurrent batch: %v", writeError)
			}
			if len(rejected) != 0 {
				t.Errorf("concurrent batch rejected %d packets: %v", len(rejected), rejectedPacketError(rejected[0]))
			}
		})
	}
	close(writeStart)
	wg.Wait()
	for len(pendingRequests) != 0 {
		readContext, cancelRead := context.WithTimeout(ctx, 5*time.Second)
		dataPacket, readError := readServerDataPacket(readContext, server)
		cancelRead()
		if readError != nil {
			t.Fatalf("read echo requests: %d of %d missing: %v", len(pendingRequests), writerCount*batchSize, readError)
		}
		echo, _, _, parseError := parseICMPEchoPacket(dataPacket)
		if parseError != nil {
			t.Fatalf("parse echo request: %v", parseError)
		}
		delete(pendingRequests, [2]uint16{echo.identifier, echo.sequence})
	}
}
