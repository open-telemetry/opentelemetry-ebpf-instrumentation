// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build ignore

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/encoding"
	"google.golang.org/grpc/status"
)

const (
	// The server holds every stream open this long after its last message
	finishDelay = 100 * time.Millisecond
	// Long enough to connect and open the stream first
	streamTimeout = time.Second
)

type jsonCodec struct{}

func (jsonCodec) Name() string { return "json" }

func (jsonCodec) Marshal(value any) ([]byte, error) { return json.Marshal(value) }

func (jsonCodec) Unmarshal(data []byte, value any) error { return json.Unmarshal(data, value) }

type listRequest struct {
	Count int  `json:"count"`
	Fail  bool `json:"fail"`
}

type item struct {
	N int `json:"n"`
}

type listService interface{}

func handleList(_ any, stream grpc.ServerStream) error {
	var request listRequest
	if err := stream.RecvMsg(&request); err != nil {
		return err
	}
	for n := range request.Count {
		if err := stream.SendMsg(&item{N: n}); err != nil {
			return err
		}
	}

	time.Sleep(finishDelay)
	if request.Fail {
		return status.Error(codes.NotFound, "failed on request")
	}
	return nil
}

var (
	service = grpc.ServiceDesc{
		ServiceName: "ListService",
		HandlerType: (*listService)(nil),
		Streams: []grpc.StreamDesc{{
			StreamName:    "List",
			Handler:       handleList,
			ServerStreams: true,
		}},
	}
	listDesc = &grpc.StreamDesc{StreamName: "List", ServerStreams: true}
)

func main() {
	encoding.RegisterCodec(jsonCodec{})

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		fmt.Fprintf(os.Stderr, "listen error: %v\n", err)
		os.Exit(1)
	}
	server := grpc.NewServer(grpc.ForceServerCodec(jsonCodec{}))
	server.RegisterService(&service, struct{}{})
	go func() { _ = server.Serve(listener) }()

	conn, err := grpc.NewClient(
		listener.Addr().String(),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithDefaultCallOptions(grpc.ForceCodec(jsonCodec{})),
	)
	if err != nil {
		fmt.Fprintf(os.Stderr, "client error: %v\n", err)
		os.Exit(1)
	}
	fmt.Println("READY")

	// LIST <count> <fail> <receive on another goroutine>: read a stream until it ends
	// TIMEOUT: open a stream and never use it, so only its deadline ends it
	scanner := bufio.NewScanner(os.Stdin)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) == 1 && fields[0] == "EXIT" {
			_ = conn.Close()
			server.Stop()
			return
		}

		var err error
		switch {
		case len(fields) == 1 && fields[0] == "TIMEOUT":
			err = openUntilTimeout(conn)
		case len(fields) == 4 && fields[0] == "LIST":
			count, _ := strconv.Atoi(fields[1])
			request := listRequest{Count: count, Fail: fields[2] == "true"}
			err = list(conn, request, fields[3] == "true")
		default:
			continue
		}

		if err != nil {
			fmt.Printf("RESULT error %v\n", err)
		} else {
			fmt.Println("RESULT ok")
		}
	}
}

func openUntilTimeout(conn *grpc.ClientConn) error {
	ctx, cancel := context.WithTimeout(context.Background(), streamTimeout)
	defer cancel()

	if _, err := conn.NewStream(ctx, listDesc, "/ListService/List"); err != nil {
		return err
	}
	<-ctx.Done()
	return nil
}

func list(conn *grpc.ClientConn, request listRequest, otherGoroutine bool) error {
	stream, err := conn.NewStream(context.Background(), listDesc, "/ListService/List")
	if err != nil {
		return err
	}
	if err := stream.SendMsg(&request); err != nil {
		return err
	}
	if err := stream.CloseSend(); err != nil {
		return err
	}

	if !otherGoroutine {
		return receiveAll(stream)
	}

	done := make(chan error, 1)
	go func() { done <- receiveAll(stream) }()
	return <-done
}

func receiveAll(stream grpc.ClientStream) error {
	for {
		var received item
		err := stream.RecvMsg(&received)
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}
