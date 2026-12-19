// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"
)

func HTTPHandler(log *slog.Logger, echoPort int) http.HandlerFunc {
	return func(rw http.ResponseWriter, req *http.Request) {
		log.Debug("received request", "url", req.RequestURI)

		if req.URL.Path == "/pool" {
			if err := pooledCommands(req); err != nil {
				http.Error(rw, err.Error(), http.StatusInternalServerError)
			}
			return
		}

		if req.URL.Path == "/pubsub" {
			if err := pubSub(req); err != nil {
				http.Error(rw, err.Error(), http.StatusInternalServerError)
			}
			return
		}

		ctx := context.Background()
		host := "redis:6379"

		if req.RequestURI == "/fail" {
			host = "whatever:6378"
		}

		client := redis.NewClient(&redis.Options{
			Addr:     host,
			Password: "", // no password set
			DB:       0,  // use default DB
		})

		err := client.Set(ctx, "obi", "rocks", 0).Err()
		if err != nil {
			rw.WriteHeader(200) // force a 200 to make oats yaml tests happy
			return
		}

		val, err := client.Get(ctx, "obi").Result()
		if err != nil {
			rw.WriteHeader(200) // force a 200 to make oats yaml tests happy
			return
		}

		status := 200
		for k, v := range req.URL.Query() {
			if len(v) == 0 {
				continue
			}
			switch k {
			case "status":
				if s, err := strconv.Atoi(v[0]); err != nil {
					log.Debug("wrong status value. Ignoring", "error", err)
				} else {
					status = s
				}
			case "delay":
				if d, err := time.ParseDuration(v[0]); err != nil {
					log.Debug("wrong delay value. Ignoring", "error", err)
				} else {
					time.Sleep(d)
				}
			}
		}
		rw.WriteHeader(status)
		rw.Write([]byte(val))
	}
}

func pubSub(req *http.Request) error {
	ctx, cancel := context.WithTimeout(req.Context(), 10*time.Second)
	defer cancel()

	protocol, err := strconv.Atoi(req.URL.Query().Get("protocol"))
	if err != nil || (protocol != 2 && protocol != 3) {
		return errors.New("protocol must be 2 or 3")
	}

	client := redis.NewClient(&redis.Options{Addr: "redis:6379", Protocol: protocol, DisableIdentity: true})
	defer client.Close()

	api := req.URL.Query().Get("api")
	channel := fmt.Sprintf("obi-pubsub-%d-%s", protocol, req.URL.Query().Get("pattern"))
	if api != "" {
		channel += "-" + api
	}

	var subscription *redis.PubSub
	if req.URL.Query().Get("pattern") == "true" {
		subscription = client.PSubscribe(ctx, channel+"*")
	} else {
		subscription = client.Subscribe(ctx, channel)
	}
	defer subscription.Close()
	if _, err := subscription.Receive(ctx); err != nil {
		return err
	}

	if api != "" {
		if err := subscription.Ping(ctx); err != nil {
			return err
		}
		reply, err := subscription.ReceiveTimeout(ctx, time.Second)
		if err != nil {
			return err
		}
		if _, ok := reply.(*redis.Pong); !ok {
			return fmt.Errorf("expected pong, got %T", reply)
		}
	}
	for i := range 3 {
		payload := fmt.Sprintf("message-%d", i)
		count, err := client.Publish(ctx, channel, payload).Result()
		if err != nil {
			return err
		}
		if count != 1 {
			return fmt.Errorf("expected one subscriber, got %d", count)
		}

		var message *redis.Message
		switch api {
		case "receive", "timeout":
			var reply any
			if api == "receive" {
				reply, err = subscription.Receive(ctx)
			} else {
				reply, err = subscription.ReceiveTimeout(ctx, time.Second)
			}
			if err == nil {
				var ok bool
				message, ok = reply.(*redis.Message)
				if !ok {
					return fmt.Errorf("expected message, got %T", reply)
				}
			}
		default:
			message, err = subscription.ReceiveMessage(ctx)
		}
		if err != nil {
			return err
		}

		if message.Channel != channel || message.Payload != payload {
			return fmt.Errorf("unexpected message: %v", message)
		}

	}
	if api == "timeout" {
		if _, err := subscription.ReceiveTimeout(ctx, 20*time.Millisecond); err == nil {
			return errors.New("expected receive timeout")
		}
	}
	return nil
}

func pooledCommands(req *http.Request) error {
	ctx, cancel := context.WithTimeout(req.Context(), 10*time.Second)
	defer cancel()
	protocol, err := strconv.Atoi(req.URL.Query().Get("protocol"))
	if err != nil || (protocol != 2 && protocol != 3) {
		return errors.New("protocol must be 2 or 3")
	}
	client := redis.NewClient(&redis.Options{Addr: "redis:6379", Protocol: protocol, DisableIdentity: true, PoolSize: 1, MaxActiveConns: 1})
	defer client.Close()
	if err := client.Ping(ctx).Err(); err != nil {
		return err
	}
	const workers = 8
	const commandsPerWorker = 32
	start := make(chan struct{})
	failures := make(chan error, workers)
	var group sync.WaitGroup
	for worker := range workers {
		group.Add(1)
		go func() {
			defer group.Done()
			<-start
			for command := range commandsPerWorker {
				payload := fmt.Sprintf("obi-pool-%d-%d-%d", protocol, worker, command)
				reply, err := client.Echo(ctx, payload).Result()
				if err != nil {
					failures <- err
					return
				}
				if reply != payload {
					failures <- fmt.Errorf("unexpected echo reply: %q", reply)
					return
				}
			}
		}()
	}
	close(start)
	group.Wait()
	close(failures)
	return <-failures
}

func main() {
	log := slog.With("component", "std.Server")
	address := fmt.Sprintf(":%d", 8080)
	log.Info("starting HTTP server", "address", address)
	err := http.ListenAndServe(address, HTTPHandler(log, 8080))
	log.Error("HTTP server has unexpectedly stopped", "error", err)
}
