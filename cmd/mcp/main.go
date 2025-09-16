package main

import (
	"context"
	"flag"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	srv "github.com/srodi/ebpf-server/internal/mcp" // your package that builds the MCP server
)

func main() {
	ebpfURL := flag.String("ebpf-url", "http://localhost:8080", "eBPF server URL")
	verbose := flag.Bool("verbose", false, "Enable verbose logging")
	flag.Parse()

	// IMPORTANT: MCP stdio servers must not write to stdout; log package writes to stderr by default.
	// (stdout is reserved for JSON-RPC messages). See MCP logging guidance.
	// https://modelcontextprotocol.io/quickstart/server
	log.SetFlags(log.LstdFlags | log.Lmicroseconds)

	// Root context with cancel for graceful shutdown
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Build your MCP server wrapper (your code)
	mcpServer := srv.NewNetworkMCPServer(*ebpfURL, *verbose)

	// Start any internal clients / background setup you need
	if err := mcpServer.Start(ctx); err != nil {
		log.Fatalf("Failed to start MCP server: %v", err)
	}

	// Run MCP over stdio in a goroutine
	errCh := make(chan error, 1)
	go func() {
		// Use stdio transport; client (e.g., Cline) will spawn this process and talk via stdin/stdout.
		errCh <- mcpServer.GetServer().Run(ctx, &mcp.StdioTransport{})
	}()

	// Handle shutdown signals
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)

	select {
	case sig := <-sigCh:
		log.Printf("Received signal %s, shutting down...", sig)
		cancel()
	case err := <-errCh:
		if err != nil {
			log.Printf("Server exited with error: %v", err)
		} else {
			log.Printf("Server exited")
		}
	}

	// If your server exposes a Stop()/Close(), call it here.
	// _ = mcpServer.Stop()
	log.Println("MCP server stopped")
}
