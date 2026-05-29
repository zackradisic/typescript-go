package main

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	rpprof "runtime/pprof"
	"sync/atomic"
	"time"

	"github.com/microsoft/typescript-go/internal/core"
	"github.com/microsoft/typescript-go/internal/execute"
)

func main() {
	os.Exit(runMain())
}

func runMain() int {
	core.ApplyDebugStackLimit()
	args := os.Args[1:]
	if len(args) > 0 {
		switch args[0] {
		case "--lsp":
			return runLSP(args[1:])
		case "--api":
			return runAPI(args[1:])
		}
	}

	// Peak-heap snapshot scaffold. Set TSGO_PPROF_DIR to enable.
	//
	// Approach: poll runtime.MemStats.HeapInuse every 50 ms. Each time it
	// hits a new high, overwrite the snapshot file with a heap profile
	// captured at that instant. No runtime.GC() — peak HeapInuse is what
	// it is, garbage and all. No ps polling, no periodic dumps. The file
	// on disk at end-of-run is the snapshot taken at the highest observed
	// HeapInuse.
	if profDir := os.Getenv("TSGO_PPROF_DIR"); profDir != "" {
		if err := os.MkdirAll(profDir, 0o755); err != nil {
			panic(err)
		}
		// Lower sampling rate so small allocations (AST nodes are 32-128 B)
		// show up in the profile. Default 524288 misses most of them.
		// 4096 = 1 sample per 4 KB allocated — good signal, modest overhead.
		if r := os.Getenv("TSGO_MEMPROFILE_RATE"); r != "" {
			var v int
			fmt.Sscanf(r, "%d", &v)
			if v > 0 {
				runtime.MemProfileRate = v
			}
		} else {
			runtime.MemProfileRate = 4096
		}
		path := filepath.Join(profDir, fmt.Sprintf("%d-peak-heap.pb.gz", os.Getpid()))
		stop := make(chan struct{})
		done := make(chan struct{})
		var peakHeapInuse, peakHeapAllocAtSnap atomic.Uint64

		go func() {
			defer close(done)
			t := time.NewTicker(50 * time.Millisecond)
			defer t.Stop()
			var ms runtime.MemStats
			for {
				select {
				case <-stop:
					return
				case <-t.C:
					runtime.ReadMemStats(&ms)
					if ms.HeapInuse > peakHeapInuse.Load() {
						peakHeapInuse.Store(ms.HeapInuse)
						peakHeapAllocAtSnap.Store(ms.HeapAlloc)
						if f, err := os.Create(path); err == nil {
							_ = rpprof.Lookup("heap").WriteTo(f, 0)
							f.Close()
						}
					}
				}
			}
		}()
		defer func() {
			close(stop)
			<-done
			mb := func(b uint64) float64 { return float64(b) / (1024 * 1024) }
			fmt.Fprintf(os.Stderr, "Peak HeapInuse: %.1f MB  (HeapAlloc at that moment: %.1f MB)\n",
				mb(peakHeapInuse.Load()), mb(peakHeapAllocAtSnap.Load()))
			fmt.Fprintf(os.Stderr, "Snapshot: %s\n", path)
		}()
	}

	result := execute.CommandLine(newSystem(), args, nil)
	return int(result.Status)
}
