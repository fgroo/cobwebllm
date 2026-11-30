// Package plugins is CobwebLLM v3's drop-in compile-time plugin directory.
//
// How to compile ANY external llama.cpp Go binding (e.g. yzma / go-llama.cpp)
// or a Rust FFI probe library directly into cobwebllm.exe without editing Core:
//
//  1. Drop your .go file into this plugins/ folder.
//  2. Call infer.RegisterPlugin(...) inside func init().
//  3. Run `go build .` (or `go build -tags llamacpp_plugin .`).
//
// Your plugin automatically appears in the UI { } Dev backend dropdown and CLI `-backend` flag,
// while inheriting Go Pre-Scan, 3-stage RAM Cache, HMAC-TokenVault, Bracket-Hold SSE,
// Art. 14 Tool-Gate, and EU AI Act Art. 12 Trace Auditing automatically!
package plugins
