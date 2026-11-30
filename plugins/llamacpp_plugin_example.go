//go:build llamacpp_plugin

package plugins

import (
	"context"
	"fmt"
	"strings"

	"cobwebllm/internal/cache"
	"cobwebllm/internal/infer"
)

// Compile-in this plugin with:
//
//	go build -tags llamacpp_plugin -o cobwebllm.exe .
//
// Replace the TODO lines with your preferred llama.cpp Go binding
// (e.g. github.com/hybridgroup/yzma for purego without CGO, or go-llama.cpp,
// or a Rust cdylib loaded via syscall/purego/CGO).
func init() {
	infer.RegisterPlugin(infer.PluginInfo{
		ID:                  "llamacpp_embedded",
		Name:                "llama.cpp Embedded Plugin (Compiled-In)",
		Description:         "Direkt in cobwebllm.exe einkompiliertes llama.cpp / Rust-FFI Plugin",
		SupportsLongContext: true,
		Factory: func(cfg infer.Config) (infer.Engine, error) {
			return newEmbeddedLlamaPlugin(cfg)
		},
	})
}

type embeddedLlamaPlugin struct {
	modelPath string
	gpuLayers int
}

func newEmbeddedLlamaPlugin(cfg infer.Config) (*embeddedLlamaPlugin, error) {
	if strings.TrimSpace(cfg.LlamaModelPath) == "" {
		return nil, fmt.Errorf("bitte GGUF-Modellpfad (llama_model_path) angeben")
	}
	// TODO: Load llama.cpp library + GGUF model here (e.g. yzma / llama.dll / libllama.so)
	return &embeddedLlamaPlugin{
		modelPath: cfg.LlamaModelPath,
		gpuLayers: cfg.LlamaGPULayers,
	}, nil
}

func (p *embeddedLlamaPlugin) Name() string              { return "llamacpp-embedded-plugin" }
func (p *embeddedLlamaPlugin) SupportsLongContext() bool { return true }

func (p *embeddedLlamaPlugin) FilterRequest(ctx context.Context, in infer.RequestInput, vault *cache.TokenVault) (*infer.FilterResult, error) {
	// TODO: Call embedded llama.cpp / Rust probe forward pass with in.Text & in.KVCacheKey
	// For every detected span:
	//   f := vault.Register(span.Category, span.Text, span.Confidence, p.Name())
	//   filtered = strings.ReplaceAll(filtered, span.Text, f.Placeholder)
	return &infer.FilterResult{
		FilteredText: in.Text,
		Action:       "allow",
		EngineName:   p.Name(),
	}, nil
}

func (p *embeddedLlamaPlugin) FilterBatch(ctx context.Context, inputs []infer.RequestInput, vault *cache.TokenVault) ([]*infer.FilterResult, error) {
	out := make([]*infer.FilterResult, len(inputs))
	for i, in := range inputs {
		res, err := p.FilterRequest(ctx, in, vault)
		if err != nil {
			return nil, err
		}
		out[i] = res
	}
	return out, nil
}

func (p *embeddedLlamaPlugin) RehydrateResponse(ctx context.Context, text string, vault *cache.TokenVault) (*infer.RehydrateResult, error) {
	restored, findings := vault.RehydrateString(text)
	return &infer.RehydrateResult{RestoredText: restored, RestoredFindings: findings}, nil
}

func (p *embeddedLlamaPlugin) InspectToolCall(ctx context.Context, tc infer.ToolCallInput, vault *cache.TokenVault) (*infer.ToolDecision, error) {
	// TODO: Evaluate masked tc.ToolName + tc.Arguments using embedded Decoder-LLM / Probe-Head
	return &infer.ToolDecision{
		Allow:      true,
		Action:     "allow",
		PolicyNote: "Embedded llama.cpp Plugin: geprueft",
	}, nil
}

// Close implements infer.Closer to release native llama.cpp/VRAM resources cleanly on shutdown.
func (p *embeddedLlamaPlugin) Close() error {
	// TODO: Free llama context & model handles here
	return nil
}
