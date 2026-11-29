package pipeline

import (
	"fmt"
	"sync"

	"github.com/lixenwraith/logwisp/internal/plugin"
	"github.com/lixenwraith/logwisp/internal/session"
	"github.com/lixenwraith/logwisp/internal/sink"
	"github.com/lixenwraith/logwisp/internal/source"

	"github.com/lixenwraith/log"
)

type SourceFactory func(
	id string,
	config map[string]any,
	logger *log.Logger,
	sessions *session.Proxy,
) (source.Source, error)

type SinkFactory func(
	id string,
	config map[string]any,
	logger *log.Logger,
	sessions *session.Proxy,
) (sink.Sink, error)

// Registry makes a pipeline's plugins through the factories their types
// registered
type Registry struct {
	pipelineName string

	sourceInstances map[string]source.Source
	sinkInstances   map[string]sink.Sink

	mu     sync.Mutex
	logger *log.Logger
}

func NewRegistry(pipelineName string, logger *log.Logger) *Registry {
	return &Registry{
		pipelineName:    pipelineName,
		sourceInstances: make(map[string]source.Source),
		sinkInstances:   make(map[string]sink.Sink),
		logger:          logger,
	}
}

func (r *Registry) CreateSource(
	id string,
	pluginType string,
	options map[string]any,
	logger *log.Logger,
	proxy *session.Proxy,
) (source.Source, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if _, exists := r.sourceInstances[id]; exists {
		return nil, fmt.Errorf("source instance with ID %s already exists", id)
	}
	constructor, ok := plugin.GetSource(pluginType)
	if !ok {
		return nil, fmt.Errorf("unknown source type: %s", pluginType)
	}
	src, err := constructor(id, options, logger, proxy)
	if err != nil {
		return nil, fmt.Errorf("failed to create source %s: %w", id, err)
	}
	r.sourceInstances[id] = src

	r.logger.Info("msg", "Created source instance",
		"pipeline", r.pipelineName,
		"id", id,
		"type", pluginType)

	return src, nil
}

func (r *Registry) CreateSink(
	id string,
	pluginType string,
	options map[string]any,
	logger *log.Logger,
	proxy *session.Proxy,
) (sink.Sink, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if _, exists := r.sinkInstances[id]; exists {
		return nil, fmt.Errorf("sink instance with ID %s already exists", id)
	}
	constructor, ok := plugin.GetSink(pluginType)
	if !ok {
		return nil, fmt.Errorf("unknown sink type: %s", pluginType)
	}
	snk, err := constructor(id, options, logger, proxy)
	if err != nil {
		return nil, fmt.Errorf("failed to create sink %s: %w", id, err)
	}
	r.sinkInstances[id] = snk

	r.logger.Info("msg", "Created sink instance",
		"pipeline", r.pipelineName,
		"id", id,
		"type", pluginType)

	return snk, nil
}
