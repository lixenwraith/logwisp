package config

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	lconfig "github.com/lixenwraith/config"
	"github.com/lixenwraith/logwisp/internal/testutil"
)

// -c wins over the environment, which wins over discovery; only the
// discovered default is not explicit, so only it may be missing.
func TestResolveConfigPath(t *testing.T) {
	isolateConfig(t)
	if path, explicit := resolveConfigPath(""); path != "logwisp.toml" || explicit {
		t.Fatalf("discovered default: %q %v", path, explicit)
	}
	t.Setenv("LOGWISP_CONFIG_DIR", "configs")
	t.Setenv("LOGWISP_CONFIG_FILE", "env.toml")
	if path, explicit := resolveConfigPath(""); path != filepath.Join("configs", "env.toml") || !explicit {
		t.Fatalf("environment path: %q %v", path, explicit)
	}
	if path, explicit := resolveConfigPath("chosen.toml"); path != "chosen.toml" || !explicit {
		t.Fatalf("-c path: %q %v", path, explicit)
	}
}

// A source or sink a file leaves unnamed runs under the id a spec, and the
// screen, would give it
func TestAFileNamesItsPartsAsSpecsDo(t *testing.T) {
	isolateConfig(t)
	testutil.WriteFile(t, "logwisp.toml", "[[pipelines]]\nname = \"p\"\n"+
		"[[pipelines.plugin_sources]]\ntype = \"null\"\n"+
		"[[pipelines.plugin_sinks]]\ntype = \"null\"\n[[pipelines.plugin_sinks]]\ntype = \"null\"\n")
	m, err := Load(Args{File: "logwisp.toml"})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	cfg, err := m.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	p := cfg.Pipelines[0]
	if ids := []string{p.PluginSources[0].ID, p.PluginSinks[0].ID, p.PluginSinks[1].ID}; !slices.Equal(ids, []string{"null", "null", "null_2"}) {
		t.Fatalf("ids %q", ids)
	}
}

// A file that does not parse says where once, on one line, found or named,
// and is no refusal of its owner
func TestAParseErrorReadsAsOne(t *testing.T) {
	isolateConfig(t)
	testutil.WriteFile(t, "logwisp.toml", "quiet = \"unterminated\n")
	for _, args := range []Args{{}, {File: "logwisp.toml"}} {
		_, err := Load(args)
		if err == nil || !strings.Contains(err.Error(), "at line 1") || strings.Count(err.Error(), "logwisp.toml") != 1 ||
			strings.Contains(err.Error(), "\n") || strings.Contains(err.Error(), "owns") {
			t.Errorf("%+v: %v", args, err)
		}
	}
}

// A file found without -c must be the user's own or root's, and its owner's
// alone to write: another user may have put it in a directory both can write.
// -c reads it whoever owns it.
func TestFoundFileOfAnotherUserIsRefused(t *testing.T) {
	isolateConfig(t)
	testutil.WriteFile(t, "logwisp.toml", "[logging]\nlevel = \"debug\"\n")
	refused := func(hint string) {
		t.Helper()
		_, err := Load(Args{})
		if err == nil || strings.Count(err.Error(), "logwisp.toml") != 1 || !strings.Contains(err.Error(), "found without -c") || !strings.Contains(err.Error(), hint) {
			t.Fatalf("found file: %v", err)
		}
		m, err := Load(Args{File: "logwisp.toml"})
		if err != nil {
			t.Fatalf("named with -c: %v", err)
		}
		m.Close()
	}
	if err := os.Chmod("logwisp.toml", 0o664); err != nil {
		t.Fatal(err)
	}
	refused("chmod go-w")
	if os.Geteuid() != 0 {
		t.Skip("giving a file to another user needs root")
	}
	if err := errors.Join(os.Chmod("logwisp.toml", 0o600), os.Chown("logwisp.toml", 65534, 65534)); err != nil {
		t.Fatal(err)
	}
	refused("another user owns")
}

func TestLoadPrecedenceAndDetachedSnapshots(t *testing.T) {
	isolateConfig(t)
	testutil.WriteFile(t, "selected.toml", "[logging]\nlevel = \"error\"\n")
	t.Setenv("LOGGING_LEVEL", "invalid-bare-variable")
	t.Setenv("LOGWISP_LOGGING_LEVEL", "debug")
	m, err := Load(Args{File: "selected.toml", Overrides: []string{"--logging.level=warn", "--quiet"}})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	if unknown := m.config.UnknownKeys(lconfig.SourceCLI); len(unknown) != 0 {
		t.Fatalf("path flags reached schema parser: %v", unknown)
	}
	first, err := m.Snapshot()
	if err != nil || first.Logging.Level != "warn" || first.ConfigFile != "selected.toml" {
		t.Fatalf("snapshot: %+v %v", first, err)
	}
	first.Logging.Level = "mutated"
	first.Pipelines[0].PluginSources[0].Config["buffer_size"] = 1
	second, err := m.Snapshot()
	if _, aliased := second.Pipelines[0].PluginSources[0].Config["buffer_size"]; err != nil || second.Logging.Level != "warn" || aliased {
		t.Fatalf("snapshot aliases another result: %+v %v", second, err)
	}
	env, err := Load(Args{File: "selected.toml"})
	if err != nil {
		t.Fatal(err)
	}
	defer env.Close()
	fromEnv, err := env.Snapshot()
	if err != nil || fromEnv.Logging.Level != "debug" {
		t.Fatalf("prefixed environment ignored: %+v %v", fromEnv, err)
	}
}

func TestMissingFilesDoNotHideInvalidOverrides(t *testing.T) {
	isolateConfig(t)
	m, err := Load(Args{})
	if err != nil {
		t.Fatal(err)
	}
	m.Close()
	if _, err := Load(Args{File: "missing.toml"}); !errors.Is(err, ErrConfigNotFound) || strings.Count(err.Error(), "missing.toml") != 1 {
		t.Fatalf("missing explicit path: %v", err)
	}
	if _, err := Load(Args{Overrides: []string{"--logging.file.max_size_mb=1.5"}}); err == nil || errors.Is(err, ErrConfigNotFound) {
		t.Fatalf("invalid CLI hidden by missing default: %v", err)
	}
	t.Setenv("LOGWISP_STATUS_REPORTER", "invalid")
	if _, err := Load(Args{}); err == nil || errors.Is(err, ErrConfigNotFound) {
		t.Fatalf("invalid environment hidden by missing default: %v", err)
	}
}

func TestReloadReadsDiskValidatesAndPreservesOldSnapshots(t *testing.T) {
	isolateConfig(t)
	testutil.WriteFile(t, "reload.toml", "status_reporter = true\n")
	m, err := Load(Args{File: "reload.toml"})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	old, err := m.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	testutil.WriteFile(t, "reload.toml", "status_reporter = false\n")
	next, err := m.Reload()
	if err != nil || next.StatusReporter || !old.StatusReporter || next.ConfigFile != old.ConfigFile {
		t.Fatalf("disk reload/snapshot ownership: %+v %v", next, err)
	}
	// The validator refuses the file as it loads, so the loader keeps the last good one
	testutil.WriteFile(t, "reload.toml", "pipelines = []\n")
	if _, err := m.Reload(); err == nil || !strings.Contains(err.Error(), "no pipelines") {
		t.Fatalf("semantically invalid reload accepted: %v", err)
	}
	if kept, err := m.Snapshot(); err != nil || kept.StatusReporter || len(kept.Pipelines) == 0 {
		t.Fatalf("refused reload replaced the last good values: %+v %v", kept, err)
	}
	if len(next.Pipelines) == 0 || !old.StatusReporter {
		t.Fatal("invalid edit changed a published snapshot")
	}
	testutil.WriteFile(t, "reload.toml", "[logging.file]\nmax_size_mb = 1.5\n")
	if _, err := m.Reload(); err == nil {
		t.Fatal("fractional integer accepted")
	}
	testutil.WriteFile(t, "reload.toml", "# remove the status override\n")
	recovered, err := m.Reload()
	if err != nil || !recovered.StatusReporter {
		t.Fatalf("override removal/recovery: %+v %v", recovered, err)
	}
	// Only a missing discovered default is tolerated; a named file must exist.
	if err := os.Remove("reload.toml"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Reload(); !errors.Is(err, ErrConfigNotFound) {
		t.Fatalf("reload without the named file: %v", err)
	}
}

func TestWatchStartsOnSubscriptionAndCloses(t *testing.T) {
	isolateConfig(t)
	testutil.WriteFile(t, "watched.toml", "auto_reload = true\n")
	m, err := Load(Args{File: "watched.toml"})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	if m.config.IsWatching() {
		t.Fatal("watching started before service startup")
	}
	changes := m.Watch()
	if !m.config.IsWatching() {
		t.Fatal("subscription did not start watching")
	}
	m.Close()
	select {
	case _, ok := <-changes:
		if ok {
			t.Fatal("watch channel still open")
		}
	case <-time.After(time.Second):
		t.Fatal("watcher did not close")
	}
}

func TestNestedPluginOptionsKeepDefaultsAndNumericTypes(t *testing.T) {
	isolateConfig(t)
	testutil.WriteFile(t, "plugins.toml", `
[[pipelines]]
name = "nested"
[[pipelines.plugin_sources]]
id = "in"
type = "null"
[[pipelines.plugin_sinks]]
id = "out"
type = "tcp"
[pipelines.plugin_sinks.config]
port = 9000
max_connections = 9007199254740993
[pipelines.plugin_sinks.config.tls]
enabled = true
self_signed = true
[pipelines.plugin_sinks.config.acl]
allow = ["10.0.0.1", "10.0.0.2"]
`)
	m, err := Load(Args{File: "plugins.toml"})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	cfg, err := m.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	opts, err := Decode[TCPSinkOptions]("sink", "tcp", cfg.Pipelines[0].PluginSinks[0].Config)
	if err != nil {
		t.Fatal(err)
	}
	if opts.Host != "127.0.0.1" || opts.BufferSize != 1000 || !opts.KeepAlive || opts.Port != 9000 || opts.MaxConnections != 9007199254740993 ||
		opts.TLS == nil || !opts.TLS.SelfSigned || opts.TLS.MinVersion != "1.3" || opts.ACL == nil || !reflect.DeepEqual(opts.ACL.Allow, []string{"10.0.0.1", "10.0.0.2"}) {
		t.Fatalf("plugin defaults, nested tables or integer precision lost: %+v", opts)
	}
}

// A misspelled key, even inside a nested tls or auth table, fails the load
// instead of leaving the protection it named switched off.
func TestPluginConfigRejectsUnknownKeys(t *testing.T) {
	isolateConfig(t)
	for key, table := range map[string]string{
		"bogus":       "bogus = true",
		"tls.enabeld": "[pipelines.plugin_sinks.config.tls]\nenabeld = true",
		"auth.tpye":   "[pipelines.plugin_sinks.config.auth]\ntpye = \"mtls\"",
	} {
		testutil.WriteFile(t, "plugins.toml", `
[[pipelines]]
name = "typo"
[[pipelines.plugin_sources]]
id = "in"
type = "null"
[[pipelines.plugin_sinks]]
id = "out"
type = "tcp"
[pipelines.plugin_sinks.config]
port = 9000
`+table+"\n")
		m, err := Load(Args{File: "plugins.toml"})
		if err == nil {
			m.Close()
		}
		if err == nil || !strings.Contains(err.Error(), `pipelines[0].plugin_sinks[out].config: unknown key "`+key+`"`) {
			t.Errorf("unknown key %s: err = %v", key, err)
		}
	}
}

// A misspelled table path above a plugin's config drops that whole table, so
// the file's own keys are checked as it loads, at start and at a reload, which
// keeps the configuration loaded before
func TestConfigFileRejectsUnknownKeys(t *testing.T) {
	isolateConfig(t)
	const good = `[[pipelines]]
name = "typo"
[[pipelines.plugin_sources]]
id = "in"
type = "null"
[[pipelines.plugin_sinks]]
id = "out"
type = "tcp"
[pipelines.plugin_sinks.config]
port = 9000
`
	for key, body := range map[string]string{
		"pipelines[0].plugin_sinks[0].confg": "[pipelines.plugin_sinks.confg.tls]\nenabled = true",
		"logging.levle":                      "[logging]\nlevle = \"debug\"",
	} {
		want := `config file "typo.toml": unknown key "` + key + `"`
		testutil.WriteFile(t, "typo.toml", good+body+"\n")
		if m, err := Load(Args{File: "typo.toml"}); err == nil || !strings.HasSuffix(err.Error(), "\n"+want) {
			t.Errorf("unknown key %s at start: loaded %v, err = %v", key, m != nil, err)
		}
		testutil.WriteFile(t, "typo.toml", good)
		m, err := Load(Args{File: "typo.toml"})
		if err != nil {
			t.Fatal(err)
		}
		testutil.WriteFile(t, "typo.toml", "color = \"always\"\n"+good+body+"\n")
		if _, err := m.Reload(); err == nil || err.Error() != "reload: "+want {
			t.Errorf("unknown key %s at a reload: err = %v", key, err)
		}
		if kept, err := m.Snapshot(); err != nil || kept.Color != "auto" {
			t.Errorf("unknown key %s: the refused reload left color %q, %v", key, kept.Color, err)
		}
		m.Close()
	}
}

// A file makes lw a service, logging at info with the status reporter; without
// one it is a command-line tool that reports warnings and errors only.
func TestNoConfigFileMeansQuietLogging(t *testing.T) {
	isolateConfig(t)
	for _, c := range []struct {
		file, level string
		reporter    bool
	}{{"", "warn", false}, {"[logging]\noutput = \"stderr\"\n", "info", true}} {
		if c.file != "" {
			testutil.WriteFile(t, "logwisp.toml", c.file)
		}
		m, err := Load(Args{})
		if err != nil {
			t.Fatal(err)
		}
		cfg, err := m.Snapshot()
		m.Close()
		if err != nil || cfg.Logging.Level != c.level || cfg.StatusReporter != c.reporter || cfg.Logging.Output != "stderr" {
			t.Fatalf("file %q: %+v %+v %v", c.file, cfg, cfg.Logging, err)
		}
	}
	t.Setenv("LOGWISP_LOGGING_LEVEL", "debug")
	os.Remove("logwisp.toml")
	m, err := Load(Args{})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	if cfg, err := m.Snapshot(); err != nil || cfg.Logging.Level != "debug" {
		t.Fatalf("environment over the file-less default: %+v %v", cfg, err)
	}
}

// The pipelines are lw's built-in pipe only when no file, flag or variable
// defined one: a file of settings alone runs the pipe
func TestBuiltInPipeIsWhatNothingNamed(t *testing.T) {
	isolateConfig(t)
	builtIn := func(args Args) bool {
		t.Helper()
		m, err := Load(args)
		if err != nil {
			t.Fatal(err)
		}
		defer m.Close()
		return m.BuiltIn()
	}
	named := []bool{builtIn(Args{}), builtIn(Args{Specs: []Spec{{Flag: "source", Value: "null"}}})}
	t.Setenv("LOGWISP_SOURCE", "null")
	named = append(named, builtIn(Args{}))
	t.Setenv("LOGWISP_SOURCE", "")
	testutil.WriteFile(t, "logwisp.toml", "[logging]\nlevel = \"warn\"\n")
	named = append(named, builtIn(Args{}))
	testutil.WriteFile(t, "logwisp.toml", "[[pipelines]]\nname = \"p\"\n"+
		"[[pipelines.plugin_sources]]\ntype = \"null\"\n[[pipelines.plugin_sinks]]\ntype = \"null\"\n")
	named = append(named, builtIn(Args{}))
	if !slices.Equal(named, []bool{true, false, false, true, false}) {
		t.Fatalf("nothing, a flag, a variable, a file of settings, a file's pipeline: %v", named)
	}
}

// A string in the file is one list entry: split at its comma, an exclude
// pattern such as password=\S{8,64} would become two that match nothing
func TestFileStringIsOneListEntry(t *testing.T) {
	isolateConfig(t)
	testutil.WriteFile(t, "logwisp.toml", "[[pipelines]]\nname = \"p\"\n"+
		"[[pipelines.plugin_sources]]\nid = \"in\"\ntype = \"null\"\n[[pipelines.plugin_sinks]]\nid = \"out\"\ntype = \"null\"\n"+
		"[[pipelines.flow.filters]]\ntype = \"exclude\"\npatterns = \"password=\\\\S{8,64}\"\n")
	m, err := Load(Args{})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	cfg, err := m.Snapshot()
	if err != nil || !reflect.DeepEqual(cfg.Pipelines[0].Flow.Filters[0].Patterns, []string{`password=\S{8,64}`}) {
		t.Fatalf("patterns: %v %v", cfg.Pipelines[0].Flow.Filters, err)
	}
}

// The top-level color is the default of every console sink, which may set
// its own; other sinks do not take the key.
func TestTopLevelColorIsEachConsoleSinksDefault(t *testing.T) {
	isolateConfig(t)
	m, err := Load(Args{Specs: specs("sink", "console", "sink", "console:color=never", "sink", "null"), Overrides: []string{"--color=always"}})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	cfg, err := m.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	var colors []any
	for _, s := range cfg.Pipelines[0].PluginSinks {
		colors = append(colors, s.Config["color"])
	}
	if !reflect.DeepEqual(colors, []any{"always", "never", nil}) {
		t.Fatalf("console sink colors: %v", colors)
	}
}
