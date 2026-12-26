package main

import (
	"context"
	"errors"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lixenwraith/logwisp/internal/authz"
	"github.com/lixenwraith/logwisp/internal/core"
	"github.com/lixenwraith/logwisp/internal/plugin"
	"github.com/lixenwraith/logwisp/internal/session"
	"github.com/lixenwraith/logwisp/internal/testutil"

	lconfig "github.com/lixenwraith/config"
)

func TestWatchErrorsDoNotTriggerReloadAndChangesAreCoalesced(t *testing.T) {
	testLogger(t)
	for _, event := range []string{lconfig.EventFileDeleted, lconfig.EventPermissionsChanged, lconfig.EventReloadTimeout, lconfig.EventReloadError + ":invalid TOML"} {
		if collectConfigChanges(event, nil) {
			t.Fatalf("error event triggered service restart: %s", event)
		}
	}
	changes := make(chan string, 3)
	changes <- "pipelines"
	changes <- "status_reporter"
	changes <- lconfig.EventReloadError + ":partial edit"
	close(changes)
	if !collectConfigChanges("logging.level", changes) || len(changes) != 0 {
		t.Fatal("pending path changes were not folded into a single reload")
	}
	if collectConfigChanges("", changes) {
		t.Fatal("closed channel triggered a reload")
	}
	// A mode change is news alone; the edit that came with it reloads
	edited := make(chan string, 1)
	edited <- "color"
	if !collectConfigChanges(lconfig.EventPermissionsChanged, edited) {
		t.Fatal("an edit that came with a mode change did not reload")
	}
}

// The shipped file defines no pipeline, so lw keeps its built-in pipe
func TestShippedConfigurationKeepsTheBuiltInPipeline(t *testing.T) {
	path, err := filepath.Abs(filepath.Join("..", "..", "config", "logwisp.toml"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg := loadTestConfig(t, path); len(cfg.Pipelines) != 1 || cfg.Pipelines[0].Name != "pipe" {
		t.Fatalf("the sample defines pipelines: %+v", cfg.Pipelines)
	}
}

// Once the first service is built a reload reads no descriptor, pipe or
// terminal, which a console source may be reading
func TestStartupEndsWithTheFirstService(t *testing.T) {
	testLogger(t)
	path := filepath.Join(t.TempDir(), "empty.toml")
	testutil.WriteFile(t, path, "")
	svc, cancel, err := bootstrapInitial(context.Background(), loadTestConfig(t, path, "--source", "null", "--sink", "null"))
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Shutdown()
	if cancel != nil {
		defer cancel()
	}
	if _, err := authz.ReadPassword(os.DevNull, "late", false); err == nil || !strings.Contains(err.Error(), "only at startup") {
		t.Fatalf("a device after the first service: %v", err)
	}
}

// A reload whose new service fails to start, on a port another process
// holds, starts the previous configuration again on the sockets lw kept
func TestAReloadThatFailsToStartRestoresThePrevious(t *testing.T) {
	testLogger(t)
	path := filepath.Join(t.TempDir(), "empty.toml")
	testutil.WriteFile(t, path, "")
	held, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	free, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := free.Addr().String()
	free.Close()
	sink := func(addr string) string { _, port, _ := net.SplitHostPort(addr); return "tcp:port=" + port }
	old := loadTestConfig(t, path, "--source", "null", "--sink", sink(addr))
	svc, cancel, err := bootstrapInitial(context.Background(), old)
	if err != nil {
		t.Fatal(err)
	}
	next := loadTestConfig(t, path, "--source", "null", "--sink", sink(held.Addr().String()))
	back, cfg, _, err := handleReload(context.Background(), next, old, svc, cancel, nil)
	if !errors.Is(err, errRestored) || back == nil || cfg != old {
		t.Fatalf("restored %v, config %v: %v", back != nil, cfg == old, err)
	}
	defer core.ReleaseIdle()
	defer back.Shutdown()
	conn, err := net.Dial("tcp4", addr)
	if err != nil {
		t.Fatalf("the previous listener: %v", err)
	}
	conn.Close()
}

func TestInvalidReloadLeavesStatusReporterRunning(t *testing.T) {
	testLogger(t)
	path := filepath.Join(t.TempDir(), "config.toml")
	testutil.WriteFile(t, path, "[logging]\nlevel = \"info\"\n")
	for _, mode := range []string{"empty-pipelines", "duplicate-names", "fractional-plugin-integer", "plugin-overflow"} {
		t.Run(mode, func(t *testing.T) {
			cfg := loadTestConfig(t, path)
			switch mode {
			case "empty-pipelines":
				cfg.Pipelines = nil
			case "duplicate-names":
				cfg.Pipelines = append(cfg.Pipelines, cfg.Pipelines[0])
			case "fractional-plugin-integer":
				cfg.Pipelines[0].PluginSinks[0].Config["buffer_size"] = 1.5
			case "plugin-overflow":
				cfg.Pipelines[0].PluginSinks[0].Config["buffer_size"] = ^uint64(0)
			}
			cancelled := false
			svc, next, _, err := handleReload(context.Background(), cfg, nil, nil, func() { cancelled = true }, nil)
			if err == nil || svc != nil || next != nil || cancelled {
				t.Fatalf("invalid reload affected running state: svc=%v cfg=%v cancelled=%v error=%v", svc, next, cancelled, err)
			}
		})
	}
}

// Every registered plugin decodes through the checked decoder, so a typo in
// any plugin's config, security tables included, refuses to start: a typo in
// a listener's acl table, and an acl table on a plugin that listens on nothing.
func TestEveryPluginRejectsUnknownKeys(t *testing.T) {
	testLogger(t)
	manager := session.NewManager(time.Hour)
	t.Cleanup(manager.Stop)
	proxy := session.NewProxy(manager, "typo")
	// the error names the key: acl.no_such_key on a listener, acl elsewhere
	for key, bad := range map[string]map[string]any{
		`"no_such_key"`: {"no_such_key": true},
		`"acl`:          {"acl": map[string]any{"no_such_key": true}},
	} {
		check := func(kind, name string, err error) {
			if err == nil || !strings.Contains(err.Error(), "unknown key "+key) {
				t.Errorf("%s %q accepted %v: %v", kind, name, bad, err)
			}
		}
		for _, name := range plugin.ListSources() {
			factory, _ := plugin.GetSource(name)
			_, err := factory("typo", bad, logger, proxy)
			check("source", name, err)
		}
		for _, name := range plugin.ListSinks() {
			factory, _ := plugin.GetSink(name)
			_, err := factory("typo", bad, logger, proxy)
			check("sink", name, err)
		}
	}
}

// lw --check builds every plugin, so a bad option fails it, but starts none:
// the port a valid sink names stays free and its log directory uncreated.
func TestCheckBuildsWithoutStarting(t *testing.T) {
	testLogger(t)
	dir := t.TempDir()
	path, out := filepath.Join(dir, "empty.toml"), filepath.Join(dir, "out")
	testutil.WriteFile(t, path, "")
	if code := checkConfig(loadTestConfig(t, path, "--source", "null", "--sink", "http:host=127.0.0.1,port=15862",
		"--sink", "file:name=check,directory="+out), false); code != 0 {
		t.Fatalf("valid configuration: exit %d", code)
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:15862")
	if err != nil {
		t.Fatalf("check bound the sink's port: %v", err)
	}
	ln.Close()
	if _, err := os.Stat(out); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("check created the file sink's directory: %v", err)
	}
}

// lw --check names every file missing by its key, apart from what is wrong, and
// builds the rest: with --allow-missing it passes without them, and fails all the
// same for an option that is wrong
func TestCheckTellsMissingFilesFromWhatIsWrong(t *testing.T) {
	testLogger(t)
	dir := t.TempDir()
	path, cert, key := filepath.Join(dir, "empty.toml"), filepath.Join(dir, "no.crt"), filepath.Join(dir, "no.key")
	testutil.WriteFile(t, path, "")
	in := "http_chain:port=15862,tls.enabled=true,tls.cert_file=" + cert + ",tls.key_file=" + key
	out := "tcp_chain:host=h,port=1,tls.enabled=true,tls.ca_file=" + cert
	check := func(allow bool, args ...string) (int, string) {
		t.Helper()
		said, stderr := filepath.Join(t.TempDir(), "stderr"), os.Stderr
		f, err := os.Create(said)
		if err != nil {
			t.Fatal(err)
		}
		os.Stderr = f
		defer func() { os.Stderr = stderr }()
		code := checkConfig(loadTestConfig(t, path, args...), allow)
		f.Close()
		data, _ := os.ReadFile(said)
		return code, string(data)
	}
	want := "file missing: pipelines[0].plugin_sources[http_chain].config.tls.cert_file: " + cert + "\n" +
		"file missing: pipelines[0].plugin_sources[http_chain].config.tls.key_file: " + key + "\n" +
		"file missing: pipelines[0].plugin_sinks[tcp_chain].config.tls.ca_file: " + cert + "\n"
	args := []string{"--source", in, "--sink", out, "--sink", "null"}
	if code, said := check(false, args...); code != 1 || said != want+"configuration ok: 1 pipeline(s), but for 3 file(s) missing (--allow-missing passes them)\n" {
		t.Errorf("exit %d, said %s", code, said)
	}
	if code, said := check(true, args...); code != 0 || said != want {
		t.Errorf("allowed: exit %d, said %s", code, said)
	}
	if err := os.Mkdir(filepath.Join(dir, "out.log"), 0o700); err != nil {
		t.Fatal(err)
	}
	args[len(args)-1] = "file:name=out,directory=" + dir
	if code, said := check(true, args...); code != 1 || !strings.Contains(said, want) || !strings.Contains(said, "configuration invalid: ") {
		t.Errorf("allowed, with a sink that cannot be built: exit %d, said %s", code, said)
	}
}
