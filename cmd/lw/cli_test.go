package main

import (
	"bytes"
	"flag"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	shipped "github.com/lixenwraith/logwisp/config"
	"github.com/lixenwraith/logwisp/internal/compose"
	"github.com/lixenwraith/logwisp/internal/config"
	"github.com/lixenwraith/logwisp/internal/plugin"
	"github.com/lixenwraith/logwisp/internal/testutil"
	"github.com/lixenwraith/logwisp/internal/tlsx"

	"github.com/lixenwraith/log"
)

// lw's own flags: a short is its long flag, an unknown single-dash one fails,
// the last -c wins, a flag takes the next argument unless it starts with '-',
// a switch takes none, and a command is only the first argument. A setting
// reaches config as --path=value or a bare switch.
func TestCommandLineGrammar(t *testing.T) {
	for _, c := range []struct {
		argv []string
		want invocation
	}{
		{[]string{"-c", "a.toml", "--config=b.toml", "--quiet"}, invocation{load: config.Args{File: "b.toml", Overrides: []string{"--quiet"}}}},
		{[]string{"-c=a.toml", "--config", "b.toml"}, invocation{load: config.Args{File: "b.toml"}}},
		{[]string{"--source=null", "--sink", "http:port=1"},
			invocation{load: config.Args{Specs: []config.Spec{{Flag: "source", Value: "null"}, {Flag: "sink", Value: "http:port=1"}}}}},
		{[]string{"--preset", "tail:path=x", "--pipeline", "b"}, invocation{load: config.Args{Specs: []config.Spec{{Flag: "preset", Value: "tail:path=x"}, {Flag: "pipeline", Value: "b"}}}}},
		{[]string{"--color", "--color", "never", "--color=auto"}, invocation{load: config.Args{Overrides: []string{"--color=always", "--color=never", "--color=auto"}}}},
		{[]string{"--quiet", "--"}, invocation{load: config.Args{Overrides: []string{"--quiet"}}}},
		{[]string{"--quiet", "-h"}, invocation{help: true, load: config.Args{Overrides: []string{"--quiet"}}}},
		{[]string{"-c", "-h"}, invocation{help: true}},
		{[]string{"help"}, invocation{help: true}},
		{[]string{"-T", "-c", "a.toml"}, invocation{on: map[string]bool{"tui": true}, load: config.Args{File: "a.toml"}}},
		{[]string{"tls", "ca", "-h"}, invocation{command: &commands[1], args: []string{"ca", "-h"}}},
		{[]string{"-q", "-t", "-V", "-p", "tail:path=x", "-c=a.toml", "--logging.level", "debug", "--logging.file.retention_hours=-1", "--dump"},
			invocation{on: map[string]bool{"check": true, "version": true, "dump": true},
				load: config.Args{File: "a.toml", Specs: []config.Spec{{Flag: "preset", Value: "tail:path=x"}},
					Overrides: []string{"--quiet", "--logging.level=debug", "--logging.file.retention_hours=-1"}}}},
	} {
		got, err := parseCommandLine(c.argv)
		if err != nil || !reflect.DeepEqual(got, c.want) {
			t.Errorf("%q:\n got %+v %v\nwant %+v", c.argv, got, err, c.want)
		}
	}
	for _, argv := range [][]string{{"-c"}, {"--config"}, {"--config="}, {"-c="}, {"-c", "--quiet"},
		{"-v"}, {"-qt"}, {"-u", "x"}, {"-config", "x"}, {"--logging.level"}, {"--logging.file.retention_hours", "-1"},
		{"--check=false"}, {"--allow-missing"}, {"--version=true"}, {"--tui=x"}, {"-T", "x"}, {"--source"}, {"--sink=", "x"}, {"-p"}, {"--filter", "--sink", "x"}} {
		if _, err := parseCommandLine(argv); err == nil {
			t.Errorf("%q accepted", argv)
		}
	}
}

// lw takes no positional argument: a word no flag takes is named, not passed
// to config, whose bool would take it as its value
func TestAWordNoFlagTakesIsAnError(t *testing.T) {
	for _, c := range []struct {
		argv []string
		word string
	}{
		{[]string{"tail"}, "tail"}, {[]string{"-t", "x.toml"}, "x.toml"}, {[]string{"--quiet", "tls"}, "tls"},
		{[]string{"--status_reporter", "false"}, "false"}, {[]string{"--logging.level", "debug", "x"}, "x"},
		{[]string{"--color=never", "x"}, "x"}, {[]string{"--", "-c"}, "-c"}, {[]string{"-1"}, "-1"},
	} {
		_, err := parseCommandLine(c.argv)
		if err == nil || !strings.Contains(err.Error(), "unexpected argument "+strconv.Quote(c.word)) {
			t.Errorf("%q: %v", c.argv, err)
		}
	}
}

// An option lw does not know is an error, whatever follows it
func TestAnUnknownOptionIsAnError(t *testing.T) {
	for _, argv := range [][]string{{"--nosuch"}, {"--nosuch=1"}, {"--nosuch", "x"}, {"--check", "--nosuch"}} {
		_, err := parseCommandLine(argv)
		if err == nil || err.Error() != "unknown option --nosuch (lw --help lists them)" {
			t.Errorf("%q: %v", argv, err)
		}
	}
}

// flag writes a long flag with one dash; lw names it with two, then the usage
func TestFlagErrorsNameLongFlagsWithTwoDashes(t *testing.T) {
	for args, want := range map[string]string{
		"--user":   "lw auth add-user: flag needs an argument: --user\nUsage: ",
		"-u":       "lw auth add-user: flag needs an argument: -u\nUsage: ",
		"-nosuch":  "lw auth add-user: flag provided but not defined: --nosuch\nUsage: ",
		"--user=x": "lw auth add-user: --credentials is required\nUsage: ",
	} {
		code, _, stderr := runCommand(t, "auth", "add-user", args)
		if code != 2 || !strings.HasPrefix(stderr, want) || strings.Count(stderr, "Usage: ") != 1 {
			t.Errorf("lw auth add-user %s: exit %d:\n%s", args, code, stderr)
		}
	}
}

// Every subcommand's -h lists each flag once, GNU style, with its short form
// beside it: "  -u, --user NAME" or "      --credentials FILE"
func TestUsageListsEachFlagOnce(t *testing.T) {
	for _, c := range commands {
		for _, s := range c.subcommands {
			code, _, stderr := runCommand(t, c.name, s.name, "-h")
			fs := flag.NewFlagSet("", flag.ContinueOnError)
			s.define(fs)
			want := 0
			fs.VisitAll(func(f *flag.Flag) {
				if f.Usage == "" {
					return // an earlier name, unlisted
				}
				want++
				head := "      --" + f.Name
				for letter, short := range shorts {
					if short.long == f.Name {
						head = "  -" + letter + ", --" + f.Name
					}
				}
				if n := len(regexp.MustCompile(`(?m)^`+regexp.QuoteMeta(head)+`( |$)`).FindAllString(stderr, -1)); n != 1 {
					t.Errorf("lw %s %s -h lists %q %d times:\n%s", c.name, s.name, head, n, stderr)
				}
			})
			if heads := regexp.MustCompile(`(?m)^  (-., |    )--`).FindAllString(stderr, -1); code != 0 || len(heads) != want {
				t.Errorf("lw %s %s -h: exit %d, %d flags listed, want %d", c.name, s.name, code, len(heads), want)
			}
		}
	}
}

// lw --help and its manual list every option lw takes, and only those, a short
// beside its long: lw's own, each configuration key, and the pipeline flags
func TestHelpAndManualListEveryOption(t *testing.T) {
	manual, err := os.ReadFile("../../doc/lw.1")
	if err != nil {
		t.Fatal(err)
	}
	var help bytes.Buffer
	printHelp(&help)
	options := options()
	// mdoc's Fl writes the first dash, and the others as \-
	fl := func(flag string) string { return regexp.QuoteMeta("Fl " + strings.ReplaceAll(flag[1:], "-", `\-`)) }
	for long, letter := range options {
		short, item := "    ", `^\.It (Fl \\-.*)?` // only long options before it
		if letter != "" {
			short, item = "-"+letter+", ", `^\.It `+fl("-"+letter)+` .*`
		}
		option := short + "--" + long
		if !regexp.MustCompile(`(?m)^  ` + regexp.QuoteMeta(option) + `([^\w.-]|$)`).Match(help.Bytes()) {
			t.Errorf("lw --help does not list %s", strings.TrimSpace(option))
		}
		if !regexp.MustCompile(`(?m)` + item + fl("--"+long) + `([^\w.\\]|$)`).Match(manual) {
			t.Errorf("doc/lw.1 does not list %s", strings.TrimSpace(option))
		}
	}
	if heads := regexp.MustCompile(`(?m)^  (-., |    )--\w`).FindAll(help.Bytes(), -1); len(heads) != len(options) {
		t.Errorf("lw --help lists %d options, want %d", len(heads), len(options))
	}
}

// --dump prints a file that lw -c reads back to the same configuration, its
// console sinks still taking the top-level color
func TestDumpReadsBack(t *testing.T) {
	testLogger(t)
	dir := t.TempDir()
	empty := filepath.Join(dir, "empty.toml")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	args := []string{"--color", "--preset", "serve:listen=127.0.0.1:15841,tls=self,hosts=a.example,hosts=b.example",
		"--filter", `exclude:patterns=password=\S{8\,64}`, "--sink", "console", "--logging.level=debug"}
	cfg := loadTestConfig(t, empty, args...)
	var dump bytes.Buffer
	if code := dumpConfig(loadTestConfig(t, empty, args...), &dump); code != 0 {
		t.Fatalf("dump exit %d", code)
	}
	path := filepath.Join(dir, "dump.toml")
	if err := os.WriteFile(path, dump.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	again := loadTestConfig(t, path)
	if !reflect.DeepEqual(again.Pipelines, cfg.Pipelines) || again.Color != "always" || again.Logging.Level != "debug" ||
		strings.Count(dump.String(), "color = ") != 1 {
		t.Fatalf("dump does not read back:\n%s\n got %+v\nwant %+v", dump.String(), again.Pipelines, cfg.Pipelines)
	}
}

// lw's own log file goes under the home directory for a leading ~, which the
// configuration keeps as typed
func TestTheLogDirectoryReadsTildeAsHome(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	empty := filepath.Join(home, "empty.toml")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	logCfg := log.DefaultConfig()
	if configureFileLogging(logCfg, loadTestConfig(t, empty, "--logging.file.directory=~/lw")); logCfg.Directory != home+"/lw" {
		t.Fatalf("log directory %q", logCfg.Directory)
	}
}

// Control characters a peer puts in lw's own log come out escaped: txt and
// json escape what they quote under any policy, and only the raw format with
// the raw policy writes them as they came
func TestOwnLogEscapesControlCharactersUnlessRaw(t *testing.T) {
	testLogger(t)
	empty := filepath.Join(t.TempDir(), "empty.toml")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		flags   []string
		escaped bool
	}{
		{[]string{"--logging.format=txt"}, true},
		{[]string{"--logging.format=json"}, true},
		{[]string{"--logging.format=txt", "--logging.sanitization=raw"}, true},
		{[]string{"--logging.format=raw", "--logging.sanitization=raw"}, false},
	} {
		cfg := loadTestConfig(t, empty, c.flags...)
		cfg.Quiet = false
		var out bytes.Buffer
		if err := initializeLogger(cfg); err != nil {
			t.Fatal(err)
		}
		logger.SetConsoleWriter(&out)
		if err := logger.Start(); err != nil {
			t.Fatal(err)
		}
		logger.Warn("msg", "Login rejected", "error", "a\x1b]0;title\x07\nforged")
		logger.Flush(time.Second)
		logger.Shutdown()
		if got := strings.TrimSuffix(out.String(), "\n"); strings.ContainsAny(got, "\x1b\x07\n") == c.escaped {
			t.Errorf("%s: %q", c.flags, got)
		}
	}
}

// What lw's own log fails at is reported by lw in every output mode, the
// first a minute: left to the writer, every failing record would print
func TestOwnLogFailureIsReportedOnceInEveryOutputMode(t *testing.T) {
	testLogger(t)
	dir := t.TempDir()
	empty := filepath.Join(dir, "empty.toml")
	testutil.WriteFile(t, empty, "")
	closed, err := os.Create(filepath.Join(dir, "closed"))
	if err != nil || closed.Close() != nil {
		t.Fatal(err)
	}
	stderr := os.Stderr
	t.Cleanup(func() { os.Stderr = stderr; logFailureAt.Store(0) })
	for _, output := range []string{"stdout", "stderr", "split", "file", "all"} {
		logs := filepath.Join(dir, output)
		cfg := loadTestConfig(t, empty, "--logging.output="+output, "--logging.file.directory="+logs)
		cfg.Quiet = false
		said, err := os.Create(logs + ".stderr")
		if err != nil {
			t.Fatal(err)
		}
		os.Stderr = said
		logFailureAt.Store(0)
		if err := initializeLogger(cfg); err != nil {
			t.Fatal(err)
		}
		logger.SetConsoleWriter(closed)
		if err := logger.Start(); err != nil {
			t.Fatal(err)
		}
		logger.Warn("msg", "opens the file")
		logger.Flush(time.Second)
		if output == "file" { // no console to fail: the path of its file goes
			if err := os.Rename(logs, logs+".away"); err != nil {
				t.Fatal(err)
			}
			time.Sleep(20 * time.Millisecond) // past the writer's next look at the path
		}
		for range 3 {
			logger.Warn("msg", "fails")
		}
		logger.Flush(time.Second)
		logger.Shutdown()
		os.Stderr = stderr
		said.Close()
		if got, _ := os.ReadFile(said.Name()); strings.Count(string(got), "\n") != 1 || !strings.HasPrefix(string(got), "lw: its own log: ") {
			t.Errorf("%s: standard error got %q", output, got)
		}
	}
}

// A file size of 0, no limit, loads beside a total of 0 alone; beside another
// it is refused in lw's words, under lw's key: the writer deletes a file past
// the total whole. What the load passes, lw --check passes too.
func TestAFileSizeWithoutLimitNeedsNoTotal(t *testing.T) {
	testLogger(t)
	dir := t.TempDir()
	empty := filepath.Join(dir, "empty.toml")
	testutil.WriteFile(t, empty, "")
	sizes := func(size, total string) []string {
		return []string{"--source", "null", "--sink", "null", "--logging.output=file", "--logging.file.directory=" + dir,
			"--logging.file.max_size_mb=" + size, "--logging.file.max_total_size_mb=" + total}
	}
	for _, pair := range [][2]string{{"0", "0"}, {"100", "0"}, {"100", "100"}} {
		cfg := loadTestConfig(t, empty, sizes(pair[0], pair[1])...)
		cfg.Quiet = false
		if code := checkConfig(cfg, false); code != 0 {
			t.Errorf("size %s, total %s: check exits %d", pair[0], pair[1], code)
		}
	}
	for pair, want := range map[[2]string]string{
		{"0", "1000"}: "logging.file.max_size_mb: must be from 1 to max_total_size_mb, 1000, got 0; 0, no limit, goes with a total of 0 only",
		{"100", "50"}: "logging.file.max_total_size_mb: must be at least max_size_mb, 100, got 50",
	} {
		inv, err := parseCommandLine(append([]string{"-c", empty}, sizes(pair[0], pair[1])...))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := config.Load(inv.load); err == nil || err.Error() != "invalid configuration:\n"+want {
			t.Errorf("size %s, total %s: %v, want %s", pair[0], pair[1], err, want)
		}
	}
}

// Every setting lw's log writer refuses reads on one line, under the words
// lw --check and a failed start put before it
func TestSettingsTheLogWriterRefusesReadOnOneLine(t *testing.T) {
	empty := filepath.Join(t.TempDir(), "empty.toml")
	testutil.WriteFile(t, empty, "")
	cfg := loadTestConfig(t, empty, "--logging.output=file", "--logging.file.name=a/b", "--logging.file.retention_hours=1e300")
	cfg.Quiet = false
	_, err := logConfig(cfg)
	if err == nil || strings.Contains(err.Error(), "\n") || !strings.Contains(err.Error(), "name must") || !strings.Contains(err.Error(), "; log: retention_period_hrs") {
		t.Fatalf("a name and a retention the writer refuses: %v", err)
	}
}

// The command line, file and environment a composition writes, read by a
// POSIX shell and loaded as lw loads them, give its pipelines back: every
// preset, a second sink, a file's stage without its defaults, an integer for
// a number, an edge and aggregator pair, and values to escape and quote. The
// environment holds one pipeline.
func TestEveryFormLoadsTheSamePipelines(t *testing.T) {
	dir := t.TempDir()
	empty := filepath.Join(dir, "empty.toml")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	users, pass := filepath.Join(dir, "users.toml"), filepath.Join(dir, "it's.pass")
	values := map[string]map[string]string{
		"pipe":  {"format": "txt"},
		"tail":  {"path": dir},
		"serve": {"path": filepath.Join(dir, "*.log"), "listen": "127.0.0.1:15841", "tls": "self", "users": users, "allow": "127.0.0.0/8", "deny": "127.0.0.2"},
		"edge": {"path": dir + "/", "to": "127.0.0.1:15842", "transport": "http", "pin": "sha256//" + strings.Repeat("A", 43) + "=",
			"user": `edge,01=a\b`, "password_file": pass},
		"aggregator": {"listen": "127.0.0.1:15843", "users": users, "out": filepath.Join(dir, "out dir"), "allow": "10.0.0.0/8,127.0.0.1"},
	}
	compositions := map[string]*compose.Composition{}
	for _, p := range config.Presets() {
		c, err := compose.FromPreset(p.Name, values[p.Name], config.HostIsDir)
		if err != nil {
			t.Fatalf("%s: %v", p.Name, err)
		}
		compositions[p.Name] = c
	}
	if _, err := compositions["tail"].Add(0, "sink", "null"); err != nil {
		t.Fatal(err)
	}
	written := filepath.Join(dir, "written.toml")
	if err := os.WriteFile(written, []byte(`[[pipelines]]
name = "written"
flow.rate_limit.entries_per_second = 5
plugin_sources = [{id = "in", type = "null"}]
plugin_sinks = [{id = "out", type = "http", config = {port = 15844, acl = {requests_per_second_per_client = 2}}}]
`), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := compose.FromConfig(loadTestConfig(t, written))
	if err != nil {
		t.Fatal(err)
	}
	compositions["written"] = c
	pair := &compose.Composition{Pipelines: append(compositions["edge"].Pipelines, compositions["aggregator"].Pipelines...)}
	filter, err := pair.Add(0, "filters", "exclude")
	if err == nil {
		err = pair.Set(0, filter, "patterns", `password=\S{8,64}`, `it's "quoted"`)
	}
	if err != nil {
		t.Fatal(err)
	}
	compositions["pair"] = pair
	shell := func(script string) []string {
		out, err := exec.Command("sh", "-c", script).Output()
		if err != nil {
			t.Fatalf("sh: %v\n%s", err, script)
		}
		return strings.Split(strings.TrimSuffix(string(out), "\x00"), "\x00")
	}
	for name, c := range compositions {
		line, err := c.CommandLine()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		words := shell("set --" + strings.TrimPrefix(line, "lw") + `printf '%s\0' "$@"`)
		loaded := []*config.Config{loadTestConfig(t, empty, words...)}
		file := filepath.Join(dir, name+".toml")
		data, err := c.File()
		if err == nil {
			err = os.WriteFile(file, data, 0o600)
		}
		if err != nil {
			t.Fatal(err)
		}
		loaded = append(loaded, loadTestConfig(t, file))
		env, err := c.Environment()
		if len(c.Pipelines) > 1 {
			if err == nil {
				t.Errorf("%s: the environment took %d pipelines", name, len(c.Pipelines))
			}
		} else {
			var names []string
			for _, line := range strings.Split(strings.TrimSpace(env), "\n") {
				names = append(names, `"$`+line[:strings.IndexByte(line, '=')]+`"`)
			}
			testutil.ClearEnvPrefix(t, "LOGWISP_")
			for i, value := range shell(env + "printf '%s\\0' " + strings.Join(names, " ")) {
				t.Setenv(strings.Trim(names[i], `"$`), value)
			}
			loaded = append(loaded, loadWithEnvironment(t, empty))
		}
		for _, cfg := range loaded {
			back, err := compose.FromConfig(cfg)
			if err != nil || !reflect.DeepEqual(back, c) {
				t.Errorf("%s: loads back as\n%+v %v\nwant %+v\nfrom %s\n%s\n%s", name, back, err, c, line, data, env)
			}
		}
	}
}

// lw --schema lists the sources and sinks lw builds
func TestSchemaListsWhatLwBuilds(t *testing.T) {
	s := compose.NewSchema()
	for _, p := range s.Sources {
		if _, ok := plugin.GetSource(p.Type); !ok {
			t.Errorf("source %s has no factory", p.Type)
		}
	}
	for _, p := range s.Sinks {
		if _, ok := plugin.GetSink(p.Type); !ok {
			t.Errorf("sink %s has no factory", p.Type)
		}
	}
}

// Every preset expands to plugins that build, as lw --check builds them
func TestEveryPresetBuilds(t *testing.T) {
	testLogger(t)
	dir := t.TempDir()
	users, pass, empty := filepath.Join(dir, "users.toml"), filepath.Join(dir, "edge.pass"), filepath.Join(dir, "empty.toml")
	writeCredentials(t, users, "edge-01")
	for path, data := range map[string]string{pass: "password-edge-01\n", empty: ""} {
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	pin := "sha256//" + strings.Repeat("A", 43) + "="
	samples := map[string]string{
		"pipe":       "pipe:format=txt",
		"tail":       "tail:path=" + dir,
		"serve":      "serve:path=" + filepath.Join(dir, "*.log") + ",listen=127.0.0.1:15841,tls=self,users=" + users + ",allow=127.0.0.0/8,deny=127.0.0.2",
		"edge":       "edge:to=127.0.0.1:15842,transport=http,pin=" + pin + ",user=edge-01,password_file=" + pass,
		"aggregator": "aggregator:listen=127.0.0.1:15843,user=edge-01,password_file=" + pass + ",out=" + filepath.Join(dir, "out") + ",allow=10.0.0.0/8,allow=127.0.0.1",
	}
	for _, p := range config.Presets() {
		sample, ok := samples[p.Name]
		if !ok {
			t.Errorf("preset %s has no sample here", p.Name)
			continue
		}
		if code := checkConfig(loadTestConfig(t, empty, "--preset", sample), false); code != 0 {
			t.Errorf("%s: lw --check exit %d", sample, code)
		}
	}
}

// A preset flag given no value is refused, as a SPEC key is: an unset
// variable must not open what the line meant to close. A short is its long.
func TestPresetCommandRefusesAKeyGivenNoValue(t *testing.T) {
	if code, _, stderr := runCommand(t, "preset", "serve", "--users="); code != 2 || !strings.Contains(stderr, "users: is empty") {
		t.Errorf("--users=: exit %d, %s", code, stderr)
	}
	if code, stdout, stderr := runCommand(t, "preset", "serve", "-u", "alice", "--tls", "self"); code != 0 || !strings.Contains(stdout, `username = "alice"`) {
		t.Errorf("-u alice: exit %d, %s%s", code, stdout, stderr)
	}
}

// --host, the earlier name of lw tls cert --hosts, still sets the hosts
func TestTLSCertHostIsHosts(t *testing.T) {
	dir := t.TempDir()
	if code, _, stderr := runCommand(t, "tls", "ca", "--dir", dir); code != 0 {
		t.Fatalf("ca: exit %d: %s", code, stderr)
	}
	code, _, stderr := runCommand(t, "tls", "cert", "--ca-dir", dir, "--name", "agg", "--server", "--host", "a.example")
	if code != 0 || !strings.Contains(stderr, "for [a.example CN=agg]") {
		t.Fatalf("exit %d: %s", code, stderr)
	}
}

// lw tls ca and lw tls cert write a chain a dialer verifies by the CA file,
// keys private, and never replace a file
func TestTLSCommandsIssueAVerifiableChain(t *testing.T) {
	dir := t.TempDir()
	steps := [][]string{
		{"ca", "-dir", dir, "-name", "test CA"},
		{"cert", "-ca-dir", dir, "-name", "agg", "-server", "-hosts", "127.0.0.1"},
	}
	for _, args := range steps {
		if code, _, stderr := runCommand(t, "tls", args...); code != 0 {
			t.Fatalf("%v: exit %d: %s", args, code, stderr)
		}
	}
	for _, key := range []string{"ca.key", "agg.key"} {
		if fi, err := os.Stat(filepath.Join(dir, key)); err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v %v", key, fi.Mode(), err)
		}
	}
	server, err := tlsx.Server(&config.TLSOptions{Enabled: true, CertFile: filepath.Join(dir, "agg.crt"), KeyFile: filepath.Join(dir, "agg.key")}, "")
	if err != nil {
		t.Fatal(err)
	}
	client, err := tlsx.Client(&config.TLSOptions{Enabled: true, CAFile: filepath.Join(dir, "ca.crt")}, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if err := testutil.Handshake(t, server, client); err != nil {
		t.Fatalf("issued chain: %v", err)
	}
	if code, _, stderr := runCommand(t, "tls", steps[0]...); code != 1 || !strings.Contains(stderr, "exists") {
		t.Fatalf("second ca: exit %d: %s", code, stderr)
	}
}

// lw config init writes the shipped configuration to the file lw reads without
// -c, or to --out, says how lw finds it, and never replaces a file
func TestConfigInitWritesTheShippedFileOnce(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("LOGWISP_CONFIG_FILE", "")
	t.Setenv("LOGWISP_CONFIG_DIR", "")
	other := filepath.Join(t.TempDir(), "etc", "logwisp.toml")
	for _, c := range []struct {
		args []string
		hint string
	}{
		{[]string{"init"}, "lw reads it without -c"},
		{[]string{"init", "--out", other}, "lw -c " + other},
	} {
		if code, _, stderr := runCommand(t, "config", c.args...); code != 0 || !strings.Contains(stderr, c.hint) {
			t.Fatalf("lw config %v: exit %d: %s", c.args, code, stderr)
		}
		if code, _, stderr := runCommand(t, "config", c.args...); code != 1 || !strings.Contains(stderr, "exists") {
			t.Fatalf("lw config %v again: exit %d: %s", c.args, code, stderr)
		}
	}
	for _, path := range []string{filepath.Join(home, ".config", "logwisp", "logwisp.toml"), other} {
		if data, err := os.ReadFile(path); err != nil || !bytes.Equal(data, shipped.Sample) {
			t.Errorf("%s is not the shipped configuration: %v", path, err)
		}
	}
}

var update = flag.Bool("update", false, "rewrite the completion scripts: make completion")

// The installed completion scripts are what lw's tables generate
func TestCompletionScriptsAreCurrent(t *testing.T) {
	for _, sh := range shells {
		script := sh.script()
		path := filepath.Join("../../deploy/package/completion", sh.file)
		if *update {
			if err := os.WriteFile(path, script, 0o644); err != nil {
				t.Fatal(err)
			}
			continue
		}
		have, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(have, script) {
			t.Errorf("%s is not what lw's tables generate: run make completion", path)
		}
	}
}

// A named configuration file that is missing is a usage error, on the screen
// as without it
func TestAMissingNamedFileIsAUsageError(t *testing.T) {
	inv, err := parseCommandLine([]string{"-T", "-c", filepath.Join(t.TempDir(), "none.toml")})
	if err != nil {
		t.Fatal(err)
	}
	if code, exit := composeOnScreen(&inv); code != 2 || !exit {
		t.Fatalf("exit %d, %v", code, exit)
	}
}
