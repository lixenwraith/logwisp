package config

import (
	"cmp"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"path"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"

	"github.com/lixenwraith/logwisp/internal/chain"
	"github.com/lixenwraith/logwisp/internal/core"

	lconfig "github.com/lixenwraith/config"
	"github.com/lixenwraith/toml"
)

// ValidateConfig checks a configuration without reading a file it names:
// the settings, then each pipeline's flow stages, and its sources and sinks
// decoded in full. Its error joins every problem, each a *KeyError naming the
// refused key's path, save "no pipelines configured". lw --check opens the
// files.
func ValidateConfig(cfg *Config) error {
	if cfg == nil {
		return fmt.Errorf("config is nil")
	}
	errs := []error{checkTags(reflect.ValueOf(cfg).Elem(), "")}
	writers := map[string]string{}
	if l := cfg.Logging; l != nil {
		errs = append(errs, checkTags(reflect.ValueOf(l).Elem(), "logging."))
		if l.File != nil {
			errs = append(errs, checkTags(reflect.ValueOf(l.File).Elem(), "logging.file."))
		}
		if (l.Output == "file" || l.Output == "all") && l.File != nil {
			writers[writes(l.File.Directory, l.File.Name+".log")] = "logging.file"
			if err := checkSizes(l.File.MaxSizeMB, l.File.MaxTotalSizeMB); err != nil {
				errs = append(errs, At("logging.file", err))
			}
		}
	}
	return errors.Join(append(errs, validatePipelines(cfg.Pipelines, writers))...)
}

// ValidatePipelines is ValidateConfig's check of the pipelines
func ValidatePipelines(pipelines []PipelineConfig) error {
	return validatePipelines(pipelines, map[string]string{})
}

// writes is the file written in directory under name, as a key: two log writers
// sharing one would rotate, and delete, each other's
func writes(directory, name string) string {
	dir, err := filepath.Abs(ExpandHome(directory))
	if err != nil {
		dir = filepath.Clean(directory)
	}
	return filepath.Join(dir, name)
}

// validatePipelines checks the pipelines; writers holds what writes a file
// already, by the file
func validatePipelines(pipelines []PipelineConfig, writers map[string]string) error {
	if len(pipelines) == 0 {
		return fmt.Errorf("no pipelines configured")
	}
	var errs []error
	at := func(path string, err error) { errs = append(errs, At(path, err)) }
	names := map[string]bool{}    // the service is keyed by name
	single := map[string]string{} // role and type of a single-instance plugin: its pipeline
	for i, p := range pipelines {
		path := fmt.Sprintf("pipelines[%d]", i)
		switch {
		case strings.TrimSpace(p.Name) == "":
			at(path+".name", errors.New("must be set"))
		case names[p.Name]:
			at(path+".name", fmt.Errorf("duplicate name %q", p.Name))
		}
		names[p.Name] = true
		if len(p.PluginSources) == 0 {
			at(path+".plugin_sources", errors.New("add a source; a pipeline needs at least one"))
		}
		if len(p.PluginSinks) == 0 {
			at(path+".plugin_sinks", errors.New("add a sink; a pipeline needs at least one"))
		}
		if err := checkFlow(p.Flow, path+".flow"); err != nil {
			errs = append(errs, err)
		}
		ids := map[string]bool{}
		check := func(role, list, id, typ string, m map[string]any) {
			path := fmt.Sprintf("%s.%s[%s]", path, list, id)
			plugin, ok := LookupPlugin(role, typ)
			switch {
			case ids[list+id]:
				at(path, errors.New("duplicate id"))
			case !ok:
				at(path+".type", fmt.Errorf("unknown %s type %q", role, typ))
			case plugin.Single && single[role+typ] != "":
				at(path, fmt.Errorf("one %s %s may run, and pipeline %q has it, as lw has one standard input; give this pipeline another %s", typ, role, single[role+typ], role))
			default:
				ids[list+id] = true
				if plugin.Single {
					single[role+typ] = p.Name
				}
				v, err := decode(role, typ, m)
				if err != nil {
					at(path+".config", err)
					break
				}
				switch o := v.(type) {
				case *FileSinkOptions:
					key := writes(o.Directory, o.Name+".log")
					if first, taken := writers[key]; taken {
						at(path+".config.name", fmt.Errorf("%s writes these files already; give this sink another name or directory", first))
					}
					writers[key] = cmp.Or(writers[key], path)
				case *FileSourceOptions:
					if o.PositionFile == "" {
						break
					}
					key := writes(o.PositionFile, "")
					if first, taken := writers[key]; taken {
						at(path+".config.position_file", fmt.Errorf("%s writes this file already; give this source another", first))
					}
					writers[key] = cmp.Or(writers[key], path)
				case *HTTPChainSourceOptions:
					confirm(at, path, p.PluginSinks, o.Confirm, o.ConfirmSink)
				case *TCPChainSourceOptions:
					confirm(at, path, p.PluginSinks, o.Confirm, o.ConfirmSink)
				}
			}
		}
		for _, s := range p.PluginSources {
			check("source", "plugin_sources", s.ID, s.Type, s.Config)
		}
		for _, s := range p.PluginSinks {
			check("sink", "plugin_sinks", s.ID, s.Type, s.Config)
		}
	}
	return errors.Join(errs...)
}

// confirm checks which sink a source that confirms waits for: the one it names,
// or the pipeline's only one, and one that can say what became of a batch
func confirm(at func(string, error), path string, sinks []PluginSinkConfig, on bool, name string) {
	i := slices.IndexFunc(sinks, func(s PluginSinkConfig) bool { return s.ID == name })
	switch {
	case !on && name != "":
		at(path+".config.confirm_sink", errors.New("names the sink a source that confirms waits for; set confirm"))
		return
	case !on:
		return
	case name == "" && len(sinks) == 1:
		i = 0
	case name == "":
		at(path+".config.confirm", errors.New("the pipeline has several sinks: name in confirm_sink the one whose answer a batch waits for; the others get the batch once that one has it"))
		return
	case i < 0:
		at(path+".config.confirm_sink", fmt.Errorf("no sink %q in this pipeline", name))
		return
	}
	if plugin, ok := LookupPlugin("sink", sinks[i].Type); ok && plugin.Side != Dialer && sinks[i].Type != "file" {
		at(path+".config.confirm", fmt.Errorf("sink %q, a %s sink, cannot say what became of a batch; a file or chain sink can", sinks[i].ID, sinks[i].Type))
	}
}

// checkFlow settles copies of a pipeline's flow stages, which keep the keys
// set for the dump
func checkFlow(f *FlowConfig, path string) error {
	if f == nil {
		return nil
	}
	var errs []error
	settle := func(key string, stage any) {
		if err := Settle(stage); err != nil {
			errs = append(errs, At(path+"."+key, err))
		}
	}
	if f.RateLimit != nil {
		settle("rate_limit", new(*f.RateLimit))
	}
	for i, filter := range f.Filters {
		settle(fmt.Sprintf("filters[%d]", i), &filter)
	}
	if f.Format != nil {
		settle("format", new(*f.Format))
	}
	if f.Heartbeat != nil {
		settle("heartbeat", new(*f.Heartbeat))
	}
	return errors.Join(errs...)
}

// At addresses err to the path of the table it was found in, each problem of
// a joined one
func At(path string, err error) error {
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		var errs []error
		for _, e := range joined.Unwrap() {
			errs = append(errs, At(path, e))
		}
		return errors.Join(errs...)
	}
	if ke, ok := errors.AsType[*KeyError](err); ok {
		return &KeyError{path + "." + ke.Key, ke.Err}
	}
	return &KeyError{path, err}
}

// table addresses a rule between a table's keys, which its Check names by
// a "tls: " prefix, to the table
func table(key string, err error) error {
	if _, ok := errors.AsType[*KeyError](err); err == nil || ok {
		return err
	}
	return &KeyError{key, errors.New(strings.TrimPrefix(err.Error(), key+": "))}
}

// networked is the options of a plugin that listens or dials
type networked interface {
	network() (host string, tls *TLSOptions, auth *AuthOptions, acl *ACLOptions)
}

func (o *TCPChainSourceOptions) network() (string, *TLSOptions, *AuthOptions, *ACLOptions) {
	return o.Host, o.TLS, o.Auth, o.ACL
}
func (o *HTTPChainSourceOptions) network() (string, *TLSOptions, *AuthOptions, *ACLOptions) {
	return o.Host, o.TLS, o.Auth, o.ACL
}
func (o *TCPSinkOptions) network() (string, *TLSOptions, *AuthOptions, *ACLOptions) {
	return o.Host, o.TLS, o.Auth, o.ACL
}
func (o *HTTPSinkOptions) network() (string, *TLSOptions, *AuthOptions, *ACLOptions) {
	return o.Host, o.TLS, o.Auth, o.ACL
}
func (o *TCPChainSinkOptions) network() (string, *TLSOptions, *AuthOptions, *ACLOptions) {
	return o.Host, o.TLS, o.Auth, nil
}
func (o *HTTPChainSinkOptions) network() (string, *TLSOptions, *AuthOptions, *ACLOptions) {
	return o.Host, o.TLS, o.Auth, nil
}

// checkNetwork applies the host, tls, acl and auth rules of the plugin's
// side, joining their problems; acl entries are read by the host's family
func (p Plugin) checkNetwork(n networked) error {
	host, t, a, acl := n.network()
	var errs []error
	if _, err := core.Network(host); err != nil {
		errs = append(errs, &KeyError{"host", err})
	} else {
		errs = append(errs, table("acl", acl.Check(host, p.HTTP, a != nil && len(a.TrustedProxies) > 0)))
	}
	return errors.Join(append(errs, table("tls", t.Check(p.Side != Dialer)), table("auth", a.Check(p.Side, p.HTTP, t.State())))...)
}

// Check holds the rules between tls keys on a listener or a dialer; a table
// not enabled may hold min_version alone
func (o *TLSOptions) Check(listener bool) error {
	if o == nil {
		return nil
	}
	v := reflect.ValueOf(o).Elem()
	if !o.Enabled {
		// min_version, with its default, is tuning; any other key means TLS
		// was meant and enabled forgotten
		for _, opt := range options(v.Type()) {
			if f := v.Field(opt.index); opt.Default == "" && !f.IsZero() && (f.Kind() != reflect.Slice || f.Len() > 0) {
				return fmt.Errorf("tls: %s is set but enabled is not", opt.Name)
			}
		}
		return nil
	}
	if err := checkTags(v, "tls."); err != nil {
		return err
	}
	other := "dialer"
	if !listener {
		other = "listener"
	}
	for _, opt := range options(v.Type()) {
		if f := v.Field(opt.index); slices.Contains(opt.Sides, other) && !f.IsZero() && (f.Kind() != reflect.Slice || f.Len() > 0) {
			return fmt.Errorf("tls: %s apply to %ss", and(sideKeys(v.Type(), other)), other)
		}
	}
	files, issuer := o.CertFile != "" || o.KeyFile != "", o.IssuerCertFile != "" || o.IssuerKeyFile != ""
	switch {
	case !listener && o.PinSHA256 != "" && (o.CAFile != "" || o.InsecureSkipVerify):
		return fmt.Errorf("tls: pin_sha256 replaces ca_file and insecure_skip_verify: set one")
	case !listener:
	case files && (issuer || o.SelfSigned) || issuer && o.SelfSigned:
		return fmt.Errorf("tls: set one of cert_file and key_file, self_signed, or issuer_cert_file and issuer_key_file")
	case len(o.Hosts) > 0 && !issuer && !o.SelfSigned:
		return fmt.Errorf("tls: hosts applies to self_signed and issuer certificates")
	case issuer && (o.IssuerCertFile == "" || o.IssuerKeyFile == ""):
		return fmt.Errorf("tls: issuer_cert_file and issuer_key_file must be set together")
	case !files && !issuer && !o.SelfSigned:
		return fmt.Errorf("tls: listeners need cert_file and key_file, self_signed, or issuer_cert_file and issuer_key_file")
	case o.ClientAuth && o.ClientCAFile == "":
		return fmt.Errorf("tls: client_auth requires client_ca_file")
	case o.ClientCAFile != "" && !o.ClientAuth:
		return fmt.Errorf("tls: client_ca_file is set but client_auth is not, so no client certificate is asked for")
	}
	if (o.CertFile == "") != (o.KeyFile == "") {
		return fmt.Errorf("tls: cert_file and key_file must be set together")
	}
	if o.PinSHA256 != "" {
		if _, err := ParsePins(o.PinSHA256); err != nil {
			return &KeyError{"tls.pin_sha256", err}
		}
	}
	return nil
}

// PinPrefix starts each pin_sha256 entry
const PinPrefix = "sha256//"

// ParsePins reads pin_sha256: SHA-256 hashes of server keys, ';' between several
func ParsePins(s string) ([][]byte, error) {
	var pins [][]byte
	for p := range strings.SplitSeq(s, ";") {
		b64, ok := strings.CutPrefix(strings.TrimSpace(p), PinPrefix)
		h, err := base64.StdEncoding.DecodeString(b64)
		if !ok || err != nil || len(h) != sha256.Size {
			return nil, fmt.Errorf("pin %q: want %sBASE64 of a SHA-256, ';' between several", p, PinPrefix)
		}
		pins = append(pins, h)
	}
	return pins, nil
}

// TLSState is what the auth rules ask of the tls table beside them
type TLSState struct {
	On         bool // enabled
	ClientAuth bool // a listener verifies client certificates
	Unverified bool // a dialer skips verifying the server, and pins nothing instead
}

func (o *TLSOptions) State() TLSState {
	if o == nil || !o.Enabled {
		return TLSState{}
	}
	return TLSState{On: true, ClientAuth: o.ClientAuth, Unverified: o.InsecureSkipVerify && o.PinSHA256 == ""}
}

// Check holds the auth rules of a side, http for a plugin that speaks it,
// beside a tls table in state t. It reads no credentials or passwords.
func (o *AuthOptions) Check(side Side, http bool, t TLSState) error {
	if o == nil {
		return nil
	}
	if err := checkTags(reflect.ValueOf(o).Elem(), "auth."); err != nil {
		return err
	}
	if o.Type == "" || o.Type == "none" {
		// Tuning keys are ignored with the table, but one that names peers or
		// credentials means auth was intended and the type was forgotten
		if key := o.intentKey(); key != "" {
			return fmt.Errorf("auth: %s is set but auth.type is %q", key, "none")
		}
		return nil
	}
	switch {
	case !t.On && (o.Type != "scram" || len(o.TrustedProxies) == 0):
		return fmt.Errorf("auth: type %q requires tls.enabled", o.Type)
	case side == Dialer && t.Unverified:
		// An unverified server makes identities claims and exposes credentials
		return fmt.Errorf("auth: type %q cannot be used with tls.insecure_skip_verify", o.Type)
	case side != ChainListener && o.NodeBinding != "" && o.NodeBinding != "none":
		return fmt.Errorf("auth: node_binding %q applies only to chain sources", o.NodeBinding)
	case o.Type == "mtls" && o.scramKey() != "":
		return fmt.Errorf("auth: %s applies only to type %q", o.scramKey(), "scram")
	case o.Type == "mtls" && side != Dialer && !t.ClientAuth:
		return fmt.Errorf("auth: type %q requires tls.client_auth", "mtls")
	case o.Type == "mtls":
		// A list left blank, by an unset variable, would admit as an empty one
		// does, any identity the CA issued, and an empty pattern matches all
		for i, name := range o.Allow {
			if strings.TrimSpace(name) == "" {
				return &KeyError{fmt.Sprintf("auth.allow[%d]", i), errors.New("is blank")}
			}
		}
		for i, pattern := range o.AllowPatterns {
			if _, err := regexp.Compile(pattern); err != nil {
				return &KeyError{fmt.Sprintf("auth.allow_patterns[%d]", i), fmt.Errorf("%q: %w", pattern, err)}
			} else if pattern == "" {
				return &KeyError{fmt.Sprintf("auth.allow_patterns[%d]", i), errors.New("is empty")}
			}
		}
		return nil
	case len(o.Allow) > 0 || len(o.AllowPatterns) > 0:
		return fmt.Errorf("auth: allow and allow_patterns apply only to type %q; the users are the allow list", "mtls")
	case side == Dialer && (o.CredentialsFile != "" || o.TokenLifetimeMS != 0 || len(o.TrustedProxies) > 0):
		return errors.New("auth: credentials_file, token_lifetime_ms and trusted_proxies apply only to listeners")
	case side == Dialer && o.Identity != "":
		return fmt.Errorf("auth: identity on a dialer pins the server and applies only to type %q", "mtls")
	case side == Dialer && (o.Username == "" || o.PasswordFile == ""):
		return fmt.Errorf("auth: type %q on a dialer requires username and password_file", "scram")
	case side == Dialer:
		return nil
	case o.CredentialsFile != "" && (o.Username != "" || o.PasswordFile != ""):
		return errors.New("auth: credentials_file, or username and password_file: not both")
	case (o.Username == "") != (o.PasswordFile == ""):
		return errors.New("auth: username and password_file go together")
	case o.CredentialsFile == "" && o.Username == "":
		return fmt.Errorf("auth: type %q requires credentials_file, or username and password_file", "scram")
	case !http && httpKey(o) != "":
		return fmt.Errorf("auth: %s applies only to HTTP listeners", httpKey(o))
	case len(o.TrustedProxies) > 0 && side != Listener:
		return errors.New("auth: trusted_proxies applies only to the http sink")
	case len(o.TrustedProxies) > 0 && o.Identity != "":
		return errors.New("auth: identity binds a client certificate, which a TLS-terminating proxy does not pass on; drop it or trusted_proxies")
	case o.Identity != "" && !t.ClientAuth:
		// Binds the certificate to the user: a peer needs its own of both
		return fmt.Errorf("auth: identity under type %q binds the client certificate to the user and requires tls.client_auth", "scram")
	}
	for i, e := range o.TrustedProxies {
		if _, err := ParsePrefix(e, "tcp"); err != nil {
			return &KeyError{fmt.Sprintf("auth.trusted_proxies[%d]", i), fmt.Errorf("%q: %w", e, err)}
		}
	}
	return nil
}

// intentKey names the first key that only makes sense with authentication on
func (o *AuthOptions) intentKey() string {
	switch {
	case len(o.Allow) > 0:
		return "allow"
	case len(o.AllowPatterns) > 0:
		return "allow_patterns"
	}
	return o.scramKey()
}

func (o *AuthOptions) scramKey() string {
	switch {
	case o.CredentialsFile != "":
		return "credentials_file"
	case o.TokenLifetimeMS != 0:
		return "token_lifetime_ms"
	case o.Username != "":
		return "username"
	case o.PasswordFile != "":
		return "password_file"
	case len(o.TrustedProxies) > 0:
		return "trusted_proxies"
	}
	return ""
}

// Check holds the acl rules of a listener on host, http for one serving
// requests, proxied for one behind auth.trusted_proxies, whose rules take
// clients of either family, as does a PROXY header; an entry's problem is
// at its key
func (o *ACLOptions) Check(host string, http, proxied bool) error {
	if o == nil {
		return nil
	}
	if err := checkTags(reflect.ValueOf(o).Elem(), "acl."); err != nil {
		return err
	}
	header := o.ProxyProtocol == "required"
	switch {
	case header && len(o.ProxyFrom) == 0:
		return fmt.Errorf("acl: proxy_protocol %s needs proxy_from, the proxies that may send the header", o.ProxyProtocol)
	case !header && len(o.ProxyFrom) > 0:
		return errors.New("acl: proxy_from needs proxy_protocol required")
	case !http && httpKey(o) != "":
		return fmt.Errorf("acl: %s applies only to HTTP listeners", httpKey(o))
	case o.MaxConnectionsPerClient > 0 && proxied:
		return errors.New("acl: max_connections_per_client counts connections, behind trusted_proxies the proxy's; cap clients at the proxy")
	}
	network, err := core.Network(host)
	if err != nil {
		return err
	}
	clients := network
	if header || proxied {
		clients = "tcp"
	}
	var errs []error
	for _, list := range []struct {
		key, network string
		entries      []string
	}{{"proxy_from", network, o.ProxyFrom}, {"allow", clients, o.Allow}, {"deny", clients, o.Deny}} {
		for i, e := range list.entries {
			if _, err := ParsePrefix(e, list.network); err != nil {
				errs = append(errs, &KeyError{fmt.Sprintf("acl.%s[%d]", list.key, i), fmt.Errorf("%q: %w", e, err)})
			}
		}
	}
	return errors.Join(errs...)
}

// httpKey names the first key of table v tagged http that is set
func httpKey(v any) string {
	rv := reflect.ValueOf(v).Elem()
	for _, o := range options(rv.Type()) {
		if o.HTTP && !rv.Field(o.index).IsZero() {
			return o.Name
		}
	}
	return ""
}

// ParsePrefix reads an address or CIDR of network's family ("tcp": either)
func ParsePrefix(entry, network string) (netip.Prefix, error) {
	entry = strings.TrimSpace(entry)
	prefix, err := netip.ParsePrefix(entry)
	if err != nil {
		addr, aerr := netip.ParseAddr(entry)
		if aerr != nil || addr.Zone() != "" {
			return netip.Prefix{}, errors.New("not an IP address or CIDR; host names and IPv6 zones are not accepted")
		}
		prefix = netip.PrefixFrom(addr, addr.BitLen())
	}
	switch a := prefix.Addr(); {
	case a.Is4In6():
		return netip.Prefix{}, fmt.Errorf("IPv4-mapped; write it as IPv4")
	case network == "tcp4" && !a.Is4():
		return netip.Prefix{}, errors.New("IPv6, and the listener's host is IPv4; write an IPv4 address or CIDR")
	case network == "tcp6" && a.Is4():
		return netip.Prefix{}, errors.New("IPv4, and the listener's host is IPv6; write an IPv6 address or CIDR")
	}
	return prefix, nil
}

// and joins keys as a sentence does: "a, b and c"
func and(keys []string) string {
	if len(keys) < 2 {
		return strings.Join(keys, "")
	}
	return strings.Join(keys[:len(keys)-1], ", ") + " and " + keys[len(keys)-1]
}

// pagesBehind is why a login or viewer page needs a proxy: only there do
// browsers log in, and elsewhere the viewer needs no page
const pagesBehind = "only for scram behind auth.trusted_proxies, where browsers log in; without auth or under mtls, the viewer is always at /"

// Check keeps a stream and a status path ServeMux and a URL take literally,
// apart, and off the authentication paths; a login page needs browsers that
// log in, behind a proxy
func (o *HTTPSinkOptions) Check() error {
	for _, p := range []struct{ key, path string }{{"stream_path", o.StreamPath}, {"status_path", o.StatusPath}} {
		if err := checkPath(p.key, p.path); err != nil {
			return err
		}
		if p.path == chain.AuthPath || strings.HasPrefix(p.path, chain.AuthPath+"/") {
			return &KeyError{p.key, fmt.Errorf("%s and the paths under it are reserved for authentication", chain.AuthPath)}
		}
	}
	behind := o.Auth != nil && o.Auth.Type == "scram" && len(o.Auth.TrustedProxies) > 0
	switch {
	case o.StreamPath == o.StatusPath:
		return fmt.Errorf("stream_path and status_path must differ")
	case o.LoginPage && !behind:
		return &KeyError{"login_page", errors.New(pagesBehind)}
	case o.ViewerPage && !behind:
		return &KeyError{"viewer_page", errors.New(pagesBehind)}
	case o.ViewerPage && !o.LoginPage:
		return &KeyError{"viewer_page", errors.New("needs login_page, where it sends a signed-out viewer")}
	}
	return nil
}

func (o *HTTPChainSourceOptions) Check() error { return checkIngestPath(o.IngestPath) }
func (o *HTTPChainSinkOptions) Check() error {
	o.BackoffMaxMS = backoffMax(o.BackoffMinMS, o.BackoffMaxMS)
	if err := chain.CheckNode(o.Node); err != nil {
		return &KeyError{"node", err}
	}
	return checkIngestPath(o.IngestPath)
}

func checkIngestPath(p string) error {
	if p == chain.AuthPath {
		return &KeyError{"ingest_path", fmt.Errorf("%s is reserved for authentication", chain.AuthPath)}
	}
	return checkPath("ingest_path", p)
}

// checkPath keeps a path ServeMux registers and a URL carries literally: a
// pattern ServeMux cannot parse panics at Start, past --check and a reload
func checkPath(key, p string) error {
	if c := path.Clean(p); !strings.HasPrefix(p, "/") || strings.ContainsAny(p, "{}%?#") || c != p && (c == "/" || c+"/" != p) {
		return &KeyError{key, fmt.Errorf("%q must start with '/', hold no '//', '.' or '..' segment, and none of '{', '}', '%%', '?', '#'", p)}
	}
	return nil
}

func (o *TCPChainSinkOptions) Check() error {
	o.BackoffMaxMS = backoffMax(o.BackoffMinMS, o.BackoffMaxMS)
	if err := chain.CheckNode(o.Node); err != nil {
		return &KeyError{"node", err}
	}
	return nil
}

// backoffMax replaces a maximum below the minimum with the default maximum
func backoffMax(lo, hi int64) int64 {
	if hi < lo {
		return 30000
	}
	return hi
}

// Check reads a negative min_disk_free_mb as the default, 100; 0 keeps no space free
func (o *FileSinkOptions) Check() error {
	if o.MinDiskFreeMB < 0 {
		o.MinDiskFreeMB = 100
	}
	return checkSizes(o.MaxSizeMB, o.MaxTotalSizeMB)
}

// checkSizes refuses a total no one file's size fits in: the writer meets
// the total by deleting whole files, the one it writes too once that passed
// the total alone, so a size of 0, no limit, goes with a total of 0 only
func checkSizes(maxSizeMB, maxTotalMB int64) error {
	switch {
	case maxTotalMB > 0 && maxSizeMB == 0:
		return &KeyError{"max_size_mb", fmt.Errorf("must be from 1 to max_total_size_mb, %d, got 0; 0, no limit, goes with a total of 0 only", maxTotalMB)}
	case maxTotalMB > 0 && maxSizeMB > maxTotalMB:
		return &KeyError{"max_total_size_mb", fmt.Errorf("must be at least max_size_mb, %d, got %d", maxSizeMB, maxTotalMB)}
	}
	return nil
}

// Check caps the jitter at the interval
func (o *RandomSourceOptions) Check() error {
	o.JitterMS = min(o.JitterMS, o.IntervalMS)
	return nil
}

// Check compiles the patterns
func (c *FilterConfig) Check() error {
	for i, pattern := range c.Patterns {
		if _, err := regexp.Compile(pattern); err != nil {
			return &KeyError{fmt.Sprintf("patterns[%d]", i), fmt.Errorf("%q: %w", pattern, err)}
		}
	}
	return nil
}

// Scan decodes a table into target: a flow stage from a spec or an edit, a
// file's root or the website's pipelines. It refuses a key target does not
// declare, nested tables' too: a misspelled key must fail, not be dropped.
// Values outside a list of tables take their kinds as a plugin's do, a wrong
// one refused at its key.
func Scan(configMap map[string]any, target any) error {
	if err := checkKeys(configMap, reflect.TypeOf(target), ""); err != nil {
		return err
	}
	if err := coerce(reflect.TypeOf(target).Elem(), configMap, ""); err != nil {
		return err
	}
	return lconfig.ScanMap(configMap, target)
}

// checkKeys walks nested tables against the toml tags of t, refusing every
// unknown key. Map-typed fields hold free-form keys and are not descended into.
func checkKeys(m map[string]any, t reflect.Type, prefix string) error {
	for t.Kind() == reflect.Pointer || t.Kind() == reflect.Slice {
		t = t.Elem()
	}
	if t.Kind() != reflect.Struct {
		return nil
	}
	opts := options(t)
	var errs []error
	for _, key := range slices.Sorted(maps.Keys(m)) {
		i := slices.IndexFunc(opts, func(o option) bool { return o.Name == key })
		if i < 0 {
			errs = append(errs, fmt.Errorf("unknown key %q", prefix+key))
			continue
		}
		ft := t.Field(opts[i].index).Type
		var tables []map[string]any
		switch v := m[key].(type) {
		case map[string]any:
			errs = append(errs, checkKeys(v, ft, prefix+key+"."))
		case []map[string]any:
			tables = v
		case []any:
			for _, e := range v {
				if table, ok := e.(map[string]any); ok {
					tables = append(tables, table)
				}
			}
		}
		for i, table := range tables {
			errs = append(errs, checkKeys(table, ft, fmt.Sprintf("%s%s[%d].", prefix, key, i)))
		}
	}
	return errors.Join(errs...)
}

// ParseFile reads a configuration file's text, refusing the keys lw refuses
// there, and opens nothing it names; settings are the paths it sets outside
// the pipelines, sorted
func ParseFile(data []byte) (cfg *Config, settings []string, err error) {
	root, err := toml.NewParser(data).Parse()
	if err != nil {
		return nil, nil, err
	}
	var walk func(m map[string]any, prefix string)
	walk = func(m map[string]any, prefix string) {
		for k, v := range m {
			if sub, ok := v.(map[string]any); ok {
				walk(sub, prefix+k+".")
			} else if prefix != "" || k != "pipelines" {
				settings = append(settings, prefix+k)
			}
		}
	}
	walk(root, "")
	slices.Sort(settings)
	cfg = &Config{}
	return cfg, settings, Scan(root, cfg)
}
