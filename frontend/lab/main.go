// Package labfrontend hosts the Trex Virtual Lab Editor.
package labfrontend

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/tinyrange/trex/frontend/lab/ui"
	"github.com/tinyrange/trex/lab"
	labtools "github.com/tinyrange/trex/lab/tools"
)

// Extension supplies additional guest policies from the workspace selected by
// -root. A guest recipe can specialize a built-in guest by reusing its ID.
type Extension struct {
	Recipes            []lab.Recipe
	Templates          []lab.Template
	SoftwareAliases    []lab.SoftwareAlias
	SoftwareReferences []lab.SoftwareTitle
	// Verified records evidence that a recipe has worked in the lab, by
	// recipe ID. It can name built-in recipes the extension leaves as they are.
	Verified map[string]string
	// Tools provides recipe forms and any native operations they use.
	Tools labtools.Config
}

func (e Extension) catalog() ([]lab.Recipe, error) {
	recipes, err := lab.OverlayCatalog(lab.Catalog(), e.Recipes)
	if err != nil {
		return nil, err
	}
	known := 0
	for i := range recipes {
		if evidence, ok := e.Verified[recipes[i].ID]; ok {
			recipes[i].Verified = evidence
			known++
		}
	}
	if known != len(e.Verified) {
		for id := range e.Verified {
			if !slices.ContainsFunc(recipes, func(r lab.Recipe) bool { return r.ID == id }) {
				return nil, fmt.Errorf("evidence names the unknown recipe %q", id)
			}
		}
	}
	return recipes, nil
}

// Run serves one lab with the built-in recipes and optional extension.
func Run(args []string, extension Extension) error {
	if len(args) != 0 && args[0] == "repl" {
		return replClient(args[1:], os.Stdin, os.Stdout, os.Stderr)
	}
	var media mediaLibrary
	defer func() { media.close() }()
	flags := flag.NewFlagSet("trex lab", flag.ContinueOnError)
	root := flags.String("root", ".", "Workspace for the lab definition, local media and extension scripts")
	listen := flags.String("listen", "127.0.0.1:7373", "Loopback listener")
	origin := flags.String("tailnet-origin", "", "HTTPS origin of the Tailscale Serve proxy")
	user := flags.String("tailnet-user", "", "Tailscale login allowed to use this workspace")
	stateFile := flags.String("state", "local/virtual-lab.json", "Saved editable lab definition")
	runSaved := flags.Bool("run-saved", false, "Apply the saved lab definition at startup")
	guestWeb := flags.String("guest-web", "", "Guest web surface to open separately, as node/surface")
	guestListen := flags.String("guest-web-listen", "127.0.0.1:7377", "Loopback listener for the separate guest web surface")
	guestOrigin := flags.String("guest-web-origin", "", "Separate Tailscale HTTPS origin for the guest web surface")
	mediaConfig := flags.String("media-config", "", "Media configuration file (default local/lab-media.json)")
	repl := flags.Bool("repl", false, "Serve Starlark sessions that operate this lab to this user, for \"lab repl\"")
	replSocket := flags.String("repl-socket", defaultREPLSocket, "Unix socket of the -repl sessions")
	guestRec, err := extension.catalog()
	if err != nil {
		return err
	}
	var prepare []lab.Recipe
	for _, recipe := range guestRec {
		if recipe.PrepareFlag != "" {
			flags.BoolFunc(recipe.PrepareFlag, "Prepare an in-memory template for "+recipe.Title, func(value string) error {
				enabled, err := strconv.ParseBool(value)
				if err == nil && enabled {
					prepare = append(prepare, recipe)
				}
				return err
			})
		}
	}
	flags.Func("media-root", "Original media library as name=directory (repeatable)", func(value string) error { return media.add(value) })
	var formModules []string
	flags.Func("forms", "Bind a Starlark form module as recipe=workspace/file.star (repeatable)", func(value string) error {
		formModules = append(formModules, value)
		return nil
	})
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("the lab accepts flags only")
	}
	workspace, err := os.OpenRoot(*root)
	if err != nil {
		return fmt.Errorf("open lab workspace: %w", err)
	}
	defer workspace.Close()
	externalHost := ""
	if *origin != "" {
		parsed, err := url.Parse(*origin)
		if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.User != nil {
			return errors.New("tailnet-origin must be a bare HTTPS origin")
		}
		externalHost = parsed.Host
		if *user == "" {
			return errors.New("tailnet-origin requires the authorized tailnet-user login")
		}
	}
	tools, err := loadForms(workspace.FS(), guestRec, extension.Tools, formModules)
	if err != nil {
		return err
	}
	if err := media.configure(*root, *mediaConfig, guestRec); err != nil {
		return err
	}
	missing := backendCheck()
	for i := range guestRec {
		if guestRec[i].Backend == "cc" || guestRec[i].UsesQEMU() {
			guestRec[i].Blocked = missing
			if guestRec[i].UsesQEMU() && missing == "" {
				if _, err := exec.LookPath("qemu-system-x86_64"); err != nil {
					guestRec[i].Blocked = "Install qemu-system-x86_64 on the lab host."
				}
			}
		}
	}

	store := jsonStore(workspacePath(*root, *stateFile))
	draft, err := store.load()
	if err != nil {
		return err
	}
	host, _, err := net.SplitHostPort(*listen)
	if err != nil || !net.ParseIP(host).IsLoopback() {
		return errors.New("listen requires a numeric loopback host")
	}
	listener, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	defer listener.Close()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	alpine, err := lab.NewAlpineRepository()
	if err != nil {
		return err
	}
	factory := lab.StarFactory{Context: ctx, Recipes: recipeFS(workspace), Media: media.open, QEMUEthernet: qemuEthernet, Alpine: alpine, Templates: &lab.MediaTemplates{}}
	var prepared sync.WaitGroup
	for _, recipe := range prepare {
		prepared.Go(func() {
			log := func(message string) { fmt.Println(recipe.Title + " template — " + message) }
			if err := factory.PrepareTemplate(ctx, recipe, recipe.PrepareConfig, log); err != nil {
				if ctx.Err() == nil {
					log(err.Error())
				}
				return
			}
			log("Ready")
		})
	}
	manager := lab.NewManager(ctx, draft, guestRec, factory, store, media.check)
	manager.SetExposure(serviceExposure(externalHost))
	guestSite, guestListener, err := openGuestSite(manager, *guestWeb, *guestListen, *guestOrigin, externalHost, *user)
	if err != nil {
		return err
	}
	var guestServer *http.Server
	if guestSite != nil {
		defer guestListener.Close()
		guestServer = &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: guestSite}
		go func() {
			if err := guestServer.Serve(guestListener); !errors.Is(err, http.ErrServerClosed) {
				fmt.Fprintln(os.Stderr, "Guest web server:", err)
				stop()
			}
		}()
	}
	if *runSaved && len(draft.Nodes) != 0 {
		if _, err := manager.Apply(draft); err != nil {
			fmt.Fprintln(os.Stderr, "Apply saved lab:", err)
		}
	}
	app := httpApp{
		ctx: ctx, manager: manager, media: media, catalog: guestRec, alpine: alpine, guestSite: guestSite, tools: tools,
		templates: append([]lab.Template{}, extension.Templates...),
		software:  lab.SoftwareLibrary(guestRec, extension.SoftwareAliases, extension.SoftwareReferences),
		localHost: listener.Addr().String(), tailnetHost: externalHost, tailnetUser: *user,
	}
	server := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: app.handler(ui.Files)}
	closeREPL := func() {}
	if *repl {
		// The sessions run trusted host code, so they are offered on a socket
		// only this user can open and never through the editor's listener.
		path := workspacePath(*root, *replSocket)
		socket, err := listenREPL(path)
		if err != nil {
			return err
		}
		closeREPL = app.serveREPL(ctx, socket, path, recipeFS(workspace))
		fmt.Printf("Lab REPL ready at %s\n", path)
	}

	clean := make(chan struct{})
	go func() {
		defer close(clean)
		<-ctx.Done()
		_ = server.Close()
		closeREPL()
		if guestServer != nil {
			_ = guestServer.Close()
		}
		manager.Shutdown()
	}()
	fmt.Printf("Virtual Lab Editor ready at http://%s\n", listener.Addr())
	err = server.Serve(listener)
	stop()
	<-clean
	prepared.Wait()
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func workspacePath(root, name string) string {
	if name == "" || filepath.IsAbs(name) {
		return name
	}
	return filepath.Join(root, name)
}

func backendCheck() string {
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
		return "This preview needs an x64 Linux host with KVM."
	}
	f, err := os.OpenFile("/dev/kvm", os.O_RDWR, 0)
	if err != nil {
		return "Give the lab server access to /dev/kvm and restart it."
	}
	f.Close()
	return ""
}

type jsonStore string

func (s jsonStore) load() (lab.Definition, error) {
	body, err := os.ReadFile(string(s))
	if errors.Is(err, os.ErrNotExist) {
		return lab.Blank(), nil
	}
	if err != nil {
		return lab.Definition{}, err
	}
	var d lab.Definition
	if err := json.Unmarshal(body, &d); err != nil || d.Version != 1 {
		return lab.Definition{}, errors.New("saved workspace is not a version 1 lab")
	}
	return d, nil
}

func (s jsonStore) Save(d lab.Definition) error {
	if s == "" {
		return nil
	}
	body, err := json.MarshalIndent(d, "", "  ")
	if err != nil {
		return err
	}
	filename := string(s)
	dest := filepath.Dir(filename)
	if err := os.MkdirAll(dest, 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dest, ".lab-*.json")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(append(body, '\n'))
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), filename)
}

// loadForms binds workspace modules before serving the catalog, including for stopped guests.
func loadForms(workspace fs.FS, catalog []lab.Recipe, config labtools.Config, modules []string) (*labtools.Set, error) {
	for _, binding := range modules {
		recipe, name, ok := strings.Cut(binding, "=")
		if !ok || !fs.ValidPath(name) || !slices.ContainsFunc(catalog, func(r lab.Recipe) bool { return r.ID == recipe }) {
			return nil, fmt.Errorf("invalid -forms binding %q, expected recipe=workspace/file.star", binding)
		}
		f, err := workspace.Open(name)
		if err != nil {
			return nil, err
		}
		source, err := io.ReadAll(io.LimitReader(f, labtools.MaxDefinitionBytes+1))
		if err = errors.Join(err, f.Close()); err != nil {
			return nil, err
		}
		config.Modules = append(config.Modules, labtools.Module{Recipe: recipe, Name: name, Source: string(source), Files: workspace})
	}
	return labtools.Load(config)
}

// recipeFS resolves recipe modules in the workspace. A workspace that carries
// Trex as its trex submodule also resolves the modules that Trex's own
// scripts load ("//scripts/...", "//starlark/...") when the workspace has
// no module of that name, so its recipes can reuse Trex's image builders.
func recipeFS(workspace *os.Root) fs.FS {
	sub, err := workspace.OpenRoot("trex")
	if err != nil {
		return workspace.FS()
	}
	return fallbackFS{workspace.FS(), sub.FS()}
}

type fallbackFS struct{ primary, secondary fs.FS }

func (f fallbackFS) Open(name string) (fs.File, error) {
	file, err := f.primary.Open(name)
	if errors.Is(err, fs.ErrNotExist) {
		if second, err2 := f.secondary.Open(name); err2 == nil {
			return second, nil
		}
	}
	return file, err
}

// serviceExposure listens for exposed guest ports on this host's own tailnet
// address when the lab is published on a tailnet, so other tailnet devices
// can connect; otherwise on loopback. The tailnet name resolves (through
// MagicDNS) to an address that must belong to a local interface.
func serviceExposure(tailnetHost string) lab.Exposure {
	loopback := lab.Exposure{Bind: netip.AddrFrom4([4]byte{127, 0, 0, 1}), Host: "127.0.0.1"}
	if tailnetHost == "" {
		return loopback
	}
	name := tailnetHost
	if host, _, err := net.SplitHostPort(tailnetHost); err == nil {
		name = host
	}
	resolved, err := net.DefaultResolver.LookupNetIP(context.Background(), "ip4", name)
	if err != nil {
		return loopback
	}
	interfaces, err := net.InterfaceAddrs()
	if err != nil {
		return loopback
	}
	for _, candidate := range resolved {
		for _, local := range interfaces {
			if prefix, err := netip.ParsePrefix(local.String()); err == nil && prefix.Addr() == candidate.Unmap() {
				return lab.Exposure{Bind: candidate.Unmap(), Host: name}
			}
		}
	}
	return loopback
}
