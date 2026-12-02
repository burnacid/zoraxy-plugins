// mtlsgw is a Zoraxy plugin that adds mutual-TLS (client certificate)
// protection to proxy rules without changing Zoraxy itself.
//
//   - A gateway listener (default :8443) terminates TLS, requires a client
//     certificate, checks it against per-host policies and forwards the
//     request to Zoraxy with HMAC-signed X-Mtls-* headers.
//   - As a Router plugin, its dynamic sniff rejects requests on tagged hosts
//     that did not come through the gateway (direct hits on Zoraxy's :443).
package main

import (
	"crypto/rand"
	"embed"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"zoraxy-plugins/mtlsgw/internal/certs"
	"zoraxy-plugins/mtlsgw/internal/config"
	"zoraxy-plugins/mtlsgw/internal/gateway"
	"zoraxy-plugins/mtlsgw/internal/sign"
	"zoraxy-plugins/mtlsgw/internal/sniff"
	"zoraxy-plugins/mtlsgw/internal/ui"
	plugin "zoraxy-plugins/mtlsgw/mod/zoraxy_plugin"
)

const (
	PluginID     = "com.github.burnacid.mtlsgw"
	UIPath       = "/ui"
	SniffPath    = "/sniff"
	CapturePath  = "/deny"
	VersionMajor = 1
	VersionMinor = 0
	VersionPatch = 1
)

//go:embed www/*
var webFS embed.FS

func main() {
	log.SetFlags(0)
	spec := &plugin.IntroSpect{
		ID:            PluginID,
		Name:          "mTLS Gateway",
		Author:        "burnacid",
		AuthorContact: "https://github.com/burnacid",
		Description:   "Protect proxy rules with client certificates (mutual TLS). Runs a TLS gateway that verifies client certificates and blocks direct access to tagged hosts.",
		URL:           "https://github.com/burnacid/zoraxy-plugins",
		Type:          plugin.PluginType_Router,
		VersionMajor:  VersionMajor,
		VersionMinor:  VersionMinor,
		VersionPatch:  VersionPatch,

		DynamicCaptureSniff:   SniffPath,
		DynamicCaptureIngress: CapturePath,
		UIPath:                UIPath + "/",
	}

	port := 0
	runtimeCfg, err := plugin.ServeAndRecvSpec(spec)
	if err != nil {
		// Standalone development mode: MTLSGW_DEV_PORT=9999 ./mtlsgw
		p, perr := strconv.Atoi(os.Getenv("MTLSGW_DEV_PORT"))
		if perr != nil || p == 0 {
			fmt.Fprintln(os.Stderr, "mtlsgw must be started by Zoraxy (or set MTLSGW_DEV_PORT for standalone testing):", err)
			os.Exit(1)
		}
		port = p
	} else {
		port = runtimeCfg.Port
	}

	dataDir := os.Getenv("MTLSGW_DATA")
	if dataDir == "" {
		dataDir = "data" // relative to the plugin folder (Zoraxy sets cmd.Dir)
	}
	store, err := config.Open(filepath.Join(dataDir, "config.json"))
	if err != nil {
		log.Fatalf("[mtlsgw] cannot load config: %v", err)
	}
	signer, err := sign.New()
	if err != nil {
		log.Fatalf("[mtlsgw] cannot create signing key: %v", err)
	}

	cfg := store.Get()
	certStore := certs.New(cfg.CertsDir)
	gw := gateway.New(store, certStore, signer)
	claimInstance(dataDir, gw)
	gw.Apply(cfg)
	store.OnChange(func(c config.Config) {
		certStore.SetDir(c.CertsDir)
		gw.Apply(c)
	})

	mux := http.NewServeMux()

	// Router plugin: dynamic capture
	sh := sniff.NewHandler(store, signer)
	router := plugin.NewPathRouter()
	router.RegisterDynamicSniffHandler(SniffPath, mux, func(r *plugin.DynamicSniffForwardRequest) plugin.SniffResult {
		if sh.Sniff(r.GetRequestUUID(), r.Host, r.Method, r.RequestURI, r.Header) {
			log.Printf("[sniff] blocked %s %s%s from %s", r.Method, r.Host, r.RequestURI, r.ClientIP)
			return plugin.SniffResultAccept
		}
		return plugin.SniffResultSkip
	})
	router.RegisterDynamicCaptureHandle(CapturePath, mux, sh.ServeDeny)

	// Admin UI (proxied by Zoraxy at /plugin.ui/<id>/)
	api := &ui.API{Cfg: store, Gateway: gw, Certs: certStore,
		Version: fmt.Sprintf("%d.%d.%d", VersionMajor, VersionMinor, VersionPatch)}
	api.Register(mux, UIPath+"/api/")
	webRouter := plugin.NewPluginEmbedUIRouter(PluginID, &webFS, "/www", UIPath)
	webRouter.RegisterTerminateHandler(func() {
		log.Println("[mtlsgw] stopping")
		gw.Stop()
	}, mux)
	webRouter.AttachHandlerToMux(mux)

	// Exit with status 0 on SIGTERM/SIGINT: Zoraxy disables a plugin whose
	// process exits with an error.
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM, os.Interrupt)
	go func() {
		<-sig
		log.Println("[mtlsgw] terminating")
		gw.Stop()
		os.Exit(0)
	}()

	addr := "127.0.0.1:" + strconv.Itoa(port)
	log.Printf("[mtlsgw] plugin API on http://%s, data in %s", addr, dataDir)
	if err := http.ListenAndServe(addr, mux); err != nil {
		log.Fatalf("[mtlsgw] %v", err)
	}
}

// claimInstance makes the newest process the only one. Zoraxy can start a
// second instance without stopping the first (e.g. "enable" on an already
// running plugin). It only routes to the newest one, so an older instance
// that sees a newer ID in data/instance.id releases the gateway port and
// exits cleanly (status 0, so Zoraxy does not disable the plugin).
func claimInstance(dataDir string, gw *gateway.Gateway) {
	idFile := filepath.Join(dataDir, "instance.id")
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	me := fmt.Sprintf("%d-%x", os.Getpid(), b)
	if err := os.WriteFile(idFile, []byte(me), 0o600); err != nil {
		log.Printf("[mtlsgw] cannot write %s: %v", idFile, err)
		return
	}
	go func() {
		for {
			time.Sleep(time.Second)
			cur, err := os.ReadFile(idFile)
			if err == nil && len(cur) > 0 && string(cur) != me {
				log.Println("[mtlsgw] a newer instance of this plugin started; handing over and exiting")
				gw.Stop()
				os.Exit(0)
			}
		}
	}()
}
