package desktop

import (
	"context"
	"errors"
	"flag"
	"io"
	"net"
	"os"
	"os/signal"
	"syscall"

	"github.com/Noli-HQ/noli-mesh-core/mesh"
)

// Run dispatches the desktop helper's serve and ssh-stdio subcommands.
func Run(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: noli-mesh serve --state-dir DIR --control SOCKET [--ingress SOCKET] [--container-broker SOCKET] [--local-only] --name NAME --owner-stdin | noli-mesh ssh-stdio --control SOCKET [--container SLUG] INSTANCE_ID")
	}
	switch args[0] {
	case "serve":
		return runServe(args[1:])
	case "ssh-stdio":
		return runSSHStdio(args[1:], os.Stdin, os.Stdout)
	default:
		return errors.New("usage: noli-mesh serve --state-dir DIR --control SOCKET [--ingress SOCKET] [--container-broker SOCKET] [--local-only] --name NAME --owner-stdin | noli-mesh ssh-stdio --control SOCKET [--container SLUG] INSTANCE_ID")
	}
}

func runServe(args []string) error {
	flags := flag.NewFlagSet("serve", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	stateDir := flags.String("state-dir", "", "persistent private mesh directory")
	control := flags.String("control", "", "private control Unix socket")
	ingress := flags.String("ingress", "", "dedicated Rust mesh ingress Unix socket")
	containerBroker := flags.String("container-broker", "", "restricted container-broker endpoint")
	localOnly := flags.Bool("local-only", false, "serve local control and local container SSH without remote networking")
	name := flags.String("name", "Noli", "peer display name")
	ownerStdin := flags.Bool("owner-stdin", false, "stop when supervisor closes stdin")
	if flags.Parse(args) != nil || flags.NArg() != 0 || *stateDir == "" || *control == "" || (!*localOnly && *ingress == "") {
		return errors.New("invalid helper arguments")
	}
	if err := validateServeEndpoints(*control, *ingress, *containerBroker, *localOnly); err != nil {
		return err
	}
	// This standalone helper exclusively uses interactive enrollment. Never let
	// the supervising process's unrelated Tailscale credentials, control URL or
	// tsnet force-login toggles cause implicit enrollment or identity changes.
	for _, key := range []string{"TS_AUTHKEY", "TS_AUTH_KEY", "TS_CLIENT_SECRET", "TS_CLIENT_ID", "TS_ID_TOKEN", "TS_AUDIENCE", "TSNET_FORCE_LOGIN", "TS_CONTROL_URL", "TS_EXTRA_ARGS"} {
		os.Unsetenv(key)
	}
	// Unix: socket creation must not have a mode-0777 exposure window.
	// Windows: refuse an elevated token.
	if err := secureProcess(); err != nil {
		return err
	}
	var host *Host
	if *containerBroker != "" {
		host = NewHostWithContainerBroker(*ingress, NewRestrictedBrokerClient(*containerBroker))
	} else {
		host = NewHost(*ingress)
	}
	var openOpts []mesh.Option
	if *localOnly {
		openOpts = append(openOpts, mesh.WithLocalOnly())
	}
	helper, err := mesh.Open(*stateDir, *name, host, openOpts...)
	if err != nil {
		return err
	}
	defer helper.Close()
	listener, err := listenControl(*control)
	if err != nil {
		return err
	}
	defer listener.Close()

	c2cCtx, c2cCancel := context.WithCancel(context.Background())
	defer c2cCancel()
	var c2cListener net.Listener
	c2cStopped := make(chan error, 1)
	if *containerBroker != "" && !*localOnly {
		c2cListener, err = listenControl(*control + ".c2c")
		if err != nil {
			return err
		}
		defer c2cListener.Close()
		go func() { c2cStopped <- ServeContainerC2C(c2cCtx, helper, c2cListener) }()
	}

	if !*localOnly && helper.Status().Enabled {
		if err := helper.Enable(false); err != nil {
			return err
		}
	}
	stopped := make(chan error, 1)
	go func() { stopped <- ServeControl(helper, listener) }()
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(signals)
	ownerGone := make(chan struct{})
	if *ownerStdin {
		go func() { io.Copy(io.Discard, os.Stdin); close(ownerGone) }()
	}
	select {
	case <-signals:
		return nil
	case <-ownerGone:
		return nil
	case <-stopped:
		return errors.New("control listener stopped")
	case err := <-c2cStopped:
		if err != nil {
			return errors.New("c2c listener stopped")
		}
		return nil
	}
}
