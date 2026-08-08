// Command sdwan-control is the controller: the only node with a console, a
// database and an opinion about how traffic should flow.
package main

import (
	"bufio"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/term"

	"github.com/FengYuchen1314/sd-wan/internal/controlserver"
	"github.com/FengYuchen1314/sd-wan/internal/store"
)

const defaultDir = "/var/lib/sdwan-control"

func main() {
	log.SetFlags(log.Ltime)
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "init":
		err = initialize(os.Args[2:])
	case "run":
		err = run(os.Args[2:])
	case "fingerprint":
		err = fingerprint(os.Args[2:])
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "sdwan-control:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `usage:
  sdwan-control init --public-url https://HOST:8443 [--password PW]
  sdwan-control run  [--listen :8443] [--public-url URL]
  sdwan-control fingerprint
`)
	os.Exit(2)
}

func openStore(dir string) (*store.Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create data directory: %w", err)
	}
	return store.Open(filepath.Join(dir, "control.db"))
}

func initialize(args []string) error {
	fs := flag.NewFlagSet("init", flag.ExitOnError)
	dir := fs.String("data-dir", defaultDir, "data directory")
	publicURL := fs.String("public-url", "", "URL agents will use, e.g. https://198.51.100.7:8443")
	password := fs.String("password", "", "admin password (prompted if omitted)")
	listen := fs.String("listen", ":8443", "listen address")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *publicURL == "" {
		return fmt.Errorf("--public-url is required: it is baked into the certificate agents pin")
	}
	if strings.HasPrefix(*publicURL, "http://") {
		return fmt.Errorf("--public-url must be https; agents pin the controller's certificate")
	}

	pw := *password
	if pw == "" {
		var err error
		if pw, err = promptPassword(); err != nil {
			return err
		}
	}
	if len(pw) < 8 {
		return fmt.Errorf("admin password must be at least 8 characters")
	}

	s, err := openStore(*dir)
	if err != nil {
		return err
	}
	defer s.Close()

	if err := controlserver.SetAdminPassword(s, pw); err != nil {
		return err
	}
	if err := s.Set("public_url", *publicURL); err != nil {
		return err
	}
	if err := s.Set("listen", *listen); err != nil {
		return err
	}

	srv, err := controlserver.New(controlserver.Config{
		DataDir: *dir, Listen: *listen, PublicURL: *publicURL,
	}, s)
	if err != nil {
		return err
	}
	fmt.Printf("controller initialised\n\n")
	fmt.Printf("  console      %s\n", *publicURL)
	fmt.Printf("  fingerprint  %s\n\n", srv.Fingerprint())
	fmt.Printf("The fingerprint is how agents recognise this controller. It is included\n")
	fmt.Printf("automatically in the join command the console generates.\n")
	return nil
}

func run(args []string) error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	dir := fs.String("data-dir", defaultDir, "data directory")
	listen := fs.String("listen", "", "listen address (defaults to the value stored at init)")
	publicURL := fs.String("public-url", "", "URL agents use (defaults to the value stored at init)")
	agentBin := fs.String("agent-binary", "", "path to the agent binary to serve to new nodes")
	if err := fs.Parse(args); err != nil {
		return err
	}
	s, err := openStore(*dir)
	if err != nil {
		return err
	}
	defer s.Close()

	if *listen == "" {
		*listen = s.GetOr("listen", ":8443")
	}
	if *publicURL == "" {
		*publicURL = s.GetOr("public_url", "")
	}
	if *publicURL == "" {
		return fmt.Errorf("no public URL stored; run `sdwan-control init` first")
	}
	if _, err := s.Get("admin_password"); err != nil {
		return fmt.Errorf("no admin password set; run `sdwan-control init` first")
	}

	srv, err := controlserver.New(controlserver.Config{
		DataDir: *dir, Listen: *listen, PublicURL: *publicURL, AgentBin: *agentBin,
	}, s)
	if err != nil {
		return err
	}
	return srv.Run()
}

func fingerprint(args []string) error {
	fs := flag.NewFlagSet("fingerprint", flag.ExitOnError)
	dir := fs.String("data-dir", defaultDir, "data directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	s, err := openStore(*dir)
	if err != nil {
		return err
	}
	defer s.Close()
	srv, err := controlserver.New(controlserver.Config{
		DataDir: *dir, PublicURL: s.GetOr("public_url", "https://localhost:8443"),
	}, s)
	if err != nil {
		return err
	}
	fmt.Println(srv.Fingerprint())
	return nil
}

func promptPassword() (string, error) {
	if !term.IsTerminal(int(syscall.Stdin)) {
		// Non-interactive install: read one line, so a password can be piped in
		// from a secret store without ever appearing in the process table.
		line, err := bufio.NewReader(os.Stdin).ReadString('\n')
		if err != nil {
			return "", fmt.Errorf("read password from stdin: %w", err)
		}
		return strings.TrimSpace(line), nil
	}
	fmt.Print("admin password: ")
	first, err := term.ReadPassword(int(syscall.Stdin))
	fmt.Println()
	if err != nil {
		return "", fmt.Errorf("read password: %w", err)
	}
	fmt.Print("again: ")
	second, err := term.ReadPassword(int(syscall.Stdin))
	fmt.Println()
	if err != nil {
		return "", fmt.Errorf("read password: %w", err)
	}
	if string(first) != string(second) {
		return "", fmt.Errorf("passwords do not match")
	}
	return string(first), nil
}
