// Command sdwan-agent runs on every node.
package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"strings"

	"github.com/FengYuchen1314/sd-wan/internal/agent"
)

const defaultDir = "/var/lib/sdwan-agent"

func main() {
	log.SetFlags(log.Ltime)
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "join":
		err = join(os.Args[2:])
	case "run":
		err = run(os.Args[2:])
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "sdwan-agent:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `usage:
  sdwan-agent join --controller URL [--fingerprint HEX] --token TOKEN --name NAME
  sdwan-agent run
`)
	os.Exit(2)
}

func join(args []string) error {
	fs := flag.NewFlagSet("join", flag.ExitOnError)
	controller := fs.String("controller", "", "controller URL, e.g. http://198.51.100.7:14301")
	fingerprint := fs.String("fingerprint", "", "optional HTTPS controller certificate SHA-256 fingerprint")
	token := fs.String("token", "", "one-time join token from the console")
	name := fs.String("name", "", "name for this node")
	listenPorts := fs.String("listen-ports", "", "inbound UDP port or range, e.g. 51820-51899")
	dir := fs.String("dir", defaultDir, "state directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *controller == "" || *token == "" || *name == "" || *listenPorts == "" {
		fs.Usage()
		return fmt.Errorf("controller, token, name and listen-ports are all required")
	}
	if strings.HasPrefix(*controller, "https://") && *fingerprint == "" {
		return fmt.Errorf("--fingerprint is required when controller uses https")
	}
	id, err := agent.Join(*dir, *controller, *fingerprint, *token, *name, *listenPorts)
	if err != nil {
		return err
	}
	fmt.Printf("joined as %s (%s) with overlay address %s\n", *name, id.NodeID, id.Overlay)
	fmt.Println("this node has no fibers yet; give it one from the console")
	return nil
}

func run(args []string) error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	dir := fs.String("dir", defaultDir, "state directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	a, err := agent.New(*dir)
	if err != nil {
		return err
	}
	return a.Run()
}
