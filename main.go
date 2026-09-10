package main

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"
)

func main() {
	c := New()

	var cmd = &cobra.Command{
		Use:   "",
		Short: "IMAP backup",
		Run: func(_ *cobra.Command, _ []string) {
			c.backup()
		},
	}

	cmd.Flags().StringVar(&c.host, "host", "", "")
	_ = cmd.MarkFlagRequired("host")
	cmd.Flags().StringVar(&c.login, "login", "", "")
	_ = cmd.MarkFlagRequired("login")
	cmd.Flags().StringVar(&c.password, "password", "", "")
	_ = cmd.MarkFlagRequired("password")
	cmd.Flags().Uint32Var(&c.foldersSize, "folder-size", 1024*10, "")
	cmd.Flags().Uint32Var(&c.messagesSize, "messages-size", 1024*100, "")
	cmd.Flags().StringVar(&c.output, "output", "imap_backup", "")
	cmd.Flags().Uint16Var(&c.port, "port", 143, "")
	cmd.Flags().StringVar(&c.security, "security", "STARTTLS", "STARTTLS, SSL or PLAIN")
	cmd.Flags().BoolVar(&c.debug, "debug", false, "print detailed connection and raw IMAP protocol debug logs")
	if err := cmd.Execute(); err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
}
