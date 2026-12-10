// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"

	rc "github.com/GnosiWorks/kryfo-tree-key/relaycheck"
)

type in struct {
	Tk1     string
	Digests []struct {
		Name, Id string
		Parts    []string
	}
	Refused []string
}

func h(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func main() {
	var x in
	b, _ := os.ReadFile(os.Args[1])
	if err := json.Unmarshal(b, &x); err != nil {
		panic(err)
	}
	tk := h(x.Tk1)
	for _, d := range x.Digests {
		var hdr *rc.DigestHeader
		for i, ps := range d.Parts {
			p, err := rc.ParsePart(h(ps))
			if err != nil {
				fmt.Println(d.Name, i, "parse", err)
				os.Exit(1)
			}
			if err := p.Verify(tk); err != nil {
				fmt.Println(d.Name, i, "verify", err)
				os.Exit(1)
			}
			if i == 0 {
				hdr, err = rc.ParseDigestHeader(p.Prefix[:428])
				if err != nil {
					fmt.Println(d.Name, "header", err)
					os.Exit(1)
				}
				id := hdr.ID()
				if hex.EncodeToString(id[:]) != d.Id {
					fmt.Println(d.Name, "id")
					os.Exit(1)
				}
				ll, err := rc.ParseLeafList(p.Prefix[428:], hdr.PartsRoot, 0)
				if err != nil || len(ll) != len(d.Parts) {
					fmt.Println(d.Name, "leaf list", err, len(ll))
					os.Exit(1)
				}
			}
			if p.Type == 4 {
				if _, err := p.ListItem(hdr.ListLen); err != nil {
					fmt.Println(d.Name, i, "list", err)
					os.Exit(1)
				}
			} else if _, err := p.Items(0); err != nil {
				fmt.Println(d.Name, i, "items", err)
				os.Exit(1)
			}
		}
		fmt.Println(d.Name, "ok", len(d.Parts), "parts, list", hdr.List, hdr.ListLen)
	}
	for i, r := range x.Refused {
		_, err := rc.ParseDigestHeader(h(r))
		fmt.Println("refused", i, err)
	}
}
